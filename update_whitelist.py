"""
TraefikShaper (forwardAuth edition)

Traefik calls GET /auth (forwardAuth middleware) for every request to a
protected router. This app answers 200 if the client IP is allowed, 403
otherwise. Visitors request access via GRANT_HTTP_ENDPOINT; the admin
approves via a link sent through Apprise.

The app writes no Traefik configuration at all, so a compromise of this
container cannot change Traefik routing.

With COOKIE_AUTH=true the admin can also approve the visitor's browser
(a signed cookie) instead of, or bound to, the IP address.
"""
import os
import re
import json
import time
import hmac
import base64
import hashlib
import secrets
import logging
import ipaddress
import threading
import zlib
from collections import deque
from urllib.parse import urlencode, urlsplit, parse_qs

import requests
import apprise
import maxminddb
from flask import Flask, request, render_template_string, redirect, make_response

app = Flask(__name__)
app.logger.setLevel(logging.INFO)   # Flask's default handler logs to stderr
app.logger.propagate = False        # avoid duplicate lines via the root logger

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

# How long an approved IP stays allowed (seconds)
EXPIRATION_TIME = int(os.getenv('EXPIRATION_TIME', 300))
# How long an approval link stays valid (seconds)
PENDING_TTL = int(os.getenv('PENDING_TTL', 900))
# Minimum time between two approval requests from the same IP (or IPv6 /64)
REQUEST_COOLDOWN = int(os.getenv('REQUEST_COOLDOWN', 300))
# Global cap on approval notifications per hour (anti-flood)
MAX_NOTIFICATIONS_PER_HOUR = int(os.getenv('MAX_NOTIFICATIONS_PER_HOUR', 20))

APPURL = os.getenv('APPURL', "http://localhost:5000").rstrip('/')
GRANT_HTTP_ENDPOINT = os.getenv('GRANT_HTTP_ENDPOINT', '/knock-knock')

# How to pick the client IP from X-Forwarded-For (same meaning as Traefik's
# ipStrategy). Depth > 0 or EXCLUDED_IPS require trustForwardHeader: true on
# the forwardAuth middleware and forwardedHeaders.trustedIPs on the entrypoint.
IPSTRATEGY_DEPTH = int(os.getenv('IPSTRATEGY_DEPTH', 0))
EXCLUDED_IPS = os.getenv('EXCLUDED_IPS', None)

# Always allow the server's own (dynamic) public IP
ALLOW_SERVER_IP = os.getenv('ALLOW_SERVER_IP', 'False').strip().lower() in ('true', '1', 'yes')
# Plain-text "what is my IP" services, tried in order
SERVER_IP_CHECK_URLS = [u.strip() for u in os.getenv(
    'SERVER_IP_CHECK_URLS',
    'https://api.ipify.org,https://ipv4.icanhazip.com,https://checkip.amazonaws.com,https://ipinfo.io/ip'
).split(',') if u.strip()]
# How many services must return the same IP before it is trusted. Guards against
# a single compromised/misbehaving service getting an arbitrary IP allowed.
SERVER_IP_MIN_AGREE = max(1, min(int(os.getenv('SERVER_IP_MIN_AGREE', 2)), len(SERVER_IP_CHECK_URLS) or 1))
SERVER_IP_CHECK_INTERVAL = int(os.getenv('SERVER_IP_CHECK_INTERVAL', 60))
SERVER_IP_CHECK_TIMEOUT = 5

# Refuse approval requests from non-public IPs (private, loopback, link-local,
# CGNAT...). Such an address usually means a proxy/Docker gateway is hiding the
# real client, and approving it would approve everyone behind it.
ALLOW_PRIVATE_APPROVALS = os.getenv('ALLOW_PRIVATE_APPROVALS', 'False').strip().lower() in ('true', '1', 'yes')

APPRISE_NOTIFICATION_URL = os.getenv('APPRISE_NOTIFICATION_URL', 'unset')

# Body of the 403 response for denied requests to protected routers (plain text)
REJECT_TEXT = os.getenv('REJECT_TEXT', '')

# Optional GeoIP lookup to show the visitor's country and ASN in notifications.
# GEOIP_DOWNLOAD=True downloads the free DB-IP Lite databases into GEOIP_DIR and
# keeps them current. GEOIP_COUNTRY_DB / GEOIP_ASN_DB point to your own .mmdb
# files instead (DB-IP or MaxMind GeoLite2); a set path is never downloaded to.
GEOIP_DOWNLOAD = os.getenv('GEOIP_DOWNLOAD', 'False').strip().lower() in ('true', '1', 'yes')
GEOIP_DIR = os.getenv('GEOIP_DIR', '/tmp/geoip')
GEOIP_REFRESH_INTERVAL = max(3600, int(os.getenv('GEOIP_REFRESH_INTERVAL', 86400)))
GEOIP_COUNTRY_DB = os.getenv('GEOIP_COUNTRY_DB', '').strip()
GEOIP_ASN_DB = os.getenv('GEOIP_ASN_DB', '').strip()
GEOIP_RETRY_INTERVAL = 3600
GEOIP_MAX_SIZE = 512 * 1024 * 1024   # decompressed; current Lite files are ~10 MB
DBIP_URL = 'https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz'

LISTEN_PORT = int(os.getenv('PORT', 5000))
SERVER_THREADS = int(os.getenv('SERVER_THREADS', 8))


def env_bool(name, default='False'):
    return os.getenv(name, default).strip().lower() in ('true', '1', 'yes')


def fatal(message):
    app.logger.critical(message)
    raise SystemExit(f"TraefikShaper: {message}")


# Cookie-based approvals (off by default; when off, nothing below changes behaviour)
COOKIE_AUTH = env_bool('COOKIE_AUTH')
# 'host': a browser approval covers only the host the visitor knocked on.
# 'all': it covers every host in COOKIE_ALLOWED_HOSTS through a session on the
# shaper domain (APPURL) and a per-host redirect handshake.
COOKIE_SCOPE = os.getenv('COOKIE_SCOPE', 'host').strip().lower()
COOKIE_ALLOWED_HOSTS_RAW = os.getenv('COOKIE_ALLOWED_HOSTS', '')
# Redirect denied browser requests to the shaper's SSO (reveals the shaper host)
COOKIE_AUTO_REDIRECT = env_bool('COOKIE_AUTO_REDIRECT')
COOKIE_REDIRECT_PATH = '/' + os.getenv('COOKIE_REDIRECT_PATH', '/sso').strip().strip('/')
# Hard cap on a browser approval's lifetime (seconds)
COOKIE_MAX_AGE = int(os.getenv('COOKIE_MAX_AGE', 86400))
DATA_DIR = os.getenv('DATA_DIR', '/data')
COOKIE_SECRET_FILE = os.getenv('COOKIE_SECRET_FILE', '').strip() or os.path.join(DATA_DIR, 'cookie.key')
# Highlighted button on the confirm page: ip, cookie or both
DEFAULT_APPROVAL_MODE = os.getenv('DEFAULT_APPROVAL_MODE', '').strip().lower()

HANDSHAKE_CODE_TTL = 30     # seconds a one-time handshake code is valid
POLL_INTERVAL = 3           # seconds between status checks of the waiting page
POLLING_FRESH = 15          # a browser that checked this recently counts as waiting
COOKIE_LIFETIME = max(1, min(EXPIRATION_TIME, COOKIE_MAX_AGE))

HOST_COOKIE = '__Host-ts'
SESSION_COOKIE = '__Host-ts_session'
PENDING_COOKIE = '__Host-ts_pending'

# --------------------------------------------------------------------------
# State (in memory only; cleared on restart)
# --------------------------------------------------------------------------

state_lock = threading.Lock()
approved = {}        # ip (canonical str) -> {'expiry', 'token'} (token allows revoking)
pending = {}         # ip -> {'token', 'created', 'code'}
last_request = {}    # rate-limit key -> timestamp
notify_times = deque()
server_ip = None     # canonical str or None
# Set once the first server IP check has finished (successfully or not)
server_ip_ready = threading.Event()
INITIAL_SERVER_IP_WAIT = 15  # max seconds a request waits for that first check

# COOKIE_AUTH only
polls = {}             # pending cookie value -> what the waiting browser may collect
handshake_codes = {}   # one-time code -> {'host', 'session' payload, 'created'}
cookie_approvals = {}  # sha256(approval token) -> browser approval (saved to DATA_DIR)
revoked = {}           # sid -> exp of revoked browser approvals (saved to DATA_DIR)
persist_lock = threading.Lock()   # taken BEFORE state_lock, never while holding it

# --------------------------------------------------------------------------
# Notifications
# --------------------------------------------------------------------------

apobj = apprise.Apprise(asset=apprise.AppriseAsset(storage_mode=apprise.PersistentStoreMode.MEMORY))
if APPRISE_NOTIFICATION_URL != "unset":
    try:
        apobj.add(APPRISE_NOTIFICATION_URL)
    except Exception as e:
        app.logger.error(f"Failed to add Apprise notification url: {e}")


def send_notification(message):
    try:
        if APPRISE_NOTIFICATION_URL != "unset":
            return bool(apobj.notify(body=message))
        return False
    except Exception as e:
        app.logger.error(f"Failed to send notification: {e}")
        return False

# --------------------------------------------------------------------------
# GeoIP (optional)
# --------------------------------------------------------------------------


# (database_type prefix, text before link, link text, url). DB-IP's licence asks
# for a link back on pages showing results; MaxMind requires this notice.
ATTRIBUTIONS = (
    ('DBIP', '', 'IP Geolocation by DB-IP', 'https://db-ip.com/'),
    ('GeoLite2', 'This product includes GeoLite2 data created by MaxMind, available from ',
     'maxmind.com', 'https://www.maxmind.com'),
)


class MMDB:
    """
    A .mmdb file that is reopened when it changes on disk (e.g. a monthly
    update replacing the file). Missing files are retried.
    """

    def __init__(self, path, label, download_kind=None):
        self.path, self.label = path, label
        self.download_kind = download_kind   # 'country'/'asn' if we download it ourselves
        self.reader, self.attribution = None, None
        # False = missing file already reported; downloaded files appear later, don't warn
        self.mtime = False if download_kind else None
        self.lock = threading.Lock()
        self.reload_if_changed()

    def reload_if_changed(self):
        try:
            mtime = os.stat(self.path).st_mtime
        except OSError as e:
            if self.mtime is not False:   # log once until the file appears
                app.logger.warning(f"GeoIP {self.label} database {self.path} not available: {e}")
                self.mtime = False
            return
        if mtime == self.mtime:
            return
        try:
            reader = maxminddb.open_database(self.path)
        except Exception as e:
            app.logger.error(f"GeoIP {self.label} database {self.path} could not be opened: {e}")
            self.mtime = mtime   # don't retry until the file changes again
            return
        meta = reader.metadata()
        attribution = next((a[1:] for a in ATTRIBUTIONS if str(meta.database_type).startswith(a[0])), None)
        with self.lock:
            old, self.reader, self.mtime, self.attribution = self.reader, reader, mtime, attribution
        if old is not None:
            old.close()
        app.logger.info(f"GeoIP {self.label} database loaded: {self.path} "
                        f"({meta.database_type}, built {time.strftime('%Y-%m-%d', time.gmtime(meta.build_epoch))})")

    def get(self, ip):
        with self.lock:
            if self.reader is None:
                return None
            try:
                return self.reader.get(ip)
            except Exception as e:
                app.logger.warning(f"GeoIP {self.label} lookup for {ip} failed: {e}")
                return None


def make_db(path, label, kind):
    if path:
        return MMDB(path, label)
    if GEOIP_DOWNLOAD:
        return MMDB(os.path.join(GEOIP_DIR, f"dbip-{kind}-lite.mmdb"), label, download_kind=kind)
    return None


geo_country = make_db(GEOIP_COUNTRY_DB, 'country', 'country')
geo_asn = make_db(GEOIP_ASN_DB, 'ASN', 'asn')
GEO_DBS = [db for db in (geo_country, geo_asn) if db is not None]


def geo_attributions():
    """Attribution links for the databases in use (deduplicated, in order)."""
    result = []
    for db in GEO_DBS:
        if db.attribution and db.attribution not in result:
            result.append(db.attribution)
    return [{'prefix': p, 'text': t, 'url': u} for p, t, u in result]


def db_build_month(path):
    """'YYYY-MM' the .mmdb file was built, or None if missing/unreadable."""
    try:
        with maxminddb.open_database(path) as reader:
            return time.strftime('%Y-%m', time.gmtime(reader.metadata().build_epoch))
    except Exception:
        return None


def download_dbip(db):
    """
    Make sure db.path holds this month's DB-IP Lite file. DB-IP publishes once a
    month; early in the month the new file may not exist yet, in which case the
    existing file is kept (or last month's is fetched if there is none).
    Returns True if the file is current.
    """
    now = time.gmtime()
    month = time.strftime('%Y-%m', now)
    if db_build_month(db.path) == month:
        return True
    prev = f"{now.tm_year - 1}-12" if now.tm_mon == 1 else f"{now.tm_year}-{now.tm_mon - 1:02d}"

    for m in (month, prev):
        if m == prev and os.path.exists(db.path):
            return False   # keep the file we have, try the new month again later
        url = DBIP_URL.format(kind=db.download_kind, month=m)
        tmp = f"{db.path}.tmp"
        try:
            os.makedirs(os.path.dirname(db.path), exist_ok=True)
            with requests.get(url, stream=True, timeout=(10, 60),
                              headers={'User-Agent': 'TraefikShaper'}) as resp:
                if resp.status_code == 404:
                    continue
                resp.raise_for_status()
                inflate = zlib.decompressobj(16 + zlib.MAX_WBITS)   # gzip
                size = 0
                with open(tmp, 'wb') as f:
                    for chunk in resp.iter_content(1024 * 1024):
                        data = inflate.decompress(chunk)
                        size += len(data)
                        if size > GEOIP_MAX_SIZE:
                            raise ValueError("decompressed file too large")
                        f.write(data)
                    f.write(inflate.flush())
            expected = 'DBIP-Country' if db.download_kind == 'country' else 'DBIP-ASN'
            with maxminddb.open_database(tmp) as reader:
                db_type = str(reader.metadata().database_type)
            if not db_type.startswith(expected):
                raise ValueError(f"unexpected database type {db_type!r}")
            os.replace(tmp, db.path)
            app.logger.info(f"GeoIP: downloaded {url}")
            db.reload_if_changed()
            return m == month
        except Exception as e:
            app.logger.warning(f"GeoIP: download of {url} failed: {e}")
            return False
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
    app.logger.warning(f"GeoIP: no DB-IP {db.download_kind} database published for {month} or {prev}")
    return False


def geoip_download_loop():
    """Background thread: download on startup, then check every GEOIP_REFRESH_INTERVAL."""
    dbs = [db for db in GEO_DBS if db.download_kind]
    if not dbs:
        return
    while True:
        current = True
        for db in dbs:
            try:
                current = download_dbip(db) and current
            except Exception as e:
                app.logger.error(f"GeoIP: update error: {e}")
                current = False
        time.sleep(GEOIP_REFRESH_INTERVAL if current else min(GEOIP_RETRY_INTERVAL, GEOIP_REFRESH_INTERVAL))


def flag_emoji(iso_code):
    if len(iso_code) != 2 or not iso_code.isascii() or not iso_code.isalpha():
        return ''
    return ''.join(chr(0x1F1E6 + ord(c) - ord('A')) for c in iso_code.upper())


def geo_lookup(ip):
    """Return e.g. '🇺🇸 United States (US), AS15169 Google LLC' (or '🇺🇸 US, ...' when the
    database has no country names), or '' if unknown/disabled."""
    parts = []

    rec = geo_country.get(ip) if geo_country else None
    if isinstance(rec, dict):
        # MaxMind/DB-IP layout: {'country': {'iso_code', 'names'}};
        # ip-location-db layout: {'country_code': 'US'}
        country = rec.get('country') or rec.get('registered_country') or {}
        if not isinstance(country, dict):
            country = {}
        iso = str(country.get('iso_code') or rec.get('country_code') or '')
        name = str((country.get('names') or {}).get('en') or '')
        if iso or name:
            label = f"{name} ({iso})" if name and iso else (name or iso)
            parts.append(f"{flag_emoji(iso)} {label}".strip())

    rec = geo_asn.get(ip) if geo_asn else None
    if isinstance(rec, dict):
        asn = rec.get('autonomous_system_number')
        org = str(rec.get('autonomous_system_organization') or '')
        if asn or org:
            parts.append(f"AS{asn} {org}".strip() if asn else org)

    return ', '.join(parts)


def describe_ip(ip, geo):
    return f"{ip} [{geo}]" if geo else ip

# --------------------------------------------------------------------------
# IP helpers
# --------------------------------------------------------------------------


def parse_ip(value):
    """Return canonical IP string, or None if value is not a single IP."""
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def rate_limit_key(ip):
    """IPv4: the address. IPv6: its /64, since one client controls a whole /64."""
    addr = ipaddress.ip_address(ip)
    if addr.version == 6:
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


def parse_networks(raw):
    """Parse a comma-separated list of IPs/CIDRs, skipping invalid entries."""
    result = []
    if not raw:
        return result
    for item in raw.split(','):
        item = item.strip()
        if not item:
            continue
        try:
            result.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            app.logger.error(f"Ignoring invalid IP/CIDR '{item}'")
    return result


def build_base_networks():
    if os.getenv('DEFAULT_PRIVATE_CLASS_SOURCE_RANGE') == "True":
        base = '127.0.0.1/32,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16'
    else:
        base = '127.0.0.1/32'
    return parse_networks(base) + parse_networks(os.getenv('WHITELISTED_IPS', None))


BASE_NETWORKS = build_base_networks()
EXCLUDED_NETWORKS = parse_networks(EXCLUDED_IPS)


def get_client_ip():
    """
    Determine the client IP from X-Forwarded-For.

    Both Traefik's reverse proxy (knock/approve requests) and its forwardAuth
    middleware (/auth requests) append the address of the TCP peer as the last
    X-Forwarded-For entry. The entries before it are the header Traefik
    received, which only exist if Traefik trusts them.
    """
    xff = request.headers.get('X-Forwarded-For')
    if not xff:
        # Behind Traefik the TCP peer is always Traefik itself, never the
        # client, so there is nothing safe to fall back to.
        app.logger.warning(f"Request from {request.remote_addr} without X-Forwarded-For; refusing")
        return None

    entries = [e.strip() for e in xff.split(',') if e.strip()]
    if not entries:
        return None
    received = entries[:-1]

    if EXCLUDED_NETWORKS:
        for entry in reversed(received):
            ip = parse_ip(entry)
            if ip is None:
                return None
            if not any(ipaddress.ip_address(ip) in n for n in EXCLUDED_NETWORKS):
                return ip
        return None

    if IPSTRATEGY_DEPTH > 0:
        if IPSTRATEGY_DEPTH > len(received):
            return None
        return parse_ip(received[-IPSTRATEGY_DEPTH])

    return parse_ip(entries[-1])


def wait_for_initial_server_ip():
    """
    Right after startup the server IP isn't known yet. Instead of wrongly
    denying it, hold the request until the first check is done (or times out).
    Must be called WITHOUT state_lock held.
    """
    if ALLOW_SERVER_IP and not server_ip_ready.is_set():
        server_ip_ready.wait(INITIAL_SERVER_IP_WAIT)


def is_approvable(ip):
    return ALLOW_PRIVATE_APPROVALS or ipaddress.ip_address(ip).is_global


def is_allowed(ip):
    """Must be called with state_lock held."""
    if ip in approved and approved[ip]['expiry'] >= time.time():
        return True
    if ip == server_ip:
        return True
    addr = ipaddress.ip_address(ip)
    return any(addr in n for n in BASE_NETWORKS)

# --------------------------------------------------------------------------
# Cookie approvals (COOKIE_AUTH)
# --------------------------------------------------------------------------

_HOST_RE = re.compile(r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$')


def normalize_host(value):
    """Lower-case DNS name without port or trailing dot, or None if not a valid name."""
    if not value:
        return None
    host = value.strip().lower()
    if host.startswith('['):     # IP literals are not supported
        return None
    if ':' in host:
        host, _, port = host.rpartition(':')
        if not port.isdigit():
            return None
    host = host.rstrip('.')
    if not host or len(host) > 253 or not _HOST_RE.match(host):
        return None
    return host


def safe_path(path):
    """A local path to redirect to: '/...' but not '//host' or '/\\host'."""
    return (isinstance(path, str) and path.startswith('/') and not path.startswith('//')
            and '\\' not in path and not any(ord(c) < 0x21 or ord(c) == 0x7f for c in path))


def parse_rd(raw):
    """
    'host' or 'https://host/path?query' -> (host, path), or None if invalid.
    The host is NOT checked against COOKIE_ALLOWED_HOSTS here.
    """
    if not raw or len(raw) > 2048:
        return None
    if '://' in raw:
        try:
            parts = urlsplit(raw)
        except ValueError:
            return None
        if parts.scheme not in ('http', 'https') or parts.username or parts.password:
            return None
        host = normalize_host(parts.netloc)
        path = parts.path or '/'
        if parts.query:
            path += '?' + parts.query
    else:
        host, path = normalize_host(raw), '/'
    if host is None or not safe_path(path):
        return None
    return host, path


SHAPERDOMAIN = normalize_host(urlsplit(APPURL).netloc)
COOKIE_SCHEME = urlsplit(APPURL).scheme or 'https'
KNOCK_BASE = GRANT_HTTP_ENDPOINT.rstrip('/')
STATUS_PATH = KNOCK_BASE + '/status'
SSO_PATH = KNOCK_BASE + '/sso'
CB_PATH = KNOCK_BASE + '/cb'


def parse_allowed_hosts(raw):
    hosts = set()
    for item in raw.split(','):
        if not item.strip():
            continue
        host = normalize_host(item)
        if host is None:
            app.logger.error(f"Ignoring invalid host '{item.strip()}' in COOKIE_ALLOWED_HOSTS")
        else:
            hosts.add(host)
    return frozenset(hosts)


COOKIE_ALLOWED_HOSTS = parse_allowed_hosts(COOKIE_ALLOWED_HOSTS_RAW)


def is_listed(host):
    return host is not None and host in COOKIE_ALLOWED_HOSTS


def b64e(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def b64d(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


SIGNING_KEY = None   # (kid, key bytes) used for new cookies
VERIFY_KEYS = {}     # kid -> key bytes, signing key plus older keys still accepted


def load_keys():
    """
    COOKIE_SECRET_FILE holds one key per line (at least 32 characters each;
    lines starting with # are ignored). The first key signs new cookies, the
    others are only accepted, which allows rotating keys without logging
    everybody out. The file is generated with one random key if missing.
    """
    global SIGNING_KEY
    path = COOKIE_SECRET_FILE
    if not os.path.exists(path):
        try:
            os.makedirs(os.path.dirname(path) or '.', mode=0o700, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as f:
                f.write(secrets.token_hex(32) + '\n')
            app.logger.info(f"Generated a new cookie signing key in {path}")
        except OSError as e:
            fatal(f"Cannot create cookie signing key {path}: {e}. Mount a volume writable by "
                  f"UID {os.getuid()} at {DATA_DIR} (or set COOKIE_SECRET_FILE).")
    try:
        st = os.stat(path)
        if st.st_mode & 0o077:
            fatal(f"Cookie signing key {path} is accessible by group/other users "
                  f"(mode {oct(st.st_mode & 0o777)}); chmod 600 it.")
        with open(path, 'r', encoding='utf-8') as f:
            lines = [ln.strip() for ln in f.read().splitlines()]
    except OSError as e:
        fatal(f"Cannot read cookie signing key {path}: {e}")
    keys = [ln.encode() for ln in lines if ln and not ln.startswith('#')]
    if not keys:
        fatal(f"Cookie signing key file {path} contains no key")
    for key in keys:
        if len(key) < 32:
            fatal(f"Every key in {path} must be at least 32 characters long")
        VERIFY_KEYS[hashlib.sha256(key).hexdigest()[:8]] = key
    kid = hashlib.sha256(keys[0]).hexdigest()[:8]
    SIGNING_KEY = (kid, keys[0])


def _mac(key, message):
    return b64e(hmac.new(key, message.encode(), hashlib.sha256).digest())


def sign_token(payload):
    kid, key = SIGNING_KEY
    body = b64e(json.dumps(payload, separators=(',', ':'), sort_keys=True).encode())
    message = f"v1.{kid}.{body}"
    return f"{message}.{_mac(key, message)}"


def verify_token(value):
    """Payload of a valid, unexpired, unrevoked cookie value, else None."""
    if not value or len(value) > 4096:
        return None
    parts = value.split('.')
    if len(parts) != 4 or parts[0] != 'v1':
        return None
    key = VERIFY_KEYS.get(parts[1])
    if key is None:
        return None
    if not hmac.compare_digest(_mac(key, '.'.join(parts[:3])).encode(), parts[3].encode()):
        return None
    try:
        payload = json.loads(b64d(parts[2]))
        exp, iat = int(payload['exp']), int(payload['iat'])
        sid = str(payload['sid'])
    except Exception:
        return None
    if min(exp, iat + COOKIE_MAX_AGE) < time.time():
        return None
    if sid in revoked:
        return None
    return payload


def read_cookie(name, typ, host, ip, require_ip=False):
    """Validated payload of request cookie `name` issued for `host`, else None."""
    payload = verify_token(request.cookies.get(name))
    if payload is None or payload.get('typ') != typ or payload.get('host') != host:
        return None
    if (require_ip or payload.get('mode') == 'both') and (ip is None or payload.get('ip') != ip):
        return None
    return payload


def cookie_payload(typ, host, approval):
    return {'typ': typ, 'host': host, 'sid': approval['sid'], 'mode': approval['mode'],
            'ip': approval['ip'], 'iat': int(approval['iat']), 'exp': int(approval['exp'])}


def set_auth_cookie(response, name, payload):
    max_age = max(1, int(min(payload['exp'], payload['iat'] + COOKIE_MAX_AGE) - time.time()))
    response.set_cookie(name, sign_token(payload), max_age=max_age, path='/',
                        secure=True, httponly=True, samesite='Lax')
    return response


def clear_cookie(response, name):
    response.delete_cookie(name, path='/', secure=True, httponly=True, samesite='Lax')
    return response


def token_key(token):
    return hashlib.sha256(token.encode()).hexdigest()


def approvals_file():
    return os.path.join(DATA_DIR, 'approvals.json')


def revoked_file():
    return os.path.join(DATA_DIR, 'revoked.json')


def write_json(path, data):
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def persist_state():
    """
    Save browser approvals (so revoke links survive restarts) and revocations
    (so revoked cookies stay revoked). Call WITHOUT state_lock held.
    Returns False if saving failed.
    """
    with persist_lock:
        with state_lock:
            approvals_snapshot = dict(cookie_approvals)
            revoked_snapshot = dict(revoked)
        try:
            write_json(revoked_file(), revoked_snapshot)
            write_json(approvals_file(), approvals_snapshot)
            return True
        except Exception as e:
            app.logger.error(f"Saving cookie approval state to {DATA_DIR} failed: {e}")
            return False


def load_state():
    now = time.time()
    path = revoked_file()
    if os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            revoked.update({str(s): float(e) for s, e in data.items() if float(e) >= now})
        except Exception as e:
            # Starting without it would bring revoked sessions back
            fatal(f"Cannot load {path}: {e}. Fix or delete it (deleting un-revokes sessions; "
                  f"replace the signing key too to log everybody out).")
    path = approvals_file()
    if os.path.exists(path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            cookie_approvals.update({k: v for k, v in data.items() if float(v['exp']) >= now})
        except Exception as e:
            app.logger.error(f"Cannot load {path}: {e}; revoke links of existing browser "
                             "approvals won't work (the cookies stay valid until they expire)")


def init_cookie_auth():
    if COOKIE_SCOPE not in ('host', 'all'):
        fatal(f"COOKIE_SCOPE must be 'host' or 'all', not {COOKIE_SCOPE!r}")
    if DEFAULT_APPROVAL_MODE not in ('', 'ip', 'cookie', 'both'):
        fatal(f"DEFAULT_APPROVAL_MODE must be ip, cookie or both, not {DEFAULT_APPROVAL_MODE!r}")
    if SHAPERDOMAIN is None:
        fatal(f"APPURL {APPURL!r} must contain a host name to use COOKIE_AUTH")
    if not KNOCK_BASE or KNOCK_BASE in ('/auth', '/approve', '/healthz'):
        fatal("GRANT_HTTP_ENDPOINT must be a secret path to use COOKIE_AUTH")
    if COOKIE_AUTO_REDIRECT:
        if COOKIE_SCOPE != 'all':
            app.logger.warning("COOKIE_AUTO_REDIRECT only works with COOKIE_SCOPE=all; ignoring it")
        bad = ('/', '/auth', '/approve', '/healthz')
        if (COOKIE_REDIRECT_PATH in bad or COOKIE_REDIRECT_PATH.startswith('/auth/')
                or COOKIE_REDIRECT_PATH == KNOCK_BASE or COOKIE_REDIRECT_PATH.startswith(KNOCK_BASE + '/')):
            fatal(f"COOKIE_REDIRECT_PATH {COOKIE_REDIRECT_PATH!r} collides with another endpoint "
                  "(and must never be the secret knock path)")
    if not COOKIE_ALLOWED_HOSTS:
        app.logger.warning("COOKIE_AUTH is on but COOKIE_ALLOWED_HOSTS is empty: "
                           "only IP approvals will be offered")
    if not COOKIE_SCHEME == 'https':
        app.logger.warning("APPURL is not https: browsers only keep the __Host- cookies on https "
                           "(or on localhost)")
    load_keys()
    load_state()
    app.logger.info(f"Cookie approvals enabled (scope: {COOKIE_SCOPE}, "
                    f"{len(COOKIE_ALLOWED_HOSTS)} allowed host(s), {len(cookie_approvals)} active, "
                    f"{len(revoked)} revoked)")


if COOKIE_AUTH:
    init_cookie_auth()

# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------

PAGE_STYLE = """
<style>
    body { font-family: Arial, sans-serif; background-color: #f4f4f4; padding: 20px; }
    .container { max-width: 600px; margin: auto; background-color: #fff; border-radius: 5px;
                 padding: 20px; box-shadow: 0 2px 5px rgba(0, 0, 0, 0.1); }
    h1 { color: #333; }
    p { color: #555; margin-bottom: 20px; }
    .highlight { background-color: #ffffcc; padding: 5px; font-weight: bold; }
    button { font-size: 1.1em; padding: 10px 20px; cursor: pointer; }
    button.danger { background-color: #c62828; color: #fff; border: none; border-radius: 4px; }
    form button + button { margin-left: 10px; }
    .notice { background-color: #e8f5e9; color: #1b5e20; padding: 10px; border-radius: 4px; }
    .hint { font-size: 0.9em; color: #888; }
    .buttons { display: flex; flex-wrap: wrap; gap: 10px; }
    form.buttons button + button { margin-left: 0; }
    button.primary { background-color: #1565c0; color: #fff; border: none; border-radius: 4px; }
</style>
"""

REQUEST_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Approval Required</title>
    {% if refresh %}<meta http-equiv="refresh" content="{{ interval }};url={{ refresh }}">{% endif %}
""" + PAGE_STYLE + """
</head>
<body>
    <div class="container">
        <h1>Approval Required</h1>
        <p>Your request requires approval. Please wait while we process your request.</p>
        <p>Validation code: <span class="highlight">{{ code }}</span></p>
        <p>An administrator will review your request shortly.</p>
    </div>
</body>
</html>
"""

CONFIRM_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Confirm Approval</title>
""" + PAGE_STYLE + """
</head>
<body>
    <div class="container">
        <h1>Approve access?</h1>
        <p>IP address: <span class="highlight">{{ ip }}</span></p>
        {% if geo %}<p>Location / network: {{ geo }}</p>{% endif %}
        <p>Validation code: <span class="highlight">{{ code }}</span></p>
        {% if cookie %}
        {% if scope %}<p>Requested access to: <span class="highlight">{{ scope }}</span></p>{% endif %}
        {% if cookie_note %}<p class="hint">{{ cookie_note }}</p>{% endif %}
        <p class="hint">Visitor's browser: {{ polling }}</p>
        <p>An IP approval lasts {{ expiration }} seconds{% if cookie_ok %}, a browser approval {{ cookie_lifetime }} seconds{% endif %}.</p>
        <form method="post" action="{{ action }}" class="buttons">
            <input type="hidden" name="ip" value="{{ ip }}">
            <input type="hidden" name="token" value="{{ token }}">
            <button type="submit" name="action" value="approve"{% if default == 'ip' %} class="primary" autofocus{% endif %}>Approve IP</button>
            {% if cookie_ok %}
            <button type="submit" name="action" value="approve_cookie"{% if default == 'cookie' %} class="primary" autofocus{% endif %}>Approve this browser</button>
            <button type="submit" name="action" value="approve_both"{% if default == 'both' %} class="primary" autofocus{% endif %}>Approve this browser from this IP</button>
            {% endif %}
            <button type="submit" name="action" value="reject" class="danger">Reject</button>
        </form>
        {% else %}
        <p>Access will be granted for {{ expiration }} seconds.</p>
        <form method="post" action="{{ action }}">
            <input type="hidden" name="ip" value="{{ ip }}">
            <input type="hidden" name="token" value="{{ token }}">
            <button type="submit" name="action" value="approve">Approve</button>
            <button type="submit" name="action" value="reject" class="danger">Reject</button>
        </form>
        {% endif %}
        {% if geo and attributions %}<p class="hint">{% for a in attributions %}{{ a.prefix }}<a href="{{ a.url }}" rel="noreferrer">{{ a.text }}</a>{% if not loop.last %} · {% endif %}{% endfor %}</p>{% endif %}
    </div>
</body>
</html>
"""

REVOKE_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Access Active</title>
""" + PAGE_STYLE + """
</head>
<body>
    <div class="container">
        {% if notice %}<p class="notice">{{ notice }}</p>{% endif %}
        <h1>Access active</h1>
        {% if what %}<p>Approved: <span class="highlight">{{ what }}</span></p>{% endif %}
        <p>IP address: <span class="highlight">{{ ip }}</span></p>
        {% if geo %}<p>Location / network: {{ geo }}</p>{% endif %}
        <p>Allowed until {{ until }} ({{ remaining }} left).</p>
        <form method="post" action="{{ action }}">
            <input type="hidden" name="ip" value="{{ ip }}">
            <input type="hidden" name="token" value="{{ token }}">
            <button type="submit" name="action" value="revoke" class="danger">Revoke access</button>
        </form>
        <p class="hint">Open the approval link again any time before expiry to revoke.</p>
        {% if geo and attributions %}<p class="hint">{% for a in attributions %}{{ a.prefix }}<a href="{{ a.url }}" rel="noreferrer">{{ a.text }}</a>{% if not loop.last %} · {% endif %}{% endfor %}</p>{% endif %}
    </div>
</body>
</html>
"""

MESSAGE_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ title }}</title>
""" + PAGE_STYLE + """
</head>
<body>
    <div class="container">
        <h1>{{ title }}</h1>
        <p>{{ text }}</p>
        {% if link %}<p><a href="{{ link }}">Continue</a></p>{% endif %}
    </div>
</body>
</html>
"""

CODE_WORDS = (
    'amber', 'anchor', 'apple', 'arrow', 'aspen', 'badger', 'bamboo', 'basil',
    'beacon', 'birch', 'bison', 'canyon', 'cedar', 'cherry', 'cobalt', 'comet',
    'copper', 'coral', 'cotton', 'crane', 'delta', 'desert', 'eagle', 'ember',
    'falcon', 'fern', 'forest', 'garnet', 'ginger', 'glacier', 'granite', 'harbor',
    'hazel', 'heron', 'island', 'ivory', 'jasper', 'juniper', 'kettle', 'lagoon',
    'lemon', 'lilac', 'lotus', 'maple', 'marble', 'meadow', 'mango', 'nectar',
    'ocean', 'olive', 'onyx', 'orchid', 'otter', 'pebble', 'pepper', 'pine',
    'quartz', 'raven', 'river', 'saffron', 'salmon', 'tiger', 'tulip', 'walnut',
)


def random_code():
    return f"{secrets.choice(CODE_WORDS)}-{secrets.choice(CODE_WORDS)}"


# Pages use only inline <style> and forms posting to APPURL; nothing else may load.
_appurl = urlsplit(APPURL)
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; style-src 'unsafe-inline'; "
    f"form-action 'self' {_appurl.scheme}://{_appurl.netloc}; "
    "frame-ancestors 'none'; base-uri 'none'"
)


@app.after_request
def security_headers(response):
    response.headers['Content-Security-Policy'] = CONTENT_SECURITY_POLICY
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Robots-Tag'] = 'noindex, nofollow'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    return response


AUTH_METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']


def deny():
    """The neutral answer for anything not allowed: same as a denied app request."""
    return REJECT_TEXT, 403, {'Content-Type': 'text/plain; charset=utf-8'}


def check_access(kind):
    """
    kind: 'any' (/auth: whatever the admin approved), 'ip' (/auth/ip),
    'cookie' (/auth/cookie: valid cookie only), 'both' (/auth/both: valid
    cookie used from the IP it was issued to). Without COOKIE_AUTH only
    'any' is served, and only IPs are checked.
    """
    ip = get_client_ip()
    cookies = COOKIE_AUTH and kind != 'ip'
    if cookies:
        callback = forwarded_callback()
        if callback is not None:
            return callback
    if kind in ('any', 'ip') and ip is not None:
        wait_for_initial_server_ip()
        with state_lock:
            if is_allowed(ip):
                return '', 200
    if cookies:
        host = normalize_host(request.headers.get('X-Forwarded-Host'))
        if is_listed(host) and read_cookie(HOST_COOKIE, 'h', host, ip, require_ip=(kind == 'both')):
            return '', 200
        if auto_redirect_wanted():
            return auto_redirect(host)
    return deny()


@app.route('/auth', methods=AUTH_METHODS)
def auth():
    """forwardAuth endpoint. 2xx = let the request through, anything else = deny."""
    return check_access('any')


@app.route('/healthz', methods=['GET'])
def healthz():
    return 'ok', 200


def forwarded_callback():
    """
    The handshake callback can also arrive through the app's forwardAuth, when
    the shaper router matches only the shaper host: /auth then sees it in
    X-Forwarded-Uri. Returns None if this isn't one.
    """
    uri = request.headers.get('X-Forwarded-Uri', '')
    if COOKIE_SCOPE != 'all' or not uri.startswith(CB_PATH):
        return None
    parts = urlsplit(uri)
    if parts.path != CB_PATH:
        return None
    args = {k: v[0] for k, v in parse_qs(parts.query).items()}
    return handshake_callback(normalize_host(request.headers.get('X-Forwarded-Host')), args)


def auto_redirect_wanted():
    if not (COOKIE_AUTO_REDIRECT and COOKIE_SCOPE == 'all'):
        return False
    method = request.headers.get('X-Forwarded-Method', request.method).upper()
    return method in ('GET', 'HEAD') and 'text/html' in request.headers.get('Accept', '')


def auto_redirect(host):
    """Send a denied browser to the (non-secret) SSO path on the shaper domain."""
    uri = request.headers.get('X-Forwarded-Uri') or '/'
    if host is None or host == SHAPERDOMAIN or not safe_path(uri) or uri.startswith(KNOCK_BASE):
        return deny()
    proto = request.headers.get('X-Forwarded-Proto', '').lower()
    if proto not in ('http', 'https'):
        proto = COOKIE_SCHEME
    return redirect(f"{APPURL}{COOKIE_REDIRECT_PATH}?" + urlencode({'rd': f"{proto}://{host}{uri}"}), 302)


def handshake_redirect(session, host, path):
    """Give the shaper session's holder a cookie for `host` (listed, checked by caller)."""
    code = secrets.token_urlsafe(32)
    with state_lock:
        handshake_codes[code] = {'host': host, 'session': session, 'created': time.time()}
    return redirect(f"{COOKIE_SCHEME}://{host}{CB_PATH}?" + urlencode({'code': code, 'rd': path}), 302)


def handshake_callback(host, args):
    """<host>/KNOCK/cb?code=...&rd=/path: swap a one-time code for the host cookie."""
    if COOKIE_SCOPE != 'all' or not is_listed(host):
        return deny()
    code = args.get('code') or ''
    with state_lock:
        entry = handshake_codes.pop(code, None)
    if (entry is None or time.time() - entry['created'] > HANDSHAKE_CODE_TTL
            or entry['host'] != host or entry['session']['sid'] in revoked):
        return deny()
    path = args.get('rd') or '/'
    if not safe_path(path):
        path = '/'
    return set_auth_cookie(redirect(path, 302), HOST_COOKIE, cookie_payload('h', host, entry['session']))


def sso():
    """KNOCK/sso (and COOKIE_REDIRECT_PATH): start the handshake for a session holder."""
    if normalize_host(request.host) != SHAPERDOMAIN:
        return deny()
    session = read_cookie(SESSION_COOKIE, 's', SHAPERDOMAIN, get_client_ip())
    rd = parse_rd(request.args.get('rd'))
    if session is None or rd is None or not is_listed(rd[0]):
        return deny()
    return handshake_redirect(session, *rd)


def knock_context():
    """
    COOKIE_AUTH knock: (early response or None, context). The context says
    which host the visitor wants and whether a browser approval is possible.
    """
    host = normalize_host(request.host)
    rd, rd_raw, note = None, None, None
    if COOKIE_SCOPE == 'all':
        if host != SHAPERDOMAIN:
            # Keep the pending and session cookies on the shaper domain
            return redirect(f"{APPURL}{GRANT_HTTP_ENDPOINT}?" + urlencode({'rd': host or ''}), 302), None
        rd_raw = request.args.get('rd')
        rd = parse_rd(rd_raw) if rd_raw is not None else None
        target = rd[0] if rd else None
        listed = is_listed(target)
        cookie_ok = rd_raw is None or listed
        if rd_raw is None:
            scope = 'all allowed hosts'
        elif listed:
            scope = f"all allowed hosts, starting with {target}"
        else:
            scope = target or 'an invalid host name'
    else:
        target = host if host != SHAPERDOMAIN else None
        listed = is_listed(target)
        cookie_ok = listed
        scope = target
        if target is None:
            note = 'The knock arrived on the shaper domain, which has no app behind it: IP approval only.'
    if not cookie_ok and note is None:
        note = (f"{target} is not in COOKIE_ALLOWED_HOSTS: IP approval only." if target
                else 'The requested host name is invalid: IP approval only.')
    return None, {'host': host, 'target': target, 'listed': listed, 'cookie_ok': cookie_ok,
                  'rd': rd, 'rd_raw': rd_raw, 'scope': scope, 'note': note}


def returning_visitor(ctx, ip):
    """Response for a browser that already holds a valid cookie, else None."""
    if COOKIE_SCOPE == 'host':
        if ctx['cookie_ok'] and read_cookie(HOST_COOKIE, 'h', ctx['host'], ip):
            return redirect('/', 302)
        return None
    session = read_cookie(SESSION_COOKIE, 's', SHAPERDOMAIN, ip)
    if session is None:
        return None
    if ctx['rd_raw'] is None:
        return message_page('Access active', 'This browser is already approved. Open the knock '
                            'address on the app you want to use.', 200)
    if ctx['rd'] and is_listed(ctx['rd'][0]):
        return handshake_redirect(session, *ctx['rd'])
    return deny()


def allowed_target(ctx):
    """Where a knock from an already-allowed IP is sent."""
    if ctx is not None and ctx['rd'] and ctx['listed']:
        return f"{COOKIE_SCHEME}://{ctx['rd'][0]}{ctx['rd'][1]}"
    return '/'


@app.route(GRANT_HTTP_ENDPOINT, methods=['GET'])
def request_access():
    ctx = None
    if COOKIE_AUTH:
        early, ctx = knock_context()
        if early is not None:
            return early

    ip = get_client_ip()
    if ip is None:
        return 'Could not determine your IP address.', 400

    if ctx is not None:
        early = returning_visitor(ctx, ip)
        if early is not None:
            return early

    if not is_approvable(ip):
        app.logger.warning(f"Refusing approval request from non-public IP {ip} "
                           "(proxy/gateway hiding the real client?)")
        return 'Access requests from this address are not allowed.', 403

    wait_for_initial_server_ip()
    now = time.time()
    key = rate_limit_key(ip)
    geo = geo_lookup(ip)   # outside the lock: local file read only

    with state_lock:
        if is_allowed(ip):
            return redirect(allowed_target(ctx))

        if ctx is not None:
            # Same browser knocking again while its request is pending: back to the waiting page
            poll = polls.get(request.cookies.get(PENDING_COOKIE) or '')
            if poll is not None and poll['host'] == ctx['host'] and poll['status'] == 'pending':
                return redirect(STATUS_PATH, 302)

        last = last_request.get(key)
        if last is not None and now - last < REQUEST_COOLDOWN:
            return 'You have already requested approval recently.', 403

        while notify_times and now - notify_times[0] > 3600:
            notify_times.popleft()
        if len(notify_times) >= MAX_NOTIFICATIONS_PER_HOUR:
            app.logger.warning(f"Notification cap reached; dropping request from {ip}")
            return 'Too many approval requests. Try again later.', 429

        last_request[key] = now
        notify_times.append(now)

        token = secrets.token_urlsafe(32)
        code = random_code()
        old = pending.get(ip)
        pending[ip] = {'token': token, 'created': now, 'code': code, 'geo': geo}

        if ctx is not None:
            if old is not None and old.get('poll'):
                polls.pop(old['poll'], None)
            pending_cookie = secrets.token_urlsafe(32)
            polls[pending_cookie] = {'host': ctx['host'], 'rd': ctx['rd'], 'code': code,
                                     'status': 'pending', 'created': now, 'last_seen': now}
            pending[ip].update(poll=pending_cookie, scope=ctx['scope'], note=ctx['note'],
                               cookie_ok=ctx['cookie_ok'])

    approval_link = f"{APPURL}/approve?" + urlencode({'ip': ip, 'token': token})
    where = ''
    if ctx is not None and (ctx['target'] or ctx['rd_raw'] is not None):
        where = f" for {ctx['target'] or 'an invalid host name'}"
        if not ctx['listed']:
            where += ' (not in COOKIE_ALLOWED_HOSTS, IP approval only)'
    message = f"Access request{where} from {ip} (code: {code})\n"
    if geo:
        message += f"{geo}\n"
    message += approval_link

    if send_notification(message):
        if ctx is None:
            return render_template_string(REQUEST_PAGE, code=code), 200
        response = make_response(render_template_string(
            REQUEST_PAGE, code=code, refresh=STATUS_PATH, interval=POLL_INTERVAL), 200)
        response.set_cookie(PENDING_COOKIE, pending_cookie, max_age=2 * PENDING_TTL, path='/',
                            secure=True, httponly=True, samesite='Lax')
        return response

    app.logger.info(f"Default notification channel failed. Here is the approval link via container logs: {approval_link}")
    return 'Approval required, but message to admin failed', 403


def continue_link(poll):
    """Where the visitor goes after an IP approval (never a host they didn't ask for)."""
    if COOKIE_SCOPE == 'host':
        return '/' if poll['host'] != SHAPERDOMAIN else None
    rd = poll['rd']
    if rd and is_listed(rd[0]):
        return f"{COOKIE_SCHEME}://{rd[0]}{rd[1]}"
    return None


def knock_status():
    """KNOCK/status: the waiting page, polled by the browser that knocked."""
    host = normalize_host(request.host)
    pending_cookie = request.cookies.get(PENDING_COOKIE) or ''
    now = time.time()
    with state_lock:
        poll = polls.get(pending_cookie)
        if poll is None or poll['host'] != host:
            poll = None
        elif poll['status'] == 'pending':
            if now - poll['created'] <= PENDING_TTL:
                poll['last_seen'] = now
                return render_template_string(REQUEST_PAGE, code=poll['code'], refresh=STATUS_PATH,
                                              interval=POLL_INTERVAL), 200
            del polls[pending_cookie]
            poll = dict(poll, status='expired')
        else:
            del polls[pending_cookie]   # an outcome is collected only once

    status = poll['status'] if poll else None
    if status in ('cookie', 'both') and poll['approval']['sid'] in revoked:
        status = 'revoked'

    if status is None:
        response = message_page('No pending request', 'This browser has no pending access request. '
                                'It may have expired. Knock again.', 403)
    elif status == 'ip':
        response = message_page('Access approved', 'Your IP address was approved.', 200,
                                link=continue_link(poll))
    elif status == 'rejected':
        response = message_page('Request rejected', 'Your access request was rejected.', 403)
    elif status == 'expired':
        response = message_page('Request expired', 'Your access request expired. Knock again.', 403)
    elif status == 'revoked':
        response = message_page('Access revoked', 'This approval was revoked.', 403)
    elif COOKIE_SCOPE == 'host':
        response = set_auth_cookie(redirect('/', 302), HOST_COOKIE,
                                   cookie_payload('h', host, poll['approval']))
    else:
        session = cookie_payload('s', SHAPERDOMAIN, poll['approval'])
        rd = poll['rd']
        if rd and is_listed(rd[0]):
            response = handshake_redirect(session, *rd)
        else:
            response = make_response(message_page(
                'Access approved', 'This browser was approved. Open the knock address on the app '
                'you want to use.', 200))
        set_auth_cookie(response, SESSION_COOKIE, session)
    return clear_cookie(make_response(response), PENDING_COOKIE)


def lookup_pending(ip_raw, token):
    """Return (ip, entry) for a valid, unexpired pending request. Hold state_lock."""
    ip = parse_ip(ip_raw)
    if ip is None or not token:
        return None, None
    entry = pending.get(ip)
    if entry is None:
        return None, None
    if time.time() - entry['created'] > PENDING_TTL:
        pending.pop(ip, None)
        return None, None
    if not hmac.compare_digest(entry['token'].encode(), token.encode()):
        return None, None
    return ip, entry


def lookup_approved(ip_raw, token):
    """Return ip for an active approval created by this link's token. Hold state_lock."""
    ip = parse_ip(ip_raw)
    if ip is None or not token:
        return None
    entry = approved.get(ip)
    if entry is None or entry['expiry'] < time.time():
        return None
    if not hmac.compare_digest(entry['token'].encode(), token.encode()):
        return None
    return ip


def lookup_browser_approval(ip_raw, token):
    """Return (key, approval) for an active browser approval made by this link. Hold state_lock."""
    ip = parse_ip(ip_raw)
    if not COOKIE_AUTH or ip is None or not token:
        return None, None
    key = token_key(token)
    entry = cookie_approvals.get(key)
    if entry is None or entry['ip'] != ip or entry['exp'] < time.time():
        return None, None
    return key, entry


def describe_browser(approval):
    what = 'this browser from this IP' if approval['mode'] == 'both' else 'this browser'
    return f"{what} ({approval['scope']})" if approval.get('scope') else what


def decide_poll(entry, status, approval=None):
    """Tell the visitor's waiting page the outcome. Hold state_lock."""
    poll = polls.get(entry.get('poll') or '')
    if poll is not None:
        poll.update(status=status, approval=approval, decided=time.time())


def format_remaining(seconds):
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h}h {m:02d}m" if h else f"{m}m {s:02d}s"


def render_revoke_page(ip, notice=None):
    """Hold state_lock."""
    entry = approved[ip]
    return render_template_string(
        REVOKE_PAGE, ip=ip, token=entry['token'], notice=notice, geo=entry.get('geo', ''),
        attributions=geo_attributions(),
        until=time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(entry['expiry'])),
        remaining=format_remaining(entry['expiry'] - time.time()),
        action=f"{APPURL}/approve")


def render_browser_revoke_page(ip, token, entry, notice=None):
    """Hold state_lock."""
    return render_template_string(
        REVOKE_PAGE, ip=ip, token=token, notice=notice, geo=entry.get('geo', ''),
        attributions=geo_attributions(), what=describe_browser(entry),
        until=time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(entry['exp'])),
        remaining=format_remaining(entry['exp'] - time.time()),
        action=f"{APPURL}/approve")


def render_confirm_page(ip, entry):
    """Hold state_lock."""
    cookie = COOKIE_AUTH and 'poll' in entry
    polling = ''
    if cookie:
        poll = polls.get(entry['poll'])
        age = time.time() - poll['last_seen'] if poll else None
        if age is not None and age <= POLLING_FRESH:
            polling = f"waiting for your decision (checked {int(age)} s ago)"
        else:
            polling = ('not waiting' + (f" (last check {format_remaining(age)} ago)" if age is not None else '')
                       + '. A browser approval only reaches the visitor if they reopen the knock '
                       'address in the same browser (curl, apps and closed tabs never do).')
    return render_template_string(
        CONFIRM_PAGE, ip=ip, code=entry['code'], token=entry['token'], geo=entry['geo'],
        attributions=geo_attributions(), expiration=EXPIRATION_TIME, action=f"{APPURL}/approve",
        cookie=cookie, cookie_ok=entry.get('cookie_ok', False), scope=entry.get('scope'),
        cookie_note=entry.get('note'), polling=polling, default=DEFAULT_APPROVAL_MODE,
        cookie_lifetime=COOKIE_LIFETIME)


def message_page(title, text, status, link=None):
    return render_template_string(MESSAGE_PAGE, title=title, text=text, link=link), status


@app.route('/approve', methods=['GET'])
def approve_confirm():
    # GET never changes state: link previews / crawlers only see these pages.
    ip_raw, token = request.args.get('ip'), request.args.get('token')
    with state_lock:
        ip, entry = lookup_pending(ip_raw, token)
        if ip is not None:
            return render_confirm_page(ip, entry), 200

        # Same link, already approved and not expired: offer to revoke
        ip = lookup_approved(ip_raw, token)
        if ip is not None:
            return render_revoke_page(ip), 200

        _, entry = lookup_browser_approval(ip_raw, token)
        if entry is not None:
            return render_browser_revoke_page(entry['ip'], token, entry), 200

    return message_page('Link not valid', 'This link is invalid, expired or was already used.', 403)


@app.route('/approve', methods=['POST'])
def approve_post():
    action = request.form.get('action', 'approve')
    if action == 'revoke':
        return revoke_ip()
    if action == 'reject':
        return reject_ip()
    if COOKIE_AUTH and action in ('approve_cookie', 'approve_both'):
        return approve_browser('both' if action == 'approve_both' else 'cookie')
    return approve_ip()


def approve_ip():
    ip_raw, token = request.form.get('ip'), request.form.get('token')
    with state_lock:
        ip, entry = lookup_pending(ip_raw, token)
        if ip is None or not is_approvable(ip):
            return message_page('Link not valid', 'This link is invalid, expired or was already used.', 403)
        del pending[ip]
        geo = entry['geo']
        # Keep the token so the same link can revoke this approval
        approved[ip] = {'expiry': time.time() + EXPIRATION_TIME, 'token': token, 'geo': geo}
        decide_poll(entry, 'ip')

    app.logger.info(f"Approved {describe_ip(ip, geo)} for {EXPIRATION_TIME} seconds")
    notified = send_notification(f"✅ Whitelisted {describe_ip(ip, geo)} for {format_remaining(EXPIRATION_TIME)}.")
    notice = 'IP address approved.' + ('' if notified else ' (Notification failed.)')
    with state_lock:
        if lookup_approved(ip, token) is None:   # revoked/expired in the meantime
            return message_page('Approved', notice, 200)
        return render_revoke_page(ip, notice=notice), 200


def approve_browser(mode):
    """mode 'cookie': the browser that knocked; 'both': that browser, only from this IP."""
    ip_raw, token = request.form.get('ip'), request.form.get('token')
    now = time.time()
    with state_lock:
        ip, entry = lookup_pending(ip_raw, token)
        if ip is None or not entry.get('cookie_ok') or not is_approvable(ip):
            return message_page('Link not valid', 'This link is invalid, expired or was already used.', 403)
        del pending[ip]
        approval = {'sid': secrets.token_hex(16), 'mode': mode, 'ip': ip, 'iat': int(now),
                    'exp': int(now + COOKIE_LIFETIME), 'scope': entry.get('scope') or '',
                    'geo': entry['geo']}
        cookie_approvals[token_key(token)] = approval
        decide_poll(entry, mode, approval)

    saved = persist_state()
    what, geo = describe_browser(approval), approval['geo']
    app.logger.info(f"Approved {what} for {describe_ip(ip, geo)} for {COOKIE_LIFETIME} seconds")
    notified = send_notification(f"✅ Approved {what} for {describe_ip(ip, geo)} "
                                 f"for {format_remaining(COOKIE_LIFETIME)}.")
    notice = ('Browser approved. It gets its cookie on its next status check.'
              + ('' if notified else ' (Notification failed.)')
              + ('' if saved else ' (Saving to disk failed, see the log: the revoke link '
                                  'stops working after a restart.)'))
    with state_lock:
        _, current = lookup_browser_approval(ip, token)
        if current is None:   # revoked/expired in the meantime
            return message_page('Approved', notice, 200)
        return render_browser_revoke_page(ip, token, current, notice=notice), 200


def reject_ip():
    ip_raw, token = request.form.get('ip'), request.form.get('token')
    with state_lock:
        ip, entry = lookup_pending(ip_raw, token)
        if ip is None:
            return message_page('Link not valid', 'This link is invalid, expired or was already used.', 403)
        del pending[ip]   # the link stops working immediately
        geo = entry['geo']
        decide_poll(entry, 'rejected')

    app.logger.info(f"Rejected {describe_ip(ip, geo)}")
    send_notification(f"⛔ Rejected access request from {describe_ip(ip, geo)}.")
    return message_page('Request rejected', f'{ip} was not allowed. This link no longer works.', 200)


def revoke_ip():
    ip_raw, token = request.form.get('ip'), request.form.get('token')
    browser = None
    with state_lock:
        ip = lookup_approved(ip_raw, token)
        if ip is not None:
            geo = approved.pop(ip).get('geo', '')
        else:
            key, browser = lookup_browser_approval(ip_raw, token)
            if browser is None:
                return message_page('Link not valid', 'This approval is not active anymore.', 403)
            del cookie_approvals[key]
            revoked[browser['sid']] = browser['exp']
            ip, geo = browser['ip'], browser.get('geo', '')

    if browser is None:
        app.logger.info(f"Revoked {describe_ip(ip, geo)}")
        send_notification(f"🚫 Revoked access for {describe_ip(ip, geo)}.")
        return message_page('Access revoked', f'{ip} is no longer allowed.', 200)

    saved = persist_state()
    what = describe_browser(browser)
    app.logger.info(f"Revoked {what} for {describe_ip(ip, geo)}")
    send_notification(f"🚫 Revoked {what} for {describe_ip(ip, geo)}.")
    text = f'The browser approval for {ip} is no longer valid.'
    if not saved:
        text += (' Saving the revocation to disk FAILED (see the log): it is active now but '
                 'would be lost on a restart. Fix the volume, or rotate the signing key.')
    return message_page('Access revoked', text, 200)


if COOKIE_AUTH:
    app.add_url_rule('/auth/ip', 'auth_ip', lambda: check_access('ip'), methods=AUTH_METHODS)
    app.add_url_rule('/auth/cookie', 'auth_cookie', lambda: check_access('cookie'), methods=AUTH_METHODS)
    app.add_url_rule('/auth/both', 'auth_both', lambda: check_access('both'), methods=AUTH_METHODS)
    app.add_url_rule(STATUS_PATH, 'knock_status', knock_status, methods=['GET'])
    if COOKIE_SCOPE == 'all':
        app.add_url_rule(SSO_PATH, 'knock_sso', sso, methods=['GET'])
        app.add_url_rule(CB_PATH, 'knock_cb',
                         lambda: handshake_callback(normalize_host(request.host), request.args),
                         methods=['GET'])
        if COOKIE_AUTO_REDIRECT:
            app.add_url_rule(COOKIE_REDIRECT_PATH, 'auto_sso', sso, methods=['GET'])

    # Unknown paths (including /KNOCKxyz, which PathPrefix also matches) and wrong
    # methods get the same neutral answer as a denied app request.
    @app.errorhandler(404)
    @app.errorhandler(405)
    def neutral_not_found(_error):
        return deny()

# --------------------------------------------------------------------------
# Background maintenance
# --------------------------------------------------------------------------


def query_ip_service(url):
    try:
        resp = requests.get(url, timeout=SERVER_IP_CHECK_TIMEOUT,
                            headers={'User-Agent': 'curl/8', 'Accept': 'text/plain'})
        resp.raise_for_status()
        ip = parse_ip(resp.text)
        if ip and ipaddress.ip_address(ip).is_global:
            return ip
        app.logger.warning(f"Server IP check: {url} returned an unusable value: {resp.text[:64]!r}")
    except Exception as e:
        app.logger.warning(f"Server IP check: {url} failed: {e}")
    return None


def fetch_server_ip():
    """
    Ask services in order; return the first IP that SERVER_IP_MIN_AGREE
    services agree on. Failing or disagreeing services fall through to the next.
    """
    votes = {}
    for url in SERVER_IP_CHECK_URLS:
        ip = query_ip_service(url)
        if ip is None:
            continue
        votes[ip] = votes.get(ip, 0) + 1
        if votes[ip] >= SERVER_IP_MIN_AGREE:
            return ip
    app.logger.error(f"Server IP check: no {SERVER_IP_MIN_AGREE} services agreed (results: {votes}); keeping last known IP")
    return None


def maintenance_loop():
    global server_ip
    next_ip_check = 0

    while True:
        try:
            now = time.time()

            new_server_ip = None
            if ALLOW_SERVER_IP and SERVER_IP_CHECK_URLS and now >= next_ip_check:
                next_ip_check = now + SERVER_IP_CHECK_INTERVAL
                new_server_ip = fetch_server_ip()   # network call outside the lock

            with state_lock:
                # is_allowed() already checks expiry; this just cleans up and notifies
                expired = [(ip, a.get('geo', '')) for ip, a in approved.items() if a['expiry'] < now]
                for ip, _ in expired:
                    del approved[ip]

                for ip in [ip for ip, e in pending.items() if now - e['created'] > PENDING_TTL]:
                    del pending[ip]
                for key in [k for k, t in last_request.items() if now - t > REQUEST_COOLDOWN]:
                    del last_request[key]

                expired_browsers, cookie_state_changed = [], False
                if COOKIE_AUTH:
                    for pc in [pc for pc, p in polls.items()
                               if now - max(p['created'], p.get('decided', 0)) > PENDING_TTL]:
                        del polls[pc]
                    for code in [c for c, e in handshake_codes.items()
                                 if now - e['created'] > HANDSHAKE_CODE_TTL]:
                        del handshake_codes[code]
                    for key in [k for k, a in cookie_approvals.items() if a['exp'] < now]:
                        expired_browsers.append(cookie_approvals.pop(key))
                    stale = [sid for sid, exp in revoked.items() if exp < now]
                    for sid in stale:
                        del revoked[sid]
                    cookie_state_changed = bool(expired_browsers or stale)

                # Keep the last known server IP if the check failed
                if new_server_ip and new_server_ip != server_ip:
                    app.logger.info(f"Server public IP changed: {server_ip} -> {new_server_ip}")
                    server_ip = new_server_ip
            server_ip_ready.set()

            for ip, geo in expired:
                app.logger.info(f"Access for {describe_ip(ip, geo)} expired")
                send_notification(f"❌ Removed {describe_ip(ip, geo)} from whitelist. Access revoked.")

            if cookie_state_changed:
                persist_state()
            for a in expired_browsers:
                what, who = describe_browser(a), describe_ip(a['ip'], a.get('geo', ''))
                app.logger.info(f"Approval of {what} for {who} expired")
                send_notification(f"❌ Approval of {what} for {who} expired.")

            # Pick up updated database files (cheap stat() calls)
            for db in GEO_DBS:
                db.reload_if_changed()
        except Exception as e:
            app.logger.error(f"Maintenance loop error: {e}")
            server_ip_ready.set()   # never leave requests waiting on a broken check

        time.sleep(10)


if __name__ == '__main__':
    import sys
    import signal
    from waitress import serve

    # Running as PID 1 in a container: exit cleanly on `docker stop`
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    threading.Thread(target=maintenance_loop, daemon=True).start()
    threading.Thread(target=geoip_download_loop, daemon=True).start()
    # In the background: a slow notification must not delay opening the port
    # (until it's open, Traefik answers 500 for every protected request).
    startup_message = "⭐ TraefikShaper Enabled | whitelist reset ⭐"
    if COOKIE_AUTH:
        startup_message += f" ({len(cookie_approvals)} browser approval(s) kept)"
    threading.Thread(target=send_notification, args=(startup_message,), daemon=True).start()

    # Single process on purpose: all state lives in memory (browser approvals are
    # also saved to DATA_DIR, but pending requests and IP approvals are not).
    # clear_untrusted_proxy_headers=False: waitress would otherwise delete
    # X-Forwarded-For, and get_client_ip() parses it itself.
    serve(app, host='0.0.0.0', port=LISTEN_PORT, threads=SERVER_THREADS, ident=None,
          clear_untrusted_proxy_headers=False)
