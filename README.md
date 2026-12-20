# TraefikShaper (forwardAuth edition)

> **Based on [l4rm4nd/TraefikShaper](https://github.com/l4rm4nd/TraefikShaper)** by l4rm4nd,
> which came up with the idea of knock-and-approve IP allowlisting for Traefik through
> Apprise notifications. All credit for the concept goes to the original project. This
> version is a security-hardened rework of it.

### What's improved over the original

| Area | Original | This version |
|---|---|---|
| **Traefik integration** | Writes a dynamic config file loaded by Traefik's file provider. That file can define *any* router, so whoever controls the container controls your edge routing. | Uses a [`forwardAuth`](https://doc.traefik.io/traefik/middlewares/http/forwardauth/) middleware. The container writes no Traefik config and mounts nothing. |
| **IPv6** | Approved IPv6 addresses got `/32`, which allows a whole provider network | Exact-address matching for IPv4 and IPv6 |
| **Approve link** | A plain GET, so chat link previews could approve requests | GET shows a confirm page; only a POST button click approves |
| **Revoking** | Not possible | The confirm page has a **Reject** button that invalidates the link at once; after approving, the same link shows a **Revoke access** button until the approval expires |
| **Link tampering** | Expiry could be edited in the URL; tokens never expired; non-constant-time comparison | Expiry fixed server-side; tokens are 256-bit random, single-use, expire after `PENDING_TTL`, and compared in constant time |
| **Client IP** | Took the left-most `X-Forwarded-For` entry (client-controlled) without validation; unencoded in the approval link | Picks the IP the same way Traefik's ipStrategy does, validates it, URL-encodes links |
| **Proxy/gateway bypass** | Docs suggested allowing private ranges, which can let every IPv6 or proxied visitor through | Knocks from non-public IPs are refused; broad private ranges are discouraged |
| **Flooding** | Per-IP limit only (with IPv6, unlimited addresses); memory grew without bound | Rate limit per IP / IPv6 /64, a global hourly notification cap, and periodic cleanup |
| **Race conditions** | Unlocked read-modify-write of the config file could put expired IPs back | In-memory state under a lock, no file |
| **Shared or changing IPs** | Only IP approvals, so everyone behind the same NAT/CGNAT IP gets in, and roaming clients have to knock again | Optional [cookie approvals](#cookie-approvals-optional) (`COOKIE_AUTH`): the admin can approve the visitor's browser instead of, or bound to, the IP. Cookies are signed, scoped per host and survive restarts. |
| **Server's own IP** | Not available | Optional (`ALLOW_SERVER_IP`), with fallback IP services that must agree with each other |
| **Runtime** | Stale Python base, Flask development server, published port 5000 in the example | Shell-less Chainguard Python 3.15 image, pinned packages, waitress, non-root, read-only filesystem, healthcheck, internal port only |

---

Knock-to-access IP allowlisting for services behind [Traefik](https://traefik.io/).

A visitor opens a secret "knock" URL. The admin gets a notification (Telegram or any
other [Apprise](https://github.com/caronc/apprise) target) with an approval link. Once
the admin approves, the visitor's IP may reach the protected services for a limited time.

Optionally (`COOKIE_AUTH=True`), the admin can approve **the visitor's browser** instead:
it gets a signed cookie that works from any IP, or only from the approved IP. This helps
when many people share one IP (NAT, CGNAT, public Wi-Fi) or the visitor's IP keeps
changing. See [Cookie approvals](#cookie-approvals-optional).

Traefik asks TraefikShaper about every request to a protected router through a
`forwardAuth` middleware. Because TraefikShaper never writes Traefik configuration, a
compromise of this container cannot change Traefik routing.

---

## How it works

```
                 ┌──────────── every request to a protected router ────────────┐
                 │                                                             ▼
Visitor ──► Traefik ──forwardAuth──► TraefikShaper /auth ──► 200 allowed / 403 denied
                 │
                 └── /UNIQUEURL (knock) ──► TraefikShaper ──► Apprise ──► Admin
                                                                            │
Admin opens approval link ──► confirm page ──► [Approve] (POST) ──► IP allowed
                                           └──► [Reject]  (POST) ──► link invalidated
Admin opens same link again ──► [Revoke access] (POST) ──► IP removed
```

An IP is allowed if it is:

1. `127.0.0.1`, or in `WHITELISTED_IPS` (or in the private ranges if
   `DEFAULT_PRIVATE_CLASS_SOURCE_RANGE=True`),
2. the server's own public IP (if `ALLOW_SERVER_IP=True`), or
3. approved and not yet expired.

All state is in memory. **Restarting the container clears all approvals** and
invalidates all approval links that were already sent. (Exception: with the optional
[cookie approvals](#cookie-approvals-optional), approved browsers survive restarts.)

Optionally, the admin can approve the visitor's **browser** (a signed cookie) instead of the
IP. See [Cookie approvals](#cookie-approvals-optional).

### Approval flow

1. The visitor opens `https://DOMAIN/UNIQUEURL` and sees a validation code (e.g. `amber-falcon`).
2. The admin receives a message with the visitor's IP, the same code and an approval link.
3. Opening the link shows a **confirm page**. Nothing is approved until the admin clicks
   **Approve**, so link previews in chat apps can't approve anyone. Clicking **Reject**
   instead discards the request and the link stops working immediately.
4. After approving, the page shows a **Revoke access** button. The same link keeps working
   until the approval expires, and opening it again shows the revoke button.
5. When the approval expires or is revoked, the admin is notified and the link stops working.

---

## Files

| File | Purpose |
|---|---|
| `update_whitelist.py` | The application (Flask, served by waitress) |
| `Dockerfile`, `requirements.txt`, `.dockerignore` | Builds the image (shell-less `cgr.dev/chainguard/python` pinned by digest, pinned packages, non-root) |
| `docker-compose.yml` | Compose service definition, standalone or to merge into your stack |
| `traefik-forwardauth.yml` | Traefik dynamic config defining the `dynamic-ipwhitelist` middleware (file provider setup only; with Docker labels it isn't needed) |
| `.github/workflows/docker-publish.yml` | Builds the image, publishes it to GitHub Container Registry and creates GitHub Releases |
| `.github/workflows/security-scan.yml` | Weekly Trivy vulnerability scan of the released image, results in the Security tab |
| `.github/dependabot.yml` | Automatic update PRs for Actions, the base image and pip packages |

---

## Setup

### 1. Image

**Prebuilt (recommended):** multi-arch images (`linux/amd64`, `linux/arm64`) are published
to GitHub Container Registry:

```
ghcr.io/kkawkk/traefikshaper:latest
```

| Tag | Meaning |
|---|---|
| `latest` | The newest release (recommended) |
| `1.2.3`, `1.2`, `1` | A specific release, or the newest release within `1.2.x` / `1.x` |
| `edge` | Current `main` branch, unreleased. For testing only. |

**Build it yourself:** clone this repository and in `docker-compose.yml` replace the
`image:` line with `build: .`.

### 2. Compose service

Use `docker-compose.yml` from this repository, or merge its `traefikshaper` service into
your existing compose file. Fill in `APPURL`, `GRANT_HTTP_ENDPOINT` and
`APPRISE_NOTIFICATION_URL`.

Minimal template with the required settings:

```yaml
services:
  traefikshaper:
    image: ghcr.io/kkawkk/traefikshaper:latest
    container_name: traefikshaper   # must match the forwardAuth address
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    user: "1000:1000"
    read_only: true
    tmpfs:
      - /tmp
    expose:
      - 5000   # never publish with ports:
    # networks: [proxy]   # must share a network with Traefik
    environment:
      - APPURL=https://DOMAIN
      - GRANT_HTTP_ENDPOINT=/UNIQUEURL
      - APPRISE_NOTIFICATION_URL=tgram://SECRET
    volumes:
      - /etc/localtime:/etc/localtime:ro
      - /etc/timezone:/etc/timezone:ro
```

For optional settings (approval duration, server IP, GeoIP, reject text, …) see the
commented examples in [`docker-compose.yml`](docker-compose.yml) and the full list under
[Configuration](#configuration).

- TraefikShaper must be on the **same Docker network as Traefik**, so that `traefikshaper:5000` resolves.
- Use `expose:` only. **Never publish port 5000** with `ports:`.

Optional: make Traefik wait for TraefikShaper when the whole stack starts:

```yaml
  traefik:
    depends_on:
      traefikshaper:
        condition: service_healthy
```

### 3. Traefik configuration

Traefik needs two things:

- the **`dynamic-ipwhitelist` middleware**, which points to `http://traefikshaper:5000/auth`
- a **router for TraefikShaper itself**, so visitors can knock and you can approve

Choose **one** of the two ways below. Both work the same way.

The rules are the same either way:

- **Protected services** reference the middleware.
- **TraefikShaper's own router** must **not** use the middleware, otherwise nobody could
  knock. It should route only the knock path and `/approve`, never `/auth`.
- **With `COOKIE_AUTH=True`** the router also has to match the knock path on every
  protected host. Use the rule from [Router for TraefikShaper](#router-for-traefikshaper)
  instead of the one below.
- **Adjust to your setup:** replace `DOMAIN` and `UNIQUEURL`, and the entrypoint name
  (`websecure`) and certificate resolver (`letsencrypt`), with what your Traefik uses.

#### Option A: Docker labels (Docker provider)

Requires Traefik's Docker provider (`--providers.docker=true`). Add labels to the
`traefikshaper` service in your compose file:

```yaml
services:
  traefikshaper:
    # ... everything from docker-compose.yml ...
    labels:
      - traefik.enable=true
      # Middleware used by protected services
      - traefik.http.middlewares.dynamic-ipwhitelist.forwardauth.address=http://traefikshaper:5000/auth
      - traefik.http.middlewares.dynamic-ipwhitelist.forwardauth.trustForwardHeader=false
      # TraefikShaper's own router: knock path and /approve only, no middleware
      - traefik.http.routers.traefikshaper.rule=Host(`DOMAIN`) && (Path(`/UNIQUEURL`) || Path(`/approve`))
      - traefik.http.routers.traefikshaper.entrypoints=websecure
      - traefik.http.routers.traefikshaper.tls.certresolver=letsencrypt
      - traefik.http.services.traefikshaper.loadbalancer.server.port=5000
      # Only needed if the container is attached to more than one network:
      # - traefik.docker.network=proxy
```

Protected services reference the middleware in their labels:

```yaml
services:
  myapp:
    image: myapp
    labels:
      - traefik.enable=true
      - traefik.http.routers.myapp.rule=Host(`app.example.com`)
      - traefik.http.routers.myapp.entrypoints=websecure
      - traefik.http.routers.myapp.tls.certresolver=letsencrypt
      - traefik.http.routers.myapp.middlewares=dynamic-ipwhitelist@docker
```

Notes:

- Use the **`@docker`** suffix when the middleware is defined with labels. Inside the same
  provider the suffix is optional, but routers defined in files must use
  `dynamic-ipwhitelist@docker`.
- If the router already has other middlewares, separate them with commas:
  `middlewares=dynamic-ipwhitelist@docker,other@docker`.
- The labels live on the TraefikShaper container. If that container is stopped or removed,
  Traefik drops the middleware and the routers that use it stop working (fail closed).
- Labels are set by Docker Compose, not by the container, so a compromised container can't
  change them.

#### Option B: File provider (dynamic configuration files)

Requires Traefik's file provider (e.g. `--providers.file.directory=/etc/traefik/dynamic`).

**Middleware:** copy `traefik-forwardauth.yml` into the dynamic configuration directory.
If you are migrating from the original TraefikShaper, overwrite the old
`dynamic-whitelist.yml` with it. The middleware keeps the name `dynamic-ipwhitelist`, so
existing routers need no changes.

```yaml
http:
  middlewares:
    dynamic-ipwhitelist:
      forwardAuth:
        address: "http://traefikshaper:5000/auth"
        trustForwardHeader: false
```

This file belongs to Traefik only. Do **not** mount it into the TraefikShaper container.

**TraefikShaper router**, e.g. in `traefikshaper-router.yml` in the same directory:

```yaml
http:
  routers:
    traefikshaper:
      rule: "Host(`DOMAIN`) && (Path(`/UNIQUEURL`) || Path(`/approve`))"
      entryPoints: [websecure]
      tls:
        certResolver: letsencrypt
      service: traefikshaper
  services:
    traefikshaper:
      loadBalancer:
        servers:
          - url: "http://traefikshaper:5000"
```

**Protected services:**

```yaml
http:
  routers:
    myapp:
      rule: "Host(`app.example.com`)"
      entryPoints: [websecure]
      tls:
        certResolver: letsencrypt
      middlewares: [dynamic-ipwhitelist]
      service: myapp
```

Use the **`@file`** suffix (`dynamic-ipwhitelist@file`) to reference this middleware from
Docker labels.

#### Mixing both

Providers can be combined. For example, define the middleware in a file and use it from
labels:

```yaml
- traefik.http.routers.myapp.middlewares=dynamic-ipwhitelist@file
```

Define the middleware in **only one** place. Two definitions with the same name in
different providers are separate middlewares, which is confusing.

### 4. Start

```sh
docker compose up -d traefikshaper
```

Test it by knocking from a phone on mobile data (WiFi off). The notification should show
the phone's real public IP.

### Updating

Update when a new [release](https://github.com/kkawkk/TraefikShaper/releases) is out.
Releases also carry the base image and package security fixes.

```sh
# prebuilt image
docker compose pull traefikshaper && docker compose up -d traefikshaper

# self-built
docker compose build --pull traefikshaper && docker compose up -d traefikshaper
```

Updating restarts the container, which clears all current IP approvals (browser
approvals with `COOKIE_AUTH=True` are kept).

## Cookie approvals (optional)

IP allowlisting lets in everyone behind the same IP (NAT, CGNAT, office or hotel
Wi-Fi), and roaming clients (Wi-Fi ↔ mobile, rotating IPv6 privacy addresses) have to
knock again. With `COOKIE_AUTH=True` the admin can approve **the visitor's browser**
instead of, or in addition to, the IP address. The knock stays the same. **The admin
chooses the approval type** on the confirm page:

| Button | Effect |
|---|---|
| **Approve IP** | Same as without cookie approvals: the IP is allowed for `EXPIRATION_TIME`. |
| **Approve this browser** | The browser that knocked gets a signed cookie. It works from any IP. |
| **Approve this browser from this IP** | The cookie only works together with the IP it was approved from. |
| **Reject** | Same as without cookie approvals. |

With `COOKIE_AUTH=False` (the default) nothing changes: no cookies, no redirects, no new
endpoints.

### Flow

1. The visitor opens `https://<host>/UNIQUEURL`. Besides the validation code they get a
   `__Host-ts_pending` cookie, and the page checks every few seconds whether the
   request has been decided (a plain `<meta refresh>`, no JavaScript).
2. The admin's notification and confirm page show which host the visitor knocked on.
   The confirm page also shows whether the visitor's browser is still waiting. A browser
   approval only reaches a browser that is still waiting or reopens the knock address
   (not curl, native apps or a closed browser).
3. After **Approve IP** the waiting page says so. After a browser approval the waiting
   page swaps the pending cookie for the access cookie and continues to the app. Only the
   browser that holds the pending cookie can collect the approval. The validation code
   still guards against approving the wrong request.

A browser approval lasts `EXPIRATION_TIME`, capped by `COOKIE_MAX_AGE`. The confirm page
shows both durations.

### Scope: `COOKIE_SCOPE`

| Value | One browser approval covers |
|---|---|
| `host` (default) | Only the host the visitor knocked on (`app1.example.com/UNIQUEURL` → only app1). A second app needs a second knock. |
| `all` | Every host in `COOKIE_ALLOWED_HOSTS`, through a session on the shaper domain (`APPURL`) and a silent redirect handshake per host. |

Either way, only hosts listed in **`COOKIE_ALLOWED_HOSTS`** can get cookies. The list is
a server-side check only and is never shown to visitors:

- A knock on an unlisted host gets **the same knock page** (so the knock can't be used to
  test which host names exist). The notification marks the host as not listed, and the
  confirm page offers IP approval only.
- A knock on the shaper domain itself (`COOKIE_SCOPE=host`) has no app behind it, so it
  offers IP approval only.
- Removing a host from the list makes its existing cookies stop working.

#### `COOKIE_SCOPE=host`

Everything happens on the host the visitor knocked on: the pending cookie, the waiting page
(`<host>/UNIQUEURL/status`) and the final `__Host-ts` cookie. Only the admin's approval
link uses `APPURL`. There's no shaper session, no handshake and no redirect to the shaper
domain, so the shaper domain is never shown to visitors. Approving one app doesn't open the
others (least privilege).

#### `COOKIE_SCOPE=all`

There's still **one knock and one admin approval**. The approval creates a
`__Host-ts_session` cookie on the shaper domain. Each app then gets its own cookie through a
silent redirect, with no knock or admin involved:

```
app1.example.com/UNIQUEURL
  → 302 shaper.example.com/UNIQUEURL?rd=app1.example.com     (cookies live on the shaper domain)
     ├─ no session    → normal knock; after approval → handshake → cookie for app1 → app1
     └─ valid session → handshake right away (silent, no new notification)

handshake: shaper.example.com/UNIQUEURL/sso?rd=https://app1.example.com/foo
  → 302 app1.example.com/UNIQUEURL/cb?code=<one-time code, 30 s>&rd=/foo
  → 302 /foo + Set-Cookie: __Host-ts=... (host-only cookie for app1)
```

- The handshake happens **once per host per approval**, and again only if that host's
  cookie is lost. While the shaper session is valid, a lost cookie comes back silently by
  opening `<host>/UNIQUEURL` again.
- **The shaper never lists hosts.** The visitor enters through the host they want, so they
  never learn a host name they didn't already know. Want app2? Open
  `app2.example.com/UNIQUEURL`.
- `rd` is checked against `COOKIE_ALLOWED_HOSTS` (no open redirect). An unlisted `rd` from a
  visitor with a session gets the neutral 403.
- Each host cookie carries the approval's ID, so revoking the approval kills the cookies on
  all hosts. A cookie copied from one app doesn't work on another.
- The app router's `forwardAuth` can't remove a single cookie from the request, so each
  protected app receives its own `__Host-ts` cookie and could replay it. Per-host cookies
  keep that to the one app.
- The app knock (`app1.example.com/UNIQUEURL`) redirects to the shaper domain, which shows
  the shaper domain to anyone who knows the knock secret.

Hiding host names only matters with a wildcard certificate. Otherwise every host name is
already in the public Certificate Transparency logs.

#### Auto-redirect (`COOKIE_SCOPE=all`, opt-in)

By default a denied request gets the same empty 403 / `REJECT_TEXT` as before, so nothing
points to the shaper. Visitors get a host's cookie by opening `<host>/UNIQUEURL`. After
that, bookmarks work until the approval expires.

With `COOKIE_AUTO_REDIRECT=True`, denied browser requests (`GET`/`HEAD` with
`Accept: text/html`) to the `/auth`, `/auth/cookie` and `/auth/both` middlewares are
redirected to `https://SHAPERDOMAIN/sso?rd=<the original URL>`. A visitor with a valid
session comes straight back with a cookie. Everyone else gets the neutral 403 there.

- This **reveals the shaper host** to every denied browser, so it uses the separate,
  non-secret `COOKIE_REDIRECT_PATH` (default `/sso`), never the knock path.
- `/auth/ip` never redirects, and non-browser requests always get a plain 403.
- If a browser refuses to store the cookie, it ends up in a redirect loop that the browser
  breaks after a few rounds.

### Middleware addresses

With `COOKIE_AUTH=True`, protected routers can pick how strict they are:

| Address | Accepts | Use for |
|---|---|---|
| `/auth` | Whatever the admin approved: IP, browser, or browser + IP | Default |
| `/auth/ip` | IP approvals only. Never redirects. | Non-browser clients: APIs, native apps, WebDAV, media players |
| `/auth/cookie` | A valid cookie only. IP approvals don't count. | Sensitive apps, so a choice at approval time can't weaken them |
| `/auth/both` | A valid cookie **and** the IP it was approved from | Most sensitive apps |

Every cookie records the IP it was approved from, so `/auth/both` works with any browser
approval. The "browser from this IP" button decides whether `/auth` and `/auth/cookie`
check that IP too.

`/auth/ip` and `/auth` also accept `WHITELISTED_IPS`, the private ranges and the server IP.
**`/auth/cookie` and `/auth/both` don't**: only an approved browser gets through, including
from the LAN and from the server itself.

Define one middleware per address you use (labels or file provider), e.g. with labels:

```yaml
- traefik.http.middlewares.dynamic-ipwhitelist.forwardauth.address=http://traefikshaper:5000/auth
- traefik.http.middlewares.dynamic-ipwhitelist-ip.forwardauth.address=http://traefikshaper:5000/auth/ip
- traefik.http.middlewares.dynamic-ipwhitelist-cookie.forwardauth.address=http://traefikshaper:5000/auth/cookie
- traefik.http.middlewares.dynamic-ipwhitelist-both.forwardauth.address=http://traefikshaper:5000/auth/both
```

`traefik-forwardauth.yml` contains commented file-provider versions.

### Router for TraefikShaper

All new visitor-facing endpoints live **under the secret knock path**:

| Endpoint | Path | Scope |
|---|---|---|
| Knock | `/UNIQUEURL` | both |
| Waiting page | `/UNIQUEURL/status` | both |
| Handshake start | `/UNIQUEURL/sso` | `all` |
| Handshake callback | `/UNIQUEURL/cb` | `all` |
| Auto-redirect target | `COOKIE_REDIRECT_PATH` (on the shaper host) | `all` + `COOKIE_AUTO_REDIRECT` |

With cookie approvals, the TraefikShaper router must route the knock path **on every
protected host**, with a priority above the app routers:

```yaml
# file provider
http:
  routers:
    traefikshaper:
      rule: "Path(`/UNIQUEURL`) || PathPrefix(`/UNIQUEURL/`) || (Host(`DOMAIN`) && (Path(`/approve`) || Path(`/sso`)))"
      priority: 10000
      entryPoints: [websecure]
      tls:
        certResolver: letsencrypt
      service: traefikshaper
```

```yaml
# Docker labels
- traefik.http.routers.traefikshaper.rule=Path(`/UNIQUEURL`) || PathPrefix(`/UNIQUEURL/`) || (Host(`DOMAIN`) && (Path(`/approve`) || Path(`/sso`)))
- traefik.http.routers.traefikshaper.priority=10000
```

- Leave out `Path(`/sso`)` unless `COOKIE_AUTO_REDIRECT=True` (use your
  `COOKIE_REDIRECT_PATH` if you changed it).
- **Keep the inner parentheses in `` Host(`DOMAIN`) && (Path(`/approve`) || Path(`/sso`)) ``.**
  `&&` binds tighter than `||`, so without them the rule reads as
  `` (Host(`DOMAIN`) && Path(`/approve`)) || Path(`/sso`) `` and matches `/sso` on **every**
  host (and the priority of `10000` makes it win), taking that path away from your apps.
  Only the knock path is meant to match on every host.
- Like before, don't route `/auth` or `/healthz`, and don't put the middleware on this router.
- The shaper answers unknown paths, wrong methods and look-alikes such as `/UNIQUEURLxyz`
  with the same empty 403 / `REJECT_TEXT` as a denied app request.
- A request with **any** `Host` header reaches the shaper through this rule. That's why the
  knock host is checked against `COOKIE_ALLOWED_HOSTS`.

**`COOKIE_SCOPE=all` with the shaper router on the shaper host only** (e.g. the old rule
`Host(`DOMAIN`) && ...`, plus `PathPrefix(`/UNIQUEURL/`)` on that host): the handshake still
works. The callback `app.example.com/UNIQUEURL/cb` then goes through the app's
`forwardAuth`, and `/auth` sees it in `X-Forwarded-Uri` and answers the same
`302 + Set-Cookie`. But visitors can't knock through an app host. They have to open
`https://DOMAIN/UNIQUEURL?rd=app.example.com` themselves, or rely on the auto-redirect.
`COOKIE_SCOPE=host` always needs the rule above.

### Data volume and the signing key

Cookies are signed (HMAC-SHA256), not stored, so **browser approvals survive restarts**.
They need a small volume writable by UID 1000 at `DATA_DIR` (default `/data`; the image
creates it with the right owner, so a named volume works as is):

```yaml
    volumes:
      - traefikshaper-data:/data

volumes:
  traefikshaper-data:
```

It holds:

| File | Content |
|---|---|
| `cookie.key` | Signing key(s). Generated on first start (mode `0600`). TraefikShaper refuses to start if it's readable by group or other users. |
| `revoked.json` | IDs of revoked browser approvals, until they would have expired. Written on every revoke, loaded at startup. TraefikShaper refuses to start if this file exists but can't be read, since that would bring revoked cookies back. |
| `approvals.json` | Active browser approvals, so the approval link can still revoke them after a restart |

Files are written to a temporary file and renamed over the old one.

**Key file format:** one key per line, at least 32 characters each; lines starting with `#`
are ignored. The **first** key signs new cookies, the others are only accepted. To use a
Docker secret instead, point `COOKIE_SECRET_FILE` at it (e.g. `/run/secrets/cookie_key`)
and make sure the file has mode `0400` or `0600` and is owned by UID 1000.

**Rotating the key:** put a new key on the first line and keep the old one below it. Once
the last cookie signed by the old key has expired (`COOKIE_MAX_AGE`), remove it. Restart
after each change.

**Kill switch:** replace the key (or delete `cookie.key` so a new one is generated) and
restart. Every browser approval is invalid at once.

### What survives a restart

| | Survives a restart |
|---|---|
| Browser approvals (cookies) and their revocations | **yes** |
| IP approvals | no |
| Pending requests, approval links that weren't used yet, handshake codes | no |

### Security notes for cookie approvals

- **The signing key is the new secret.** Anyone who gets `cookie.key` (a backup, a copied
  volume) can forge a browser approval for any listed host until the key is replaced.
  Protect the volume and its backups like a password.
- A compromised container could already allow anyone in through the IP allowlist, so
  holding the key in the container adds nothing new there.
- Cookies are `__Host-` cookies: `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, host-only (no
  `Domain`). They need HTTPS (browsers make an exception for `localhost`). Each cookie is
  bound to one host, and its expiry is signed, so the browser can't extend it.
  `COOKIE_MAX_AGE` is also enforced on existing cookies when you lower it.
- A cookie approval proves "this browser was approved", not who is using it. Anyone who
  copies the cookie from the browser can use it until it expires or is revoked. Use
  "browser from this IP" or `/auth/both` where that matters.
- The shaper keeps a parent-domain cookie (`Domain=.example.com`) out on purpose: it would
  go to every subdomain, any of which could read and replay it.
- Revoke works for every approval type. The approval link's revoke page removes the IP or
  invalidates the browser approval, depending on what was approved.

---

## Building and publishing (for maintainers)

The workflow in `.github/workflows/docker-publish.yml` builds the image with GitHub
Actions and pushes it to `ghcr.io/<owner>/<repo>`.

| Trigger | Result |
|---|---|
| Push to `main` | `edge` |
| Git tag `v1.2.3` | `1.2.3`, `1.2`, `1` and `latest`, plus a GitHub Release with generated notes |
| Pull request | Build only (nothing is pushed) |
| Manual (Actions tab, *Run workflow*) | Same as for the selected branch or tag |

`latest` and `1` only move forward. A backport such as `v1.0.5`, released after `v1.1.0`,
gets `1.0.5` and `1.0` but leaves `latest` and `1` on 1.1.0. Pre-release tags
(`v1.2.0-rc1`) only get their own tag and are marked as pre-releases.

**Update flow.** Nothing changes in a published release by itself:

1. Dependabot opens PRs for pip packages, GitHub Actions and the Python base image (pinned
   by digest, so every Chainguard rebuild with security fixes becomes a PR).
   CI builds each PR.
2. Merging publishes `edge`. Test it.
3. Tag a release. This publishes `latest` and creates the GitHub Release.

**Vulnerability scan.** `.github/workflows/security-scan.yml` scans `latest` with
[Trivy](https://trivy.dev) every Monday and after each release, and uploads the results to
the repository's **Security → Code scanning** tab. Only vulnerabilities with an available
fix are reported. Alerts close automatically once a later scan doesn't find them anymore,
usually after the next release. The Trivy action is pinned by commit SHA because of the
March 2026 compromise of its version tags (CVE-2026-33634).

Images include an SBOM and signed build provenance. Verify them with:

```sh
gh attestation verify oci://ghcr.io/kkawkk/traefikshaper:1.1.0 --owner kkawkk
```

**First-time setup:**

1. No secrets are needed. The workflow uses the built-in `GITHUB_TOKEN`.
2. After the first successful run, open your GitHub profile → **Packages** →
   `traefikshaper` → **Package settings** and set visibility to **Public**. New GHCR
   packages are private by default.
3. In the same settings, check that the package is linked to the repository. It's linked
   automatically through the image's `org.opencontainers.image.source` label.
4. If you fork this repository, replace `kkawkk` in `docker-compose.yml` and this README
   with your own GitHub user or organization name, in lowercase.

To release a version (the tag must have three parts, `v1.0` is ignored):

```sh
git tag v1.1.0 && git push origin v1.1.0
```

Before the first release, nothing is published as `latest`. If `docker-compose.yml` points
to `latest`, tag a release first.

---

## Configuration

All settings are environment variables. Boolean values accept `true`, `1` or `yes`
(any case).

### Basics

| Variable | Default | Description |
|---|---|---|
| `APPURL` | `http://localhost:5000` | Public base URL of TraefikShaper, used in approval links |
| `GRANT_HTTP_ENDPOINT` | `/knock-knock` | Secret knock path. Use something hard to guess. |
| `APPRISE_NOTIFICATION_URL` | *(unset)* | Apprise URL, e.g. `tgram://BOTTOKEN/CHATID`. If unset or failing, the approval link is written to the container log. |
| `EXPIRATION_TIME` | `300` | How long an approval lasts, in seconds |
| `REJECT_TEXT` | *(empty)* | Plain-text body of the `403` response for denied requests to protected routers |

### Allowed addresses

| Variable | Default | Description |
|---|---|---|
| `WHITELISTED_IPS` | *(none)* | Comma-separated IPs or CIDRs that are always allowed. Invalid entries are ignored and logged. |
| `DEFAULT_PRIVATE_CLASS_SOURCE_RANGE` | `False` | `True` always allows `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`. **Not recommended** (see Security notes). |
| `ALLOW_SERVER_IP` | `False` | Always allow the server's own public IP (useful with a dynamic IP, e.g. when accessing from the same LAN through the public domain) |
| `SERVER_IP_CHECK_URLS` | ipify, icanhazip, checkip.amazonaws.com, ipinfo.io | Comma-separated "what is my IP" services that return a plain-text IP, tried in order |
| `SERVER_IP_MIN_AGREE` | `2` | How many services must return the same IP before it is trusted. `1` accepts the first answer. |
| `SERVER_IP_CHECK_INTERVAL` | `60` | Seconds between server IP checks |
| `ALLOW_PRIVATE_APPROVALS` | `False` | Allow knocks from non-public IPs (private, loopback, link-local, CGNAT). Only enable if clients really arrive from such addresses (LAN/VPN). |

### Client IP detection

| Variable | Default | Description |
|---|---|---|
| `IPSTRATEGY_DEPTH` | `0` | `0`: the client is the address Traefik received the connection from. `N`: take the N-th entry from the right of the `X-Forwarded-For` header Traefik received (e.g. `1` behind Cloudflare). |
| `EXCLUDED_IPS` | *(none)* | Alternative to depth: the client is the right-most `X-Forwarded-For` entry not in these ranges |

If Traefik runs behind another proxy (Cloudflare, a load balancer, …):

1. On the Traefik entrypoint, set `forwardedHeaders.trustedIPs` to that proxy's addresses.
2. On the middleware, set `trustForwardHeader: true` (in `traefik-forwardauth.yml`, or the
   `...forwardauth.trustForwardHeader=true` label).
3. In TraefikShaper, set `IPSTRATEGY_DEPTH=1` (or `EXCLUDED_IPS`).

With the defaults (`trustForwardHeader: false`, depth `0`), forged `X-Forwarded-For`
headers from clients are ignored.

### Abuse limits

| Variable | Default | Description |
|---|---|---|
| `REQUEST_COOLDOWN` | `300` | Seconds before the same IP (IPv6: the same /64) can knock again |
| `MAX_NOTIFICATIONS_PER_HOUR` | `20` | Global cap on approval notifications. When reached, knocks get HTTP 429. |
| `PENDING_TTL` | `900` | Seconds an approval link stays valid before it is approved |

### GeoIP (optional)

Adds the visitor's country and network (ASN) to notifications and the approve/revoke
pages, e.g. `Access request from 8.8.8.8 (code: amber-falcon)` followed by
`🇺🇸 United States (US), AS15169 Google LLC`. Lookups are done locally; visitor IPs are never
sent anywhere.

**Automatic (recommended):** set `GEOIP_DOWNLOAD=True`. On startup TraefikShaper downloads
the free [DB-IP Lite](https://db-ip.com/db/lite.php) country and ASN databases (no account
needed, ~20 MB together) from `download.db-ip.com`, and checks once a day whether the next
monthly release is out. It keeps using the old file until the new one has been downloaded and
checked, so a failed download never removes GeoIP information. By default the files go to
`/tmp/geoip` (the container's tmpfs), so they're downloaded again after every restart.
To keep them, mount a volume writable by UID 1000 at `GEOIP_DIR`.

**Your own files:** set `GEOIP_COUNTRY_DB` and/or `GEOIP_ASN_DB` to `.mmdb` files you mount
(DB-IP Lite or MaxMind GeoLite2). A set path is used as-is and never downloaded to. Mount the
**directory** read-only (e.g. `./geoip:/geoip:ro`) rather than single files, and replace the
files by renaming the new one over the old one. TraefikShaper notices within ~10 seconds and
reloads without a restart.

| Variable | Default | Description |
|---|---|---|
| `GEOIP_DOWNLOAD` | `False` | `True` downloads and refreshes DB-IP Lite country + ASN databases (for any of the two paths below that is unset) |
| `GEOIP_DIR` | `/tmp/geoip` | Where downloaded databases are stored |
| `GEOIP_REFRESH_INTERVAL` | `86400` | Seconds between update checks (minimum 3600). Failed or not-yet-published updates are retried hourly. |
| `GEOIP_COUNTRY_DB` | *(unset)* | Path to your own country `.mmdb` (DB-IP or GeoLite2; City databases work too) |
| `GEOIP_ASN_DB` | *(unset)* | Path to your own ASN `.mmdb` (DB-IP or GeoLite2-ASN) |

A missing or unreadable database only logs a warning. Notifications are then sent without
that information.

#### Data licence and attribution

The DB-IP Lite databases are © [DB-IP.com](https://db-ip.com), licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). DB-IP asks web applications that
display results from the database to link back to DB-IP.com. TraefikShaper does this
automatically: when the approve/revoke page shows GeoIP information, it adds an
"IP Geolocation by DB-IP" link at the bottom. If you use your own MaxMind GeoLite2 files,
the page shows MaxMind's required notice instead. This repository doesn't contain or
redistribute any database. If you pass the data on in another form (e.g. share the downloaded
files or publish lookup results), the attribution requirement applies to you as well.

### Cookie approval settings

See [Cookie approvals](#cookie-approvals-optional) for how these fit together.

| Variable | Default | Description |
|---|---|---|
| `COOKIE_AUTH` | `False` | Enable browser approvals and the `/auth/ip`, `/auth/cookie`, `/auth/both` addresses. `False` keeps the behaviour without cookies exactly as before. |
| `COOKIE_SCOPE` | `host` | `host`: a browser approval covers only the host knocked on. `all`: every allowed host, through a session on the shaper domain. |
| `COOKIE_ALLOWED_HOSTS` | *(none)* | Comma-separated host names that can get cookies (valid knock hosts, allowed `rd` targets). Exact names, no wildcards, no ports. Never shown to visitors. If empty, only IP approvals are offered. |
| `COOKIE_MAX_AGE` | `86400` | Hard cap in seconds on a browser approval. It lasts `EXPIRATION_TIME`, but never longer than this. |
| `COOKIE_AUTO_REDIRECT` | `False` | `COOKIE_SCOPE=all` only: redirect denied browser requests to the SSO path. Reveals the shaper host. |
| `COOKIE_REDIRECT_PATH` | `/sso` | Non-secret path on the shaper host used only by the auto-redirect. Must not be the knock path. |
| `DATA_DIR` | `/data` | Holds the signing key, `approvals.json` and `revoked.json`. Must be a volume writable by UID 1000. |
| `COOKIE_SECRET_FILE` | `DATA_DIR/cookie.key` | Signing key file, generated if missing. Can point to a Docker secret. |
| `DEFAULT_APPROVAL_MODE` | *(none)* | Highlights a button on the confirm page: `ip`, `cookie` or `both` |

All hosts are assumed to use the same scheme as `APPURL` (normally `https`) and the default
port.

### Server

| Variable | Default | Description |
|---|---|---|
| `PORT` | `5000` | Listening port inside the container |
| `SERVER_THREADS` | `8` | waitress worker threads |

The app must run as a **single process** because pending requests and IP approvals are in
memory. Don't put it behind a multi-worker server.

---

## HTTP endpoints

| Path | Method | Reachable from | Purpose |
|---|---|---|---|
| `/auth` | any | Traefik only | forwardAuth check: `200` allowed, `403` denied (with `COOKIE_AUTH`: also `302` for the handshake callback and the auto-redirect) |
| `/auth/ip`, `/auth/cookie`, `/auth/both` | any | Traefik only | `COOKIE_AUTH` only: stricter forwardAuth checks, see [Middleware addresses](#middleware-addresses) |
| `GRANT_HTTP_ENDPOINT` | GET | public | Knock: request access for the caller's IP (and, with `COOKIE_AUTH`, browser) |
| `GRANT_HTTP_ENDPOINT/status` | GET | public | `COOKIE_AUTH` only: waiting page; hands out the cookie once approved |
| `GRANT_HTTP_ENDPOINT/sso`, `GRANT_HTTP_ENDPOINT/cb` | GET | public | `COOKIE_SCOPE=all` only: per-host handshake |
| `COOKIE_REDIRECT_PATH` | GET | public | `COOKIE_AUTO_REDIRECT` only: handshake start for redirected browsers |
| `/approve` | GET | public | Confirm page (pending) or revoke page (approved). Never changes state. |
| `/approve` | POST | public | `action=approve` (default, IP), `action=approve_cookie`, `action=approve_both` (`COOKIE_AUTH` only), `action=reject` or `action=revoke`. Requires the link's token. |
| `/healthz` | GET | container | Healthcheck |

---

## Security notes

- **No Traefik config access.** The container mounts nothing except timezone files (and,
  optionally, GeoIP databases). With `GEOIP_DOWNLOAD=True` it makes outbound requests to
  `download.db-ip.com` for the database files only. Downloads are size-capped and checked
  as valid DB-IP databases before they replace the current file. If it
  is compromised, an attacker can at most allow IPs through the `dynamic-ipwhitelist`
  middleware. They cannot add routers or expose other services.
- **Fails closed.** If TraefikShaper is down or restarting, Traefik answers `500` for
  protected routers. Nobody gets in, including whitelisted IPs and the server IP.
- **Exact-IP approvals.** Approvals match a single address, IPv4 or IPv6 (no `/32`
  applied to IPv6). IPv6 privacy addresses rotate, so IPv6 clients may need to knock again.
- **Non-public IPs can't be approved** (unless `ALLOW_PRIVATE_APPROVALS=True`). A private
  client IP usually means a proxy or Docker gateway is hiding the real client, and
  approving it would let in everyone behind it.
- **Avoid broad private ranges** in `WHITELISTED_IPS` or `DEFAULT_PRIVATE_CLASS_SOURCE_RANGE`.
  If any traffic reaches Traefik through a Docker gateway or proxy container (e.g. IPv6
  through Docker's userland proxy on an IPv4-only network, or a tunnel container), all of
  it would bypass the allowlist. Allow specific `/32` addresses instead.
- **Approval links**
  - are random 256-bit tokens, compared in constant time
  - only change state on a POST button click, so link previews can't approve or revoke
  - can approve only once and expire after `PENDING_TTL`, or immediately when rejected
  - can revoke only the approval they created
  - always grant `EXPIRATION_TIME`; the expiry can't be changed through the URL
- **Server IP lookup** requires `SERVER_IP_MIN_AGREE` independent services to agree, so a
  single compromised service can't get an arbitrary IP allowed. If no services agree, the
  last known IP is kept.
- **Flood limits.** Rate limiting is per IP (IPv6: per /64), plus a global notification cap.
  A flood can use up the cap and block legitimate knocks for up to an hour. Already-allowed
  IPs are not affected.
- **Cookie approvals** (optional) add a signing key on a volume as a new secret. See
  [Security notes for cookie approvals](#security-notes-for-cookie-approvals).
- **Response headers.** `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `noindex`
  and anti-framing headers keep tokens out of referrers and caches.

---

## Troubleshooting

**Traefik logs `Error calling http://traefikshaper:5000/auth ... connection refused` and protected sites return 500**
TraefikShaper isn't running or is still starting. The port opens about 0.3 s after the
process starts. Check `docker ps` and `docker logs traefikshaper`, and check that both
containers share a network.

**Knock returns "Access requests from this address are not allowed" and the log says `Refusing approval request from non-public IP 172.x.x.x`**
TraefikShaper isn't seeing the real client IP:

- If it's Traefik's own container IP, something is removing `X-Forwarded-For` between
  Traefik and the app.
- If it's another container or gateway, a proxy in front of Traefik hides the client. See
  *Client IP detection*.

**The server's own IP isn't allowed**
Check that `ALLOW_SERVER_IP=True` is set and that the log shows `Server public IP changed: None -> x.x.x.x`.
Requests from your LAN only match if they reach Traefik with the public IP as source (hairpin NAT).
If they arrive with a LAN address instead, add that address to `WHITELISTED_IPS`.

**Traefik logs `middleware "dynamic-ipwhitelist@..." does not exist` and the router returns 404**
The provider suffix doesn't match where the middleware is defined. Labels mean `@docker`,
files mean `@file`. With labels, also check that the TraefikShaper container is running and
has `traefik.enable=true`.

**No notification arrives**
The approval link is written to the container log (`docker logs traefikshaper`). Check
`APPRISE_NOTIFICATION_URL`.

**Approvals disappeared**
The container restarted. IP approvals are in memory only, so knock again. (Browser
approvals survive restarts if `DATA_DIR` is a volume.)

**Startup fails with `Cannot create cookie signing key /data/cookie.key`**
`COOKIE_AUTH=True` needs a volume writable by UID 1000 at `DATA_DIR`. See
[Data volume and the signing key](#data-volume-and-the-signing-key).

**Startup fails with `... is accessible by group/other users`**
Run `chmod 600` on the key file (for a Docker secret: mode `0400`/`0600`, owned by UID 1000).

**The confirm page shows only "Approve IP"**
The host the visitor knocked on isn't in `COOKIE_ALLOWED_HOSTS`, or (`COOKIE_SCOPE=host`)
they knocked on the shaper domain itself. The page says which.

**After a browser approval, the visitor still gets 403**
Check that the browser was still on the waiting page (the confirm page shows it), that the
site uses HTTPS (`__Host-` cookies need it), and that the TraefikShaper router matches the
knock path on the app's host (see [Router for TraefikShaper](#router-for-traefikshaper)).
With `/auth/both` or "browser from this IP", the visitor's IP must not have changed.
