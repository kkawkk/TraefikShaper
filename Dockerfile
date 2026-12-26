# Chainguard's free Python images: only :latest / :latest-dev are public, so both
# stages are pinned by digest. Dependabot opens a PR whenever Chainguard rebuilds
# them (security fixes, and new Python minor versions); merging it updates :edge,
# the next release ships it.

# Build stage: has a shell and pip. Packages go into a venv that is copied over.
FROM cgr.dev/chainguard/python:latest-dev@sha256:ad5a42224ff6c572d6c7370aa902976604b1feb3572899c41d3ded774a497b21 AS build

USER root
ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY requirements.txt /tmp/requirements.txt
RUN python -m venv /app/venv \
    && /app/venv/bin/pip install -r /tmp/requirements.txt \
    && /app/venv/bin/pip uninstall -y pip \
    && mkdir -p /rootfs/data \
    && chown 1000:1000 /rootfs/data \
    && chmod 700 /rootfs/data

# Runtime stage: no shell, no package manager, only Python.
FROM cgr.dev/chainguard/python:latest@sha256:7a4e243d92ce8af16120ca813b7ce38df49cc2c1c1e90d7a605b32a7c12f9146

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    PATH=/app/venv/bin:$PATH

WORKDIR /app

COPY --from=build /app/venv /app/venv
COPY update_whitelist.py .

# DATA_DIR for COOKIE_AUTH (signing key, approvals.json, revoked.json). Owned by
# the app user so a named volume mounted here starts out writable. Copying the
# parent keeps the owner and mode set in the build stage.
COPY --from=build /rootfs/ /

USER 1000:1000
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=3).status == 200 else 1)"]

# The base image's entrypoint is python itself; replace it with the app.
ENTRYPOINT ["python", "update_whitelist.py"]
