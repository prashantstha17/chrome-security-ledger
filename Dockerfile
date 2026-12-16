# syntax=docker/dockerfile:1.9
# =============================================================================
# Chrome Security Ledger — hardened, multi-stage container image
#
#   python-deps : installs the pinned, hashed parser dependencies
#   data-check  : validates the committed database with the same checks as CI
#   runtime     : nginx-unprivileged (non-root UID 101, read-only friendly),
#                 serves only the static site with strict CSP/security headers.
#
# Build:
#   docker build -t chrome-security-ledger:local .
# Run:
#   docker run --rm -p 8080:8080 --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \
#     --cap-drop ALL --security-opt no-new-privileges:true chrome-security-ledger:local
# =============================================================================

ARG PYTHON_IMAGE=python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.31.7-alpine3.24@sha256:b5047b9b76845eac124358373c6852377c52e4b05834a47647e955dd91cb8f1e

# ── Stage 1: pinned Python toolchain ─────────────────────────────────────────
# hadolint ignore=DL3006
FROM ${PYTHON_IMAGE} AS python-deps

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

# Only the wheelhouse is needed to resolve third-party packages; hashes make
# the dependency set reproducible and tamper-evident.
COPY requirements.txt requirements.lock ./
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes --no-deps --only-binary=:all: -r requirements.lock

# ── Stage 2: validate the committed database ────────────────────────────────
# The image is built from the committed, reviewable dataset (no network fetch
# during docker build). The same invariant/spot checks as CI run here so a
# broken data commit cannot be packaged.
# hadolint ignore=DL3006
FROM ${PYTHON_IMAGE} AS data-check

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY --from=python-deps /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

WORKDIR /src
COPY scripts/check_db.py ./scripts/
COPY site/data ./site/data

RUN python scripts/check_db.py

# ── Stage 3: unprivileged static runtime ─────────────────────────────────────
# hadolint ignore=DL3006
FROM ${NGINX_IMAGE} AS runtime

LABEL org.opencontainers.image.title="Chrome Security Ledger" \
      org.opencontainers.image.description="Static tracker of Chrome Releases security fixes, 2026 onward" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/prashantstha17/chrome-security-ledger" \
      org.opencontainers.image.base.name="docker.io/nginxinc/nginx-unprivileged:1.31.7-alpine3.24"

# Patch OS packages from the Alpine repositories at build time, then drop back
# to the unprivileged nginx user. This removes fixed base-image CVEs that Trivy
# would otherwise flag (the gate in CI scans with ignore-unfixed=false-equivalent
# semantics for fixed HIGH/CRITICAL packages).
USER root
RUN apk --no-cache upgrade \
 && rm -rf /var/cache/apk/* /tmp/*
# Note: apk needs /tmp; the runtime read-only tmpfs is only applied at `docker run`.

# The image already runs as nginx (UID 101). Keep it that way.
USER 101:101

# Replace the default server with a hardened, read-only config.
COPY --chown=101:101 deploy/nginx.conf /etc/nginx/conf.d/default.conf
COPY --chown=101:101 deploy/security-headers.conf /etc/nginx/security-headers.conf
COPY --chown=101:101 deploy/nginx-main.conf /etc/nginx/nginx.conf

# Static site only — no scripts, no data builders, no secrets.
COPY --chown=101:101 site/ /usr/share/nginx/html/

# Documented for operators; EXPOSE does not publish ports by itself.
EXPOSE 8080

# The image is static: there is no writable application state. Healthcheck is
# provided by the orchestrator (Compose/K8s) against /healthz.
STOPSIGNAL SIGQUIT

ENTRYPOINT ["nginx", "-g", "daemon off;"]
