# syntax=docker/dockerfile:1.7
# Outsider ASM: one image with the app and every CLI tool. Built for linux/arm64 (Apple silicon)
# and linux/amd64. Nothing is installed at runtime.

# Base images are pinned by digest (tag kept for readers). Bump with: docker buildx imagetools inspect <tag>
ARG PYTHON_IMAGE=python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

# ---------- Go tools ----------------------------------------------------------
# Latest Go 1.x; GOTOOLCHAIN=auto lets Go fetch a newer toolchain if a tool's go.mod needs one.
FROM golang:1-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS gotools
RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev && rm -rf /var/lib/apt/lists/*
ARG TLSX_VERSION=v1.5.0
ARG GAU_VERSION=v2.2.4
ARG SMAP_VERSION=v1.0.0-beta
ARG CDNCHECK_VERSION=v1.4.0
ARG CLOUDLIST_VERSION=v1.5.1
ARG DNSX_VERSION=v1.3.1
ARG NAABU_VERSION=v2.8.0
ENV CGO_ENABLED=0 GOBIN=/out GOTOOLCHAIN=auto
RUN go install github.com/projectdiscovery/tlsx/cmd/tlsx@${TLSX_VERSION} \
 && go install github.com/lc/gau/v2/cmd/gau@${GAU_VERSION} \
 && go install github.com/s0md3v/smap/cmd/smap@${SMAP_VERSION} \
 && go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@${CDNCHECK_VERSION} \
 && go install github.com/projectdiscovery/cloudlist/cmd/cloudlist@${CLOUDLIST_VERSION} \
 && go install github.com/projectdiscovery/dnsx/cmd/dnsx@${DNSX_VERSION}
# naabu links libpcap (even for the connect scans this app allows), so it's built with cgo
RUN CGO_ENABLED=1 go install github.com/projectdiscovery/naabu/v2/cmd/naabu@${NAABU_VERSION}

# ---------- Frontend ------------------------------------------------------------
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS frontend
WORKDIR /fe
COPY frontend/package.json frontend/package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi
COPY frontend/ ./
RUN npm run build

# ---------- Runtime -------------------------------------------------------------
FROM ${PYTHON_IMAGE}
ARG TARGETARCH
ARG ZAP_VERSION=2.17.0
ARG ZAP_SHA256=efe799aaa3627db683b43f00c9c210aea0b75c00cc8f0a0f0434d12bb3ddde5a
ARG GECKODRIVER_VERSION=0.36.0
ARG GECKODRIVER_SHA256_AMD64=0bde38707eb0a686a20c6bd50f4adcc7d60d4f73c60eb83ee9e0db8f65823e04
ARG GECKODRIVER_SHA256_ARM64=b5fd13fc8f05ca99292700896d43fa986747a01b5fdc77f7bfc88a3707dc4241
ARG TYPST_VERSION=0.13.1
ARG TYPST_SHA256_AMD64=7d214bfeffc2e585dc422d1a09d2b144969421281e8c7f5d784b65fc69b5673f
ARG TYPST_SHA256_ARM64=4f5b7ee6e57fb639019ee0f6bffcf940edad228ede6ff5269a9f05a1544ceed4
ARG BBOT_VERSION=3.1.1
ARG DNSTWIST_VERSION=20250130
ARG URO_VERSION=1.0.2
ARG TESTSSL_REF=ee9d834e76894015a0a3675864516fd1b795e5ad
ARG DNSREAPER_REF=c1588b22772d157f207e9334a7f4d7c24afbfd0a
ARG CHECKDMARC_VERSION=6.0.4
ARG OPENSQUAT_VERSION=2.3.1
ARG WAPPALYZER_REF=206b81ff73111aa98af217f35b8f3003e2730617

ENV DEBIAN_FRONTEND=noninteractive PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# System packages. The second line is BBOT 3's "core dependencies" (7z, gcc, make, OpenSSL
# headers): BBOT checks for them before every scan and tries to install them with sudo if
# missing. The container has no sudo by design, so they must be present at build time.
# chromium is for BBOT's gowitness screenshot module.
RUN apt-get update && apt-get install -y --no-install-recommends \
      openjdk-17-jre-headless firefox-esr dnsutils ca-certificates curl xz-utils tini jq git unzip \
      p7zip-full gcc make libssl-dev libffi-dev chromium fonts-liberation \
      openssl bsdextrautils procps libpcap0.8 \
 && rm -rf /var/lib/apt/lists/*

# ZAP (cross-platform Linux package); the build fails unless the download matches ZAP_SHA256
RUN set -eux; \
    curl -fsSL -o /tmp/zap.tgz "https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz"; \
    test -n "${ZAP_SHA256}" || { echo "ERROR: ZAP_SHA256 is required"; exit 1; }; \
    echo "${ZAP_SHA256}  /tmp/zap.tgz" | sha256sum -c -; \
    mkdir -p /opt/zap && tar -xzf /tmp/zap.tgz -C /opt/zap --strip-components=1 && rm /tmp/zap.tgz; \
    ln -s /opt/zap/zap.sh /usr/local/bin/zap.sh

# geckodriver for ZAP's AJAX spider (headless Firefox)
RUN set -eux; \
    case "${TARGETARCH}" in arm64) GD=linux-aarch64; SUM="${GECKODRIVER_SHA256_ARM64}" ;; amd64) GD=linux64; SUM="${GECKODRIVER_SHA256_AMD64}" ;; *) echo "unsupported arch"; exit 1 ;; esac; \
    curl -fsSL -o /tmp/gd.tgz "https://github.com/mozilla/geckodriver/releases/download/v${GECKODRIVER_VERSION}/geckodriver-v${GECKODRIVER_VERSION}-${GD}.tar.gz"; \
    echo "${SUM}  /tmp/gd.tgz" | sha256sum -c -; \
    tar -xzf /tmp/gd.tgz -C /usr/local/bin geckodriver && rm /tmp/gd.tgz

# Typst for PDF reports
RUN set -eux; \
    case "${TARGETARCH}" in arm64) TA=aarch64-unknown-linux-musl; SUM="${TYPST_SHA256_ARM64}" ;; amd64) TA=x86_64-unknown-linux-musl; SUM="${TYPST_SHA256_AMD64}" ;; *) echo "unsupported arch"; exit 1 ;; esac; \
    curl -fsSL -o /tmp/typst.txz "https://github.com/typst/typst/releases/download/v${TYPST_VERSION}/typst-${TA}.tar.xz"; \
    echo "${SUM}  /tmp/typst.txz" | sha256sum -c -; \
    tar -xJf /tmp/typst.txz -C /tmp && rm /tmp/typst.txz && mv /tmp/typst-${TA}/typst /usr/local/bin/typst && rm -rf /tmp/typst-*

COPY --from=gotools /out/ /usr/local/bin/

# Python tools + app dependencies
COPY backend/requirements.txt /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt \
 && pip install "bbot${BBOT_VERSION:+==${BBOT_VERSION}}" "dnstwist${DNSTWIST_VERSION:+==${DNSTWIST_VERSION}}" "uro${URO_VERSION:+==${URO_VERSION}}"

# gitpin URL SHA DIR checks out one full commit. It refuses anything else: git reads an empty ref as "the latest".
# v0.6 tools. Python ones get their own virtualenvs so their pinned dependencies can't clash with BBOT's.
#   checkdmarc (SPF/DMARC/MTA-STS/BIMI), openSquat (newly registered lookalikes), dnsReaper (takeover signatures)
# dnsReaper's venv gets setuptools<80: its google-cloud-dns dependency still imports pkg_resources, which
# Python 3.12 virtualenvs no longer include.
RUN set -eux; \
    python -m venv /opt/venvs/checkdmarc && /opt/venvs/checkdmarc/bin/pip install "checkdmarc${CHECKDMARC_VERSION:+==${CHECKDMARC_VERSION}}"; \
    ln -s /opt/venvs/checkdmarc/bin/checkdmarc /usr/local/bin/checkdmarc; \
    python -m venv /opt/venvs/opensquat && /opt/venvs/opensquat/bin/pip install "opensquat${OPENSQUAT_VERSION:+==${OPENSQUAT_VERSION}}"; \
    ln -s /opt/venvs/opensquat/bin/opensquat /usr/local/bin/opensquat; \
    gitpin() { test "${#2}" -eq 40 && git init -q "$3" && git -C "$3" fetch -q --depth 1 "$1" "$2" && git -C "$3" checkout -q FETCH_HEAD; }; \
    gitpin https://github.com/punk-security/dnsReaper "${DNSREAPER_REF}" /opt/dnsreaper; \
    python -m venv /opt/venvs/dnsreaper; \
    /opt/venvs/dnsreaper/bin/pip install "setuptools<80" -r /opt/dnsreaper/requirements.txt; \
    printf '#!/bin/sh\ncd /opt/dnsreaper && exec /opt/venvs/dnsreaper/bin/python main.py "$@"\n' > /usr/local/bin/dnsreaper; \
    chmod 755 /usr/local/bin/dnsreaper; \
    gitpin https://github.com/testssl/testssl.sh "${TESTSSL_REF}" /opt/testssl; \
    ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh; \
    gitpin https://github.com/dochne/wappalyzer "${WAPPALYZER_REF}" /opt/wappalyzer; \
    test -n "$(find /opt/wappalyzer -path '*technologies*' -name 'a.json' | head -1)"; \
    checkdmarc -v; opensquat -h >/dev/null; dnsreaper --help >/dev/null; testssl.sh --version >/dev/null

# Non-root user. BBOT keeps its home (module deps, cache) under /home/asm.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin asm \
 && mkdir -p /data /secrets /app && chown asm:asm /data /secrets /app

# Pre-install BBOT module dependencies at build time so scans never install anything.
# Some modules may fail to install on arm64; those modules are then unavailable, which the
# app reports, rather than failing the build.
# Pre-install every BBOT module's dependencies at build time so scans never install anything.
# Runs as root (some modules need apt packages) but with HOME=/home/asm, so BBOT's tool binaries
# land in /home/asm/.bbot where the app (running as asm) expects them; ownership is then handed
# back. The log stays in the image (/tmp is a tmpfs at runtime):
#   docker compose exec asm tail -80 /home/asm/bbot-deps.log
RUN HOME=/home/asm bbot --install-all-deps -y --no-color > /home/asm/bbot-deps.log 2>&1 \
 || (echo "WARNING: some BBOT module deps failed; see /home/asm/bbot-deps.log"; tail -40 /home/asm/bbot-deps.log); \
 chown -R asm:asm /home/asm

# "Install all" also fetches tools this app must never run: raw port scanners (masscan, nmap — the
# gated naabu stage owns port scanning) and login brute-forcers (medusa, legba, hydra, ffuf/webbrute).
# The allowlist already blocks them; deleting them as well keeps the promise that the image contains
# none. The build fails if any remain. nuclei is deliberately NOT in this list: it is a vulnerability
# scanner used only on authorised, off-by-default active passes (the allowlist gates it to active
# scans, and the Options screen requires explicit confirmation), so its binary must stay.
RUN set -eu; \
    for t in masscan nmap medusa legba hydra ffuf; do \
      find / -xdev \( -path /proc -o -path /sys \) -prune -o \( -type f -o -type l \) -name "$t" -print 2>/dev/null \
        | while read -r f; do echo "removing $f"; rm -f "$f"; done; \
    done; \
    for t in masscan nmap medusa legba hydra ffuf; do \
      if command -v "$t" >/dev/null 2>&1 || find /home/asm /usr /opt -xdev \( -type f -o -type l \) -name "$t" 2>/dev/null | grep -q .; then \
        echo "ERROR: $t is still present in the image"; exit 1; fi; \
    done; \
    apt-get purge -y masscan nmap medusa hydra 2>/dev/null || true

# allowlist.TRUFFLEHOG_DETECTORS was read in this version's source. Re-read it (DEV.md) before changing the number.
RUN set -eu; t=/home/asm/.bbot/tools/trufflehog; \
    if [ -x "$t" ]; then v="$("$t" --version 2>&1)"; [ "$v" = "trufflehog 3.100.1" ] || { echo "ERROR: unreviewed version: $v"; exit 1; }; \
    else echo "WARNING: trufflehog is missing; the code-secrets stage will say so"; fi

# Seed nuclei's templates at build time, into the path BBOT's nuclei module uses, so that the template
# refresh BBOT runs at the start of an authorised active scan is a fast incremental update rather than a
# full first-time download. (BBOT's nuclei module always refreshes templates at setup and has no config
# to disable it, so a small outbound fetch still happens at scan time — the same network the passive
# intel sources already use.) Best-effort: a build with no network still succeeds, and --force keeps a
# template-refresh failure from aborting the active pass.
RUN set -eu; \
    NUCLEI="$(command -v nuclei || find /home/asm /usr /opt -type f -name nuclei 2>/dev/null | head -1 || true)"; \
    if [ -n "$NUCLEI" ]; then \
      HOME=/home/asm "$NUCLEI" -update-template-dir /home/asm/.bbot/tools/nuclei-state/templates \
        -update-templates -no-color || echo "WARNING: nuclei template pre-fetch failed (no network at build?)"; \
      chown -R asm:asm /home/asm/.bbot 2>/dev/null || true; \
    else echo "WARNING: nuclei binary not found; active nuclei scans will have no templates"; fi

# BBOT downloads a prebuilt x86-64 Chrome for gowitness, which can't run on Apple silicon (arm64).
# Point that path at Debian's Chromium instead (native on both arches). --no-sandbox is needed
# because the container drops all capabilities; the container itself is the sandbox.
# Its requests go through the app's proxy, which refuses private and metadata addresses (asm/browser_proxy.py).
# <-loopback> matters: without it Chrome leaves loopback and link-local addresses out of the proxy. The WebRTC switch stops
# a page sending UDP around it; Chrome's documented --force-webrtc-... name does nothing in this build, so re-test on an upgrade.
ENV ASM_BROWSER_PROXY_PORT=8899
# ZAP's Firefox: WebRTC sends UDP, which no HTTP proxy sees, so it is off.
RUN echo 'pref("media.peerconnection.enabled", false, locked);' > /etc/firefox-esr/asm.js
RUN set -eu; d=/home/asm/.bbot/tools/chrome-linux; rm -rf "$d"; mkdir -p "$d"; \
    printf '#!/bin/sh\nexec /usr/bin/chromium --no-sandbox --disable-dev-shm-usage --proxy-server=http://127.0.0.1:8899 "--proxy-bypass-list=<-loopback>" --webrtc-ip-handling-policy=disable_non_proxied_udp "$@"\n' > "$d/chrome"; \
    chmod 755 "$d/chrome"; chown -R asm:asm /home/asm/.bbot; "$d/chrome" --version

WORKDIR /app
COPY backend/asm /app/asm
COPY --from=frontend /fe/dist /app/static
RUN python -m compileall -q /app/asm && chown -R root:root /app && chmod -R a+rX /app

ENV ASM_DATA_DIR=/data ASM_SECRETS_DIR=/secrets ASM_STATIC_DIR=/app/static PYTHONPATH=/app \
    HOME=/home/asm _JAVA_OPTIONS="-Xmx2g"
USER asm
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s CMD curl -fsS -H "Host: localhost" http://127.0.0.1:8000/api/health || exit 1
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python", "-m", "asm", "serve"]
