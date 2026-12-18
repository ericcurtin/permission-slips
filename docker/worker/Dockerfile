# Worker image used for both runs of the demo:
#   run A: plain docker container (no OpenShell, open network)
#   run B: OpenShell sandbox created from this image under the approved policy
# It holds Node, the pinned OpenClaw release, curl and the in-sandbox helper CLI.
FROM nvcr.io/nvidia/base/ubuntu:24.04

ARG NODE_VERSION=24.22.3
ARG OPENCLAW_VERSION=2026.12.13

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl xz-utils git \
 && rm -rf /var/lib/apt/lists/*

RUN arch="$(uname -m)"; case "$arch" in aarch64) narch=arm64;; x86_64) narch=x64;; *) echo "unsupported arch $arch"; exit 1;; esac \
 && curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${narch}.tar.xz" -o /tmp/node.tar.xz \
 && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 \
 && rm /tmp/node.tar.xz \
 && npm install -g "openclaw@${OPENCLAW_VERSION}" \
 && npm cache clean --force

# The base image ships a user called ubuntu at uid 1000. Rename it so the
# policy can say run_as_user: sandbox.
RUN usermod -l sandbox -d /sandbox -m ubuntu 2>/dev/null || true; \
    groupmod -n sandbox ubuntu 2>/dev/null || true; \
    mkdir -p /sandbox && chown -R 1000:1000 /sandbox

LABEL pslips.component="worker"
USER sandbox
WORKDIR /sandbox
