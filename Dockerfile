# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# Two images from one Dockerfile:
#   docker build --target web      -t sil3ntcor3/rulewarden .
#   docker build --target executor -t sil3ntcor3/rulewarden-executor .
# Base images are pinned by digest; Dependabot keeps them current. The syntax line (Dockerfile
# frontend) is pinned by digest too; update it by hand, Dependabot is not relied on for it.

FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    set -eu; \
    for cmd in rulewarden rulewarden-executor; do \
      CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
        go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=${VERSION}" \
        -o "/out/$cmd" "./cmd/$cmd"; \
    done; \
    mkdir -p /out/data

# Web: no shell, no package manager, nonroot, no capabilities.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS web
LABEL org.opencontainers.image.title="rulewarden" \
      org.opencontainers.image.description="Safe-by-default web UI for iptables (web service)" \
      org.opencontainers.image.source="https://github.com/sil3ntcor3/rulewarden" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/rulewarden /usr/local/bin/rulewarden
# A fresh named volume copies this directory, including its owner.
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
ENV RULEWARDEN_DATA_DIR=/data
EXPOSE 9473
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["/usr/local/bin/rulewarden", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/rulewarden"]

# Executor: needs the iptables and nft user-space tools.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS executor
LABEL org.opencontainers.image.title="rulewarden-executor" \
      org.opencontainers.image.description="Safe-by-default web UI for iptables (privileged executor)" \
      org.opencontainers.image.source="https://github.com/sil3ntcor3/rulewarden" \
      org.opencontainers.image.licenses="Apache-2.0"
# upgrade picks up Debian security fixes released after the pinned base digest.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends iptables nftables ipset \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/rulewarden-executor /usr/local/bin/rulewarden-executor
# Socket directory: setgid and group-owned by web's gid, so the socket web connects to gets
# that group without CAP_CHOWN. A fresh named volume copies owner and mode from here.
RUN install -d -o root -g 65532 -m 2750 /run/rulewarden \
 && install -d -o root -g root -m 0700 /var/lib/rulewarden-executor
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/usr/local/bin/rulewarden-executor", "status"]
ENTRYPOINT ["/usr/local/bin/rulewarden-executor"]
CMD ["serve"]
