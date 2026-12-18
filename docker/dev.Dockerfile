# Development and test image: Go toolchain plus the real iptables/nftables binaries.
# Used by the Makefile so no Go toolchain is needed on the host, and by integration tests,
# which run inside the container's own network namespace (never the host's).
FROM golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c
RUN apt-get update \
 && apt-get install -y --no-install-recommends iptables nftables ipset \
 && rm -rf /var/lib/apt/lists/*
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
WORKDIR /src
# Non-root by default. scripts/dev.sh passes the caller's uid, or --user 0:0 (in a netns with
# only NET_ADMIN/NET_RAW) for the integration tests.
USER 65532:65532
