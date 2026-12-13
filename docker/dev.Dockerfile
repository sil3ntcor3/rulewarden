# Development and test image: Go toolchain plus the real iptables/nftables binaries.
# Used by the Makefile so no Go toolchain is needed on the host, and by integration tests,
# which run inside the container's own network namespace (never the host's).
FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001
RUN apt-get update \
 && apt-get install -y --no-install-recommends iptables nftables ipset \
 && rm -rf /var/lib/apt/lists/*
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
WORKDIR /src
# Non-root by default. scripts/dev.sh passes the caller's uid, or --user 0:0 (in a netns with
# only NET_ADMIN/NET_RAW) for the integration tests.
USER 65532:65532
