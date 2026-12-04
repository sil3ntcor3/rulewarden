# Development and test image: Go toolchain plus the real iptables/nftables binaries.
# Used by the Makefile so no Go toolchain is needed on the host, and by integration tests,
# which run inside the container's own network namespace (never the host's).
FROM golang:1.27.4-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28
RUN apt-get update \
 && apt-get install -y --no-install-recommends iptables nftables \
 && rm -rf /var/lib/apt/lists/*
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
WORKDIR /src
# Non-root by default. scripts/dev.sh passes the caller's uid, or --user 0:0 (in a netns with
# only NET_ADMIN/NET_RAW) for the integration tests.
USER 65532:65532
