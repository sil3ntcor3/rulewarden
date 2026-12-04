#!/bin/sh
# Run a command inside the rulewarden dev container (Go toolchain + iptables).
#   scripts/dev.sh make test
#   scripts/dev.sh --priv make test-integration   # root + NET_ADMIN in the container's OWN netns
# Privileged runs use --network none, so the host's firewall is never touched.
set -eu
IMAGE="${DEV_IMAGE:-rulewarden-dev:latest}"
CACHE="${GOCACHE_VOL:-rulewarden-gocache}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UIDGID="$(id -u):$(id -g)"

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build -q -t "$IMAGE" -f "$ROOT/docker/dev.Dockerfile" "$ROOT/docker" >/dev/null
fi
# The shared module/build cache volume must be writable by the calling user.
docker run --rm --user 0:0 --network none -v "$CACHE:/cache" "$IMAGE" sh -c "mkdir -p /cache/build /cache/mod && chown -R $UIDGID /cache"

COMMON="-v $ROOT:/src -v $CACHE:/cache -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod -w /src"

if [ "${1:-}" = "--priv" ]; then
  shift
  # shellcheck disable=SC2086
  exec docker run --rm --user 0:0 --network none --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW \
    -e GOFLAGS=-buildvcs=false $COMMON "$IMAGE" "$@"
fi
# shellcheck disable=SC2086
exec docker run --rm --user "$UIDGID" -e HOME=/tmp -e GOFLAGS=-buildvcs=false $COMMON "$IMAGE" "$@"
