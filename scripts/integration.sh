#!/bin/sh
# Build the integration test binaries as the calling user, then run them as root inside the
# dev container's own network namespace (--network none). The host ruleset is never touched.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
"$ROOT/scripts/dev.sh" make itest-build
exec "$ROOT/scripts/dev.sh" --priv make itest-run
