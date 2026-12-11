#!/bin/sh
# Tests the capability normalisation of e2e-inspect.sh on fixture text only. The `normcaps`
# subcommand reads stdin and never calls docker, so this is safe on any host.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
SUT="$HERE/e2e-inspect.sh"
fail() { echo "FAIL: $*" >&2; exit 1; }
norm() { printf '%b' "$1" | "$SUT" normcaps; }
expect() { # <label> <expected> <input>
  got="$(norm "$3")"
  [ "$got" = "$2" ] || fail "$1: expected '$2', saw '$got'"
}

expect "prefixed" "NET_ADMIN" "CAP_NET_ADMIN\n"
expect "plain" "NET_ADMIN" "NET_ADMIN\n"
expect "empty" "" ""
expect "blank lines" "" "\n\n"
expect "multiple" "NET_ADMIN NET_RAW" "CAP_NET_ADMIN\nNET_RAW\n"
expect "drop all" "ALL" "ALL\n"
expect "drop all prefixed" "ALL" "CAP_ALL\n"
# Only a leading prefix is stripped.
expect "inner CAP_" "FOO_CAP_BAR" "FOO_CAP_BAR\n"
echo "ok   e2e-inspect normcaps"
