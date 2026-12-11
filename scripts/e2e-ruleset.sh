#!/bin/sh
# Ruleset snapshot helpers for the e2e job. Only `save` touches the host (read-only
# iptables-save), and it runs on a disposable CI runner only.
#   e2e-ruleset.sh save <file>      sudo iptables-save | normalize > file
#   sudo iptables-save | e2e-ruleset.sh compare <file>
#                                   normalize stdin, diff -u file against it; non-zero on a change
#   e2e-ruleset.sh normalize        stdin -> stdout: drop comments, zero counters
set -eu

normalize() {
  grep -v '^#' | sed -E 's/\[[0-9]+:[0-9]+\]/[0:0]/'
}

case "${1:-}" in
  normalize)
    normalize
    ;;
  save)
    [ $# -eq 2 ] || { echo "usage: $0 save <file>" >&2; exit 2; }
    sudo iptables-save | normalize > "$2"
    ;;
  compare)
    [ $# -eq 2 ] || { echo "usage: $0 compare <file>" >&2; exit 2; }
    want="$(mktemp)"
    got="$(mktemp)"
    trap 'rm -f "$want" "$got"' EXIT
    normalize < "$2" > "$want"
    normalize > "$got"
    diff -u "$want" "$got"
    ;;
  *)
    echo "usage: $0 save <file> | compare <file> | normalize" >&2
    exit 2
    ;;
esac
