#!/bin/sh
# Ruleset snapshot helpers for the e2e job. Only `save` touches the host (read-only
# iptables-save), and it runs on a disposable CI runner only.
#   e2e-ruleset.sh save <file>      iptables-save (status checked, *filter required) -> normalize
#   sudo iptables-save | e2e-ruleset.sh compare <file>
#                                   normalize stdin, diff -u file against it; non-zero on a change
#   e2e-ruleset.sh check-dump       stdin must hold a *filter table (guards against empty dumps)
#   e2e-ruleset.sh normalize        stdin -> stdout: drop comments, zero counters
set -eu

normalize() {
  grep -v '^#' | sed -E 's/^(:[^ ]+ [^ ]+) \[[0-9]+:[0-9]+\]$/\1 [0:0]/'
}

# A real iptables-save dump always has a *filter table; refuse anything else.
check_dump() {
  input="$(cat)"
  printf '%s\n' "$input" | grep -q '^\*filter$' || {
    echo "e2e-ruleset: no *filter table in the dump" >&2
    return 1
  }
  printf '%s\n' "$input"
}

case "${1:-}" in
  check-dump)
    check_dump
    ;;
  normalize)
    normalize
    ;;
  save)
    [ $# -eq 2 ] || { echo "usage: $0 save <file>" >&2; exit 2; }
    dump="$(mktemp)"
    trap 'rm -f "$dump"' EXIT
    # shellcheck disable=SC2024 # the redirect target is our own temp file
    sudo iptables-save > "$dump" || { echo "e2e-ruleset: iptables-save failed" >&2; exit 1; }
    check_dump < "$dump" > /dev/null || exit 1
    normalize < "$dump" > "$2"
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
    echo "usage: $0 save <file> | compare <file> | check-dump | normalize" >&2
    exit 2
    ;;
esac
