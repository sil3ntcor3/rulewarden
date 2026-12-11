#!/bin/sh
# Tests workflow-policy.sh on fixture workflows only. Each fixture is copied alone into a
# temporary directory, so no real workflow or docker is touched.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
SUT="$HERE/workflow-policy.sh"
FIX="$HERE/testdata/workflow-policy"
fail() { echo "FAIL: $*" >&2; exit 1; }
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

run() { # <fixture> ; sets out and rc
  rm -rf "$TMP/d"; mkdir "$TMP/d"
  cp "$FIX/$1" "$TMP/d/$1"
  rc=0
  out="$(sh "$SUT" "$TMP/d" 2>&1)" || rc=$?
}
expect_pass() {
  run "$1"
  [ "$rc" -eq 0 ] || fail "$1: expected exit 0, saw $rc: $out"
  [ -z "$out" ] || fail "$1: expected no output, saw: $out"
}
expect_fail() { # <fixture> <reason substring> <line>
  run "$1"
  [ "$rc" -eq 1 ] || fail "$1: expected exit 1, saw $rc: $out"
  case "$out" in *"$1:$3: "*"$2"*) ;; *) fail "$1: expected '$1:$3: ...$2', saw: $out" ;; esac
}

expect_pass good.yml
expect_fail tag.yml "pinned to a 40-character commit SHA" 9
expect_fail branch.yml "pinned to a 40-character commit SHA" 9
expect_fail prt.yml "pull_request_target" 3
expect_fail docker-tag.yml "@sha256:" 11
expect_fail no-perms.yml "top-level permissions" 1

expect_fail quoted-tag.yml "pinned to a 40-character commit SHA" 9
expect_fail upper-sha.yml "pinned to a 40-character commit SHA" 9
expect_pass sha-comment.yml
expect_pass image-expr.yml
# GitHub also runs *.yaml.
expect_fail yaml-ext.yaml "pinned to a 40-character commit SHA" 9

# A directory with no *.yml or *.yaml workflow at all is an error (exit 2), not a pass.
rm -rf "$TMP/e"; mkdir "$TMP/e"; rc=0
sh "$SUT" "$TMP/e" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 2 ] || fail "empty dir: expected exit 2, saw $rc"

# A missing directory is an error, not a pass.
rc=0; sh "$SUT" "$TMP/missing" >/dev/null 2>&1 || rc=$?
[ "$rc" -ne 0 ] || fail "missing dir: expected non-zero exit"
echo "ok   workflow-policy"
