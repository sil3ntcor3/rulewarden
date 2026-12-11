#!/bin/sh
# Static policy checks for GitHub Actions workflows. Read-only; uses only awk and POSIX sh.
#
# Usage: sh scripts/workflow-policy.sh [DIR]     (DIR defaults to .github/workflows)
# Exit 0 when every *.yml and *.yaml in DIR passes; otherwise prints "file:line: reason" and exits 1.
#
# Rules:
#   1. No pull_request_target anywhere.
#   2. Every uses: value is a local ./ path, or owner/repo[/path]@<40 lowercase hex>.
#   3. Every uses: docker://... value and every image: key carries @sha256:<64 lowercase hex>.
#   4. Each workflow has a top-level permissions: key.
#
# Controller ruling 3 on rule 3: it covers `uses: docker://...` values and `image:` keys. It
# accepts @sha256:<64 lowercase hex> or a digest expression @${{ ... }} (release.yml scans the
# digest its own publish job produced). `docker run` lines are out of scope: they run images built
# in the same job, and the pin of the actionlint image is reviewed by hand.
#
# Limits: the checks are line-based by design. Flow-style steps (`- { uses: ... }`) and a space
# before the colon (`uses :`) are not detected; actionlint does not flag them either.
set -eu

DIR="${1:-.github/workflows}"
[ -d "$DIR" ] || { echo "workflow-policy: no such directory: $DIR" >&2; exit 2; }

status=0
found=0
for f in "$DIR"/*.yml "$DIR"/*.yaml; do
  [ -f "$f" ] || continue
  found=1
  awk -v name="$(basename "$f")" '
    function bad(msg) { printf "%s:%d: %s\n", name, NR, msg; failed = 1 }
    function ishex(s, n) { return length(s) == n && s ~ /^[0-9a-f]+$/ }
    function digest_ok(v,   i, d) {
      i = index(v, "@sha256:")
      if (i > 0) { d = substr(v, i + 8); return ishex(d, 64) }
      i = index(v, "@${{")
      return (i > 0 && v ~ /\}\}$/)
    }
    function clean(v) {
      sub(/[ \t]+#.*$/, "", v)
      sub(/^[ \t]+/, "", v); sub(/[ \t\r]+$/, "", v)
      if (v ~ /^".*"$/ || v ~ /^\047.*\047$/) v = substr(v, 2, length(v) - 2)
      return v
    }
    /^[ \t]*#/ { next }
    /^permissions:/ { perms = 1 }
    /pull_request_target/ { bad("pull_request_target is not allowed") }
    /^[ \t]*(-[ \t]+)?uses:/ {
      v = $0; sub(/^[ \t]*(-[ \t]+)?uses:/, "", v); v = clean(v)
      if (v ~ /^\.\//) next
      if (v ~ /^docker:\/\//) {
        if (!digest_ok(v)) bad("docker:// reference must carry @sha256: and 64 lowercase hex characters: " v)
        next
      }
      at = index(v, "@")
      ref = (at > 0) ? substr(v, at + 1) : ""
      path = (at > 0) ? substr(v, 1, at - 1) : v
      if (path !~ /^[A-Za-z0-9._-]+\/[A-Za-z0-9._\/-]+$/ || !ishex(ref, 40))
        bad("uses must be pinned to a 40-character commit SHA: " v)
      next
    }
    /^[ \t]*(-[ \t]+)?image:/ {
      v = $0; sub(/^[ \t]*(-[ \t]+)?image:/, "", v); v = clean(v)
      if (v != "" && !digest_ok(v)) bad("image must carry @sha256: and 64 lowercase hex characters: " v)
    }
    END {
      if (!perms) { printf "%s:1: missing top-level permissions: key\n", name; failed = 1 }
      exit failed ? 1 : 0
    }
  ' "$f" || status=1
done
[ "$found" -eq 1 ] || { echo "workflow-policy: no *.yml or *.yaml files in $DIR" >&2; exit 2; }
exit "$status"
