#!/bin/sh
# Usage: scripts/coverage-gate.sh PROFILE MIN PKG...
# Fails if the statement coverage of any PKG (import path suffix) in PROFILE is below MIN percent.
set -eu
profile=$1; min=$2; shift 2
status=0
for pkg in "$@"; do
  pct=$(awk -v p="/$pkg/" '
    NR > 1 && index($1, p) {
      n = $(NF-1); total += n; if ($NF > 0) covered += n
    }
    END { if (total == 0) print "0.0"; else printf "%.1f", 100 * covered / total }' "$profile")
  if awk -v a="$pct" -v b="$min" 'BEGIN { exit !(a + 0 < b + 0) }'; then
    echo "FAIL $pkg: ${pct}% < ${min}%"; status=1
  else
    echo "ok   $pkg: ${pct}%"
  fi
done
exit $status
