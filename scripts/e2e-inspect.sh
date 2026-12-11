#!/bin/sh
# Asserts the compose stack's hardening on a running stack (docker inspect only, read-only).
# Exit 0 when every assertion holds; each failure prints what was seen.
# Run from the repo root with .env present: docker compose interpolates RULEWARDEN_SECRET_KEY.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
FAILED=0

# normcaps: read capability names (one per line) on stdin, strip a leading CAP_ (Docker reports
# HostConfig.CapAdd/CapDrop with it, compose files do not), print them space-separated, no
# trailing space.
normcaps() {
  sed -e 's/^CAP_//' -e '/^$/d' | tr '\n' ' ' | sed -e 's/ $//'
}
if [ "${1:-}" = "normcaps" ]; then
  normcaps
  exit 0
fi

check() { # <label> <expected> <actual>
  if [ "$2" = "$3" ]; then
    echo "ok   $1"
  else
    echo "FAIL $1: expected '$2', saw '$3'" >&2
    FAILED=1
  fi
}

insp() { docker inspect --format "$2" "$1"; }

for svc in executor web; do
  id="$(docker compose --project-name rulewarden ps -q "$svc")"
  if [ -z "$id" ]; then
    echo "FAIL $svc: container not found" >&2
    FAILED=1
    continue
  fi
  check "$svc privileged" false "$(insp "$id" '{{.HostConfig.Privileged}}')"
  check "$svc readonly rootfs" true "$(insp "$id" '{{.HostConfig.ReadonlyRootfs}}')"
  check "$svc network mode" host "$(insp "$id" '{{.HostConfig.NetworkMode}}')"
  # SecurityOpt is a list; render it space-separated and match the whole word.
  secopt="$(insp "$id" '{{range .HostConfig.SecurityOpt}}{{.}} {{end}}')"
  case " $secopt" in
    *" no-new-privileges:true "*) echo "ok   $svc no-new-privileges" ;;
    *) echo "FAIL $svc no-new-privileges: SecurityOpt is '$secopt'" >&2; FAILED=1 ;;
  esac
  capadd="$(insp "$id" '{{range .HostConfig.CapAdd}}{{.}}{{"\n"}}{{end}}' | normcaps)"
  capdrop="$(insp "$id" '{{range .HostConfig.CapDrop}}{{.}}{{"\n"}}{{end}}' | normcaps)"
  case " $capdrop " in
    *" ALL "*) echo "ok   $svc cap_drop ALL" ;;
    *) echo "FAIL $svc cap_drop ALL: CapDrop is '$capdrop'" >&2; FAILED=1 ;;
  esac
  case "$svc" in
    web)
      check "web user" "65532:65532" "$(insp "$id" '{{.Config.User}}')"
      check "web CapAdd empty" "" "$capadd"
      ;;
    executor)
      check "executor CapAdd" NET_ADMIN "$capadd"
      ;;
  esac
done

exit "$FAILED"
