# ADR-0002: Privilege separation (web and executor)

- **Status:** Proposed (Checkpoint 2)
- **Date:** 2026-12-04

## Context

Changing the host's iptables rules from a container requires the host network namespace and
`CAP_NET_ADMIN`. On the legacy backend it also requires `CAP_NET_RAW`. Whoever holds that
capability controls the host's packet filtering and NAT, which is effectively root-equivalent on
the network stack: they can intercept, redirect or blackhole traffic.

Most of rulewarden's code handles **untrusted input**: HTTP requests, cookies, login attempts,
uploaded `iptables-save` files and template parameters. A single process doing both would put
that whole attack surface next to `CAP_NET_ADMIN`.

## Options considered

1. **Single privileged container.** Simplest. Any bug in HTTP handling, templates, the SQLite
   driver or the import parser becomes code execution with `CAP_NET_ADMIN` on the host network.
2. **Web plus privileged executor over a Unix socket (structured operations only).** Two
   containers, a narrow protocol, and independent re-validation in the executor.
3. **Web plus a host-installed helper** (a systemd service or a sudoers entry). Moves the
   privilege out of Docker entirely, but breaks "deploy with `docker compose up -d`", needs host
   packaging, and a sudo-based design invites command-string construction.

## Decision

**Option 2.**

| | rulewarden-web | rulewarden-executor |
|---|---|---|
| User | uid 65532 (nonroot) | uid 0 *inside the container*, without user-namespace remap (not possible with the host network namespace) |
| Capabilities | none (`cap_drop: [ALL]`) | `cap_drop: [ALL]`, `cap_add: [NET_ADMIN]`, plus `NET_RAW` only when the legacy backend is detected |
| Filesystem | read-only root, `tmpfs /tmp`, data volume | read-only root, state volume, `/etc/iptables` (rw, for persistence), `/run/xtables.lock`, `/etc/alternatives` (ro) |
| Network | host (see below) | host (required) |
| Other | `no-new-privileges`, default seccomp and AppArmor profiles, **never** `--privileged` | same |
| Accepts | HTTPS from users | JSON ops from web's uid on a Unix socket only. No TCP listener. |

Why the executor runs as uid 0: Docker only grants added capabilities to a non-root process if
they are set as ambient or file capabilities, and iptables tools assume root. With every
capability except `NET_ADMIN` dropped, root inside the container cannot read host files outside
its mounts, load kernel modules, use `mount` or `ptrace`, or escape through `CAP_SYS_ADMIN`.

**Executor safeguards (defence in depth if web is compromised):**

- Accepts only structured `ChangeSet` requests (per-chain create, replace, delete or set-policy).
  It never accepts raw restore text, command lines or file paths.
- Re-parses and re-validates every field with the shared allowlist schema. It renders the
  restore payload itself and passes it to `iptables-restore` on **stdin** using
  `exec.Command` with a fixed argument vector. It never invokes a shell.
- Enforces the protection policy: it re-classifies every touched chain from its own snapshot.
  It writes tool-owned chains (Docker, ufw, …) only when the host-level setting
  `RULEWARDEN_FOREIGN_EDITS=allow` is set **and** the request carries an explicit
  acknowledgement for that owner. It also rejects stale changes (freshness check against each
  chain's base hash).
- Enforces a mandatory rollback timer in [15, 600] seconds, one pending apply at a time, and a
  rate limit on applies.
  *As built (2026-12-11).* No apply rate limit was built. One pending apply at a time and the
  mandatory timer bound what a peer can do, and the executor refuses to start with a timer
  window outside [15, 600] seconds. A rate limit would not bound a compromised web service,
  which can apply and confirm any valid rule (threat model E2).
- Checks the peer uid with `SO_PEERCRED`. The socket is `0660` on a volume mounted only into the
  two services.
- Logs every operation to stdout as structured JSON. This is a second audit trail that web
  cannot rewrite.

**Web uses host networking too.** UI traffic then reaches the host's `filter INPUT` exactly like
SSH does. That makes lockout analysis for "the UI's own port" exact, and the UI stays reachable
whatever happens to Docker's NAT and FORWARD rules.
*Trade-off:* web can open connections to services bound to the host's loopback (for example
databases published on `127.0.0.1`). This is accepted because web holds no capabilities, runs as
nonroot with a read-only root filesystem and no shell, and an attacker who compromises it already
gains the more powerful ability to submit firewall changes through the executor. The threat model
lists this as residual risk. Operators who want stronger isolation can run web on a bridge
network with a published port. That mode is documented as supported, with the caveat that lockout
analysis for the UI port becomes best-effort.

## Consequences

- **Positive:** the privileged code is small (target under 2,000 lines excluding the shared rules
  package), has no HTTP stack, no database and no user-input parsing beyond the strict schema. A
  web compromise cannot run commands or skip the rollback timer. With
  `RULEWARDEN_FOREIGN_EDITS=deny` it cannot touch tool-owned chains either.
- **Negative:** two images to build, scan and publish, plus a socket protocol to version
  (`"v": 1`). Compose handles the wiring, so users still run one `docker compose up -d`.
- **Residual risk:** whoever controls web can still apply arbitrary *valid* rules, for example
  to open a port, and with the default `RULEWARDEN_FOREIGN_EDITS=allow` it can also edit Docker's
  or ufw's chains. This is inherent to a tool that is meant to manage every chain. Hosts that
  don't need tool-owned editing should set `deny`. It is mitigated by auth,
  2FA, RBAC, audit logging, lockout analysis and the executor's own logs.
