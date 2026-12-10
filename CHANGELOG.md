# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Users and audit: Security settings (idle timeout 5–240 min, session lifetime 1–72 h,
  lockout threshold 5–50, first lock 1–240 min, maximum lock 1–72 h, require 2FA for all
  admins) that apply without a restart; one 10-minute step-up window for creating users,
  every user action except Unlock, the Security and Syslog settings and unlocking a tool
  owner; ending a user's sessions; audit filters by actor and date, a chain status on open
  and an export event.
- Syslog forwarding of audit events (RFC 5424, facility 13, udp, tcp or tls, at-least-once)
  with a Test connection button and a delivery status. `rulewarden verify-audit [file]`
  checks a remote copy offline.
- `rulewarden recover` (unlock, reset-2fa, reset-password, security-defaults, list-admins) for
  admins locked out of the UI, run on the host with `docker compose exec web`.
- Drift detection: every 30 s (admin setting, 10–600 s) and before every apply, the live
  ruleset is compared with the last confirmed version and each difference is classified as
  rulewarden/unowned, hook, or tool-owned. Rulewarden and unowned drift and hook changes raise
  a banner, are recorded and audited, and can be adopted (recorded as a `drift-adopt` version,
  nothing applied) or discarded (a draft restoring the last confirmed version, applied through
  the normal flow). Tool-owned changes are shown for information only. An apply is refused
  while it would silently absorb unresolved drift.
- Hook repair: each drift scan asks the executor (`repair-hooks`) to put rulewarden's hooks back
  first in their parent chains when Docker or another tool moved or copied them. Repairs run
  without a rollback timer, are audited as `hook.repaired`, and a hook repaired (or failing to
  repair) 3 times in 10 minutes is paused until an operator presses Repair now. A hook confirmed in `DOCKER-USER`
  falls back to FORWARD while `DOCKER-USER` doesn't exist. Settings → Drift can turn it off.
- A hook deleted from every chain (the runbook's emergency unhook) is not re-inserted by drift
  scans: it stays hook drift with a note and a Repair now button. Repairs the kernel took but
  that could not be verified, and repairs cut short by an executor restart, are audited as
  `hook.repaired` with `"verified": false` and the reason.
- ufw and firewalld banners on every page, and an apply gate: while one is active, an admin
  must acknowledge it on the Coexistence page (step-up, audited) before changes can be applied.
  The acknowledgement is dropped after 3 consecutive scans without the tool.
- The Coexistence page explains each component (iptables, Docker with bridges and published
  ports, ufw, firewalld, native nftables tables, other tools and their prefixes).
- A weekly and on-demand CI check that a real Docker Engine 29.10.1 keeps `DOCKER-USER` and
  rulewarden's hook across a daemon restart (ADR-0004: pending first run).
- The draft page warns when the draft still holds the changes of the user's last apply,
  which was rolled back.
- Persistence across reboots (ADR-0004): after each confirm or drift adopt, the executor
  writes rulewarden-owned and unowned rules and built-in policies to
  `/etc/iptables/rules.v4` for `netfilter-persistent`, never other tools' rules. A rulewarden
  hook inside `DOCKER-USER` is written at the top of `FORWARD`, because Docker's chains don't
  exist yet at boot. `RULEWARDEN_PERSIST=none` turns this off.
- The UI warns when netfilter-persistent is not installed, and raises an error banner when the
  boot file was changed outside rulewarden (for example by `netfilter-persistent save`). An
  admin can rewrite it from the last confirmed state (Settings → Persistence).
- When the executor starts and rulewarden's chains are entirely missing, it restores the last
  confirmed state atomically, without touching other tools' rules, and the restore is
  audited. Any other difference is left to drift detection.
- Import and export (`/transfer`). An `iptables-save` file (pasted or uploaded, up to 1 MiB)
  is previewed chain by chain and then added to the draft: each chain in the file replaces
  the draft's version, other tools' rules inside built-in chains stay as they are, tool-owned
  chains are skipped unless their owner is unlocked, and an optional "replace" mode deletes
  user chains the file doesn't contain. Applying it records an `import` version. The live
  ruleset, the draft and any version can be exported in full or as the persistable part.
  Imports and exports are audited (`draft.imported`, `ruleset.exported`).
- Wizards (`/wizards`): allow a port or service, block an IP or range, port forward (DNAT) and
  NAT/masquerade. Each shows the exact rules, warns about management ports opened to anyone,
  Docker-published ports it would take over and `net.ipv4.ip_forward=0`, refuses to block the
  user's own address unless acknowledged, and adds the rules to the draft. Missing `RW-*`
  chains and their hooks are created (the FORWARD hook in `DOCKER-USER` on Docker hosts).
- Templates (`/templates`): built-ins (baseline host, restrict the rulewarden UI to a subnet,
  web server, WireGuard endpoint, log and drop) and user templates with typed parameters
  (`cidr`, `port`, `iface`, `text`). Using one previews the exact rules and adds them to a
  chosen chain and position of the draft, optionally with the template's suggested policy.
  Rules can be saved as a template from the chain page; built-ins can be duplicated. Template
  changes are audited (`template.created`, `template.updated`, `template.deleted`).

### Changed

- Invariant 3 now names two exceptions to the rollback timer, both of which only re-establish
  confirmed state: the start-up restore and hook repair.
- ADR-0005 is Accepted. Its "ufw installed but disabled" row is removed, and the tool prefix
  list is host configuration (`RULEWARDEN_EXTRA_TOOL_PREFIXES`).

### Fixed

- The dashboard no longer says persistence is not managed; it shows the boot-file state.
- Reverting to a version (and discarding drift) no longer replaces whole built-in chains:
  rulewarden-owned and unowned rules are restored, and rules a tool added since (for example
  a Docker MASQUERADE in nat POSTROUTING) are kept. A missing rulewarden hook inside Docker's
  DOCKER-USER chain can now be restored without unlocking Docker.

- MVP: the privileged executor (atomic per-chain apply with `iptables-restore`, journal,
  backend-owned rollback timer, three-way merge rollback, phase-2 chain deletion) and the
  unprivileged web service (staged drafts, rule-level diff, lockout analysis for SSH, the UI
  and Docker published ports, apply/confirm/rollback, history with revert, coexistence view,
  per-owner unlock for tool-owned chains).
- Local users with Argon2id, TOTP 2FA with recovery codes, admin/operator/viewer roles,
  first-run setup token, and a hash-chained audit log with NDJSON export.
- Self-signed TLS on first run, strict CSP, CSRF protection, security headers.
- Docker images (distroless web, Debian executor), Compose files, CI (lint, tests,
  network-namespace integration tests, CodeQL, Trivy) and a release workflow.
- Design documentation: architecture, ADRs 0001–0005, threat model, UI/UX specification with
  wireframes, MVP vs production scope, and test plan.
- Repository scaffold: license (Apache-2.0), security policy, contributing guide.
