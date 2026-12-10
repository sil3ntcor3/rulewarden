# CLAUDE.md: project conventions for rulewarden

rulewarden is a safe-by-default web UI for managing IPv4 iptables on a single Linux host
(Ubuntu/Debian, Docker Compose). Read `docs/architecture.md` and `docs/adr/` before changing
anything in the apply, rollback, ownership or executor code.

## Invariants (never break these)

1. **No shell, no string-built commands.** Run `iptables-save` and `iptables-restore` with
   `exec.Command` and a fixed argv. Restore payloads go on stdin and are rendered from the typed
   model in `internal/rules`.
2. **Ownership and protection.** Any iptables chain is editable, but an apply writes **only the
   chains the draft touched**, each replaced atomically after a freshness check. Untouched
   chains are never in a payload. Tool-owned chains (Docker, ufw, …) are writable only when the
   owner is unlocked in the UI, the apply carries an owner acknowledgement, and the executor's
   host setting `RULEWARDEN_FOREIGN_EDITS` is `allow`. The executor enforces this independently
   of web. Tool-owned edits are runtime-only and never persisted. New rules default to `RW-*`
   chains (the FORWARD hook lives in `DOCKER-USER` on Docker hosts).
3. **Every apply is atomic and has a rollback timer** owned by the executor (15–600 s), with the
   journal written before the kernel is touched. Only confirmed state is persisted. Two
   exceptions have no timer because they only re-establish confirmed state: the start-up
   restore (ADR-0004) and hook repair (ADR-0005 §5).
4. **`iptables-restore --test` checks syntax only.** Reference and semantic checks are our job.
   Delete chains in a separate phase-2 transaction.
5. **Web has no capabilities.** Only the executor holds `CAP_NET_ADMIN`. Never use `--privileged`.
6. **No private data in the repo:** use RFC 5737 addresses (192.0.2.0/24, 198.51.100.0/24,
   203.0.113.0/24), `example.com`, and users like `alice`/`bob`. Host-specific values live in the
   gitignored `.env.dev.local` (template: `.env.dev.local.example`).

## Workflow

- Feature branches (`feat/`, `fix/`, `docs/`, `chore/`) → PR into `main`. Use Conventional Commits.
- Test first where practical. The coverage gate is at least 80% for `internal/rules`,
  `internal/diff`, `internal/lockout` and the executor apply path.
- Kernel-level tests run inside a throwaway network namespace (`sudo unshare --net`). Never
  against the host's live ruleset.
- Verify current versions of libraries, images and Actions before adding or bumping them. Pin
  Actions by commit SHA and base images by digest.
- Separate facts from assumptions in reports to the maintainer. Stop at the agreed checkpoints.

## Dev/test host safety (when touching a real host)

1. Discover read-only first. Get explicit approval before the first state-changing command.
2. Before each live-ruleset change: `sudo iptables-save > ~/fw-baseline-<ts>.rules`, then arm a
   dead-man switch: `sudo systemd-run --on-active=5min --timer-property=AccuracySec=1s --unit=rw-deadman-<ts> /bin/sh -c '/usr/sbin/iptables-restore < /home/<user>/fw-baseline-<ts>.rules'`.
   Arm it only when the maintainer is ready to click Apply (drafting changes nothing live):
   a 5-minute window does not survive a slow round trip. Cancel it
   (`systemctl stop rw-deadman-<ts>.timer`) only after confirming SSH still works.
3. Never block 22/tcp or the admin workstation's source IP. Never touch the real host's Docker or ufw chains: the product's tool-owned editing is tested only in network namespaces with fixtures.
4. At the end of the session, diff the live ruleset against the baseline and show the result to
   the maintainer.
5. Watch for native nftables tables from other software (VPN clients, firewalld). They filter
   independently of iptables.

## Layout (planned)

```text
cmd/rulewarden/            web service
cmd/rulewarden-executor/   privileged executor
internal/rules/            model, parser, renderer, validator (shared)
internal/diff/             rule-level diff
internal/lockout/          packet evaluator and probes
internal/executor/         socket server, apply/rollback, journal, backend detection
internal/web/              handlers, templates, static assets (embedded)
internal/store/            SQLite, migrations
docs/                      architecture, ADRs, threat model, UI spec, runbook
```

## Commands

Filled in once Phase 2 adds the Makefile: `make test`, `make test-integration`, `make lint`,
`make build`, `docker compose up -d`.
