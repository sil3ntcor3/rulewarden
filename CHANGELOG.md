# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-15

First stable release.

### Added

- Named IPv4 hosts, networks and groups through **IP sets**, with source and destination
  selectors, draft review, rollback and drift detection. Set matching requires `NET_RAW`
  on the executor. Hosts using `netfilter-persistent` also need the boot plugin.
  Setup warnings link to the [installation and verification steps](README.md#ip-sets).
- "Tool overwrote your edit" notices: when Docker (or another tool) undoes a rule you added or
  removed among its rules (in its chains, or its jumps in built-in chains), for example on a
  restart or after a reboot, the Drift page says so, with **Re-apply my change** (only your edit
  merged onto the chain as it is now, drafted, never applied by itself) and **Dismiss**. A later
  confirmed change takes over only the rules it touches itself; the notice closes once nothing of
  your edit is left to watch.
- "Move into rulewarden's chain" in the row menu of an unowned rule in a built-in chain, with a
  warning about the changed evaluation order. RETURN and goto rules are refused.
- Native nftables change notices: tables added, removed or changed (counters ignored) are listed
  on the Drift page and the dashboard; added and removed tables are audited as
  `nft.table_added` and `nft.table_removed`. The newest 200 changes are kept.
- `GET /readyz`: 200 `ready` only while the database and the executor answer, otherwise 503. The
  container healthcheck stays on `/healthz`.

### Changed

- The ruleset chain page no longer shows a "Use a larger screen for editing" notice on narrow
  screens.

## [0.9.1] - 2026-12-12

Pre-release. The application code is the same as 0.9.0; this release completes the publishing
that 0.9.0's release run did not finish.

### Fixed

- The release's `sbom` job creates its output directory before writing the SBOMs. Without it
  the v0.9.0 tag published its images but failed before creating the GitHub release.

## [0.9.0] - 2026-12-12

First tagged pre-release. Its images (`0.9.0`) are on Docker Hub, but its release run stopped
before creating the GitHub release and its SBOM assets; see 0.9.1.

### Added

- Security review against the threat model (`docs/security-review.md`): file:line evidence and a
  test or check for every threat, a socket and a workflow attack pass, the live repository
  settings, and the accepted risks. The threat model is corrected where it disagreed with the
  code, and its §5 checklist links each lasting check.
- Lasting security checks: a route-table test that every route and error path carries the
  security headers, and that every route has an expected role and is denied below it; socket
  tests and a fuzz target for executor request decoding (in the CI `fuzz` job and the nightly
  run); `scripts/workflow-policy.sh` and actionlint in the CI `lint` job; Trivy secret scans of
  both images in the CI `images` job and in the release; tests for login throttling, proxy
  headers, output escaping, confirm rights, the self-signed certificate and the socket mode.
- The CI coverage gate includes `internal/archive`, `internal/backup` and, in unit tests,
  `internal/executor`.
- Tests that viewers and operators are served on every route at or below their role, and a
  deterministic version of the test that a sign-in's audit row survives an ended request.
- Backup and restore: `rulewarden backup` writes one tar archive (manifest, the web database
  with an empty `sessions` table, the last confirmed ruleset and the apply outcomes) to stdout
  through a new read-only `export-state` executor operation, and refuses while an apply or hook
  repair is pending. `rulewarden restore` and `rulewarden-executor restore` put it back offline,
  check the manifest's hashes and never touch the kernel, the boot file or a journal. The
  operations runbook gains install, upgrade, backup and restore, and health-check sections.
- An `upgrade-restore` CI job on a GitHub-hosted runner: it installs the last published `edge`
  images, upgrades to the PR's build, takes a backup, wipes the volumes and restores on the same
  host and on a rebuilt one, checks that the ruleset is untouched, and exercises the refusals.
- End-to-end tests: a Playwright suite in CI (`e2e` job) that follows the README install on a
  GitHub-hosted runner and drives the real stack: setup and TOTP, apply and confirm, timeout
  rollback, lockout warning, revert, keyboard reorder and an axe accessibility scan in both
  themes. It checks the container hardening with `docker inspect` and fails if the runner's
  ruleset differs from its baseline afterwards. See `e2e/README.md`.
- Release pipeline (`.github/workflows/release.yml`): a `vX.Y.Z` tag, or CI succeeding on a
  push to `main`, publishes `sil3ntcor3/rulewarden` and `sil3ntcor3/rulewarden-executor` to
  Docker Hub for linux/amd64 and linux/arm64. A job without secrets (`images.yml`, which also
  runs on pull requests) builds every platform image, scans it with Trivy (vulnerabilities
  CRITICAL and HIGH, and secrets) and starts it once; only then does the credentialed job push both images by digest, check
  that each platform's pushed layers are exactly the scanned ones, and apply the tags.
  Releases get `X.Y.Z`, `X.Y`, `X` and `latest`; `main` gets `edge` and `sha-<7>`. Pushes
  carry max-mode provenance and a BuildKit SBOM; SPDX SBOMs, written in a read-only job, are
  attached to the GitHub release.
- Fuzzing: a `fuzz` job (5 targets, 60 s each) on every PR and a nightly 10-minute run.
- A `dependency-review` job on pull requests (fails on HIGH or worse).
- `rulewarden-executor version` prints the build version; the release smoke run checks it.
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

### Changed

- Go 1.27.5, for the standard library security fixes GO-2026-7038, GO-2026-7039,
  GO-2026-7049, GO-2026-7051 and GO-2026-7052.
- The Dockerfile frontend and the helper images used by the release workflow are pinned by
  digest.
- Invariant 3 now names two exceptions to the rollback timer, both of which only re-establish
  confirmed state: the start-up restore and hook repair.
- ADR-0005 is Accepted. Its "ufw installed but disabled" row is removed, and the tool prefix
  list is host configuration (`RULEWARDEN_EXTRA_TOOL_PREFIXES`).

### Fixed

- The executor checks `rollback_seconds` against 15–600 s before converting it to a duration,
  and refuses data after the JSON request on its socket.
- The executor refuses to start unless `RULEWARDEN_MIN_TIMER` and `RULEWARDEN_MAX_TIMER` lie
  within 15–600 s and the minimum is not above the maximum. A bad value never blocks start-up
  recovery or `rulewarden-executor rollback-pending`: `serve` rolls back a pending apply first
  and then refuses to start.
- `rulewarden restore` refuses when the executor answers with an error reply, not only when it
  returns its status.
- `rulewarden restore` goes ahead only when the executor's socket is missing or refuses
  connections. A permission error, a timeout or a malformed reply now refuses too, with the
  cause in the message.
- A bad `RULEWARDEN_FOREIGN_EDITS`, `RULEWARDEN_PERSIST` or `RULEWARDEN_EXTRA_TOOL_PREFIXES`
  no longer blocks start-up recovery or `rulewarden-executor rollback-pending`: `serve` rolls
  back a pending apply with safe defaults first and then refuses to start, naming each bad
  variable. With bad extra prefixes, missing `RW-*` chains are not restored until the value
  is fixed.
- A manual rollback is audited with the acting session.
- Usernames are now limited to 64 characters at sign-in and when an account is created (setup
  and Users). Sign-in refuses a longer name before any lookup, so an account with a longer name
  (only possible through a crafted request or an old backup) can no longer sign in. The login
  page and audit events keep at most 64 characters of what was typed, and the setup and Users
  pages say "Usernames are 1–64 characters." (they no longer claim a character rule that was
  never checked).
- Sign-in attempts refused before any password or code check are no longer audited one row
  each. They are counted and audited as `auth.login_throttled`, with a `reason` and the number
  of refused attempts, at most once per refill period (2 minutes with the defaults). The
  per-IP limit (`ip_limit`) counts per client. A request that ended before its check finished
  (`busy`) and an attempt on a locked account at sign-in (`locked`) count for the whole
  process. A pending count is written by the next refusal of the same kind (for the per-IP
  limit, from the same client) after the period ends; a per-IP count is dropped if the
  client's bucket is evicted. Every attempt whose password check finishes is still counted
  and audited as `auth.login_failed`; a name over 64
  characters is now checked against the dummy hash like an unknown name. Syslog forwards the
  new type at severity 4.
- First-run setup checks the setup token before it hashes the password.
- A sign-in request that ends while its password is being hashed is answered and counted as
  busy, the same for every name. Before, a known name answered with an internal error and the
  attempt was neither counted towards the lockout nor audited. A finished check is counted
  under the configured lockout policy for unknown names too, and audit rows are written even
  when the client has hung up (a sign-in, a recovery-code use or a failed step-up could lose
  its row).
- The access log and the internal-error log keep at most 512 bytes of the request path and 32
  of the method.
- The vendored htmx and SortableJS files have their SHA-256 recorded in
  `internal/web/vendor.sha256`, and a test checks them.
- The "Log and drop" template accepted a log prefix of up to 255 characters and then failed on
  the rule. A text value used as a LOG prefix is now held to the kernel's 29 characters on its
  own field, and the form limits it too.
- CI on a push to `main` is no longer cancelled by the next push to `main`, so every green main
  commit can be tagged for a release without re-running CI.
- The status labels on History, the dashboard and the version page now read as the UI
  specification words them.
- A LOG rule's `--log-prefix` is now rejected when it contains a quote or a backslash, for new
  or edited rules (found by fuzzing). Rules already live are not affected.
- The pending-apply banner has enough contrast in the dark theme, and labelled elements carry
  the right ARIA roles.
- The dashboard no longer says persistence is not managed; it shows the boot-file state.
- Reverting to a version (and discarding drift) no longer replaces whole built-in chains:
  rulewarden-owned and unowned rules are restored, and rules a tool added since (for example
  a Docker MASQUERADE in nat POSTROUTING) are kept. A missing rulewarden hook inside Docker's
  DOCKER-USER chain can now be restored without unlocking Docker.
- A confirmed apply that deletes a chain no longer leaves drift on that chain. On a host that
  ran an earlier build and already shows that drift, adopt it once on that chain (Drift →
  Adopt), or confirm any new version that touches the chain.

[Unreleased]: https://github.com/sil3ntcor3/rulewarden/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/sil3ntcor3/rulewarden/compare/v0.9.1...v1.0.0
[0.9.1]: https://github.com/sil3ntcor3/rulewarden/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/sil3ntcor3/rulewarden/tree/v0.9.0
