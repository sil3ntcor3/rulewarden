# Scope (MVP vs production) and test plan

## 1. Scope

### MVP (Phase 2): must work end to end

| Area | Included |
|---|---|
| Auth | First-run setup token; local users; Argon2id; login rate limiting and temporary account lockout; optional TOTP with recovery codes; sessions; logout |
| Roles | admin, operator and viewer, enforced on every route (deny by default) |
| Browse | filter, nat, mangle and raw tables; chains, policies, counters and rule order; owner badges (rulewarden, unowned, tool-owned with lock state) |
| Edit | Rule create, edit, delete and reorder in **any** iptables chain: rulewarden's `RW-*` chains (the default for new rules), built-in chains, other user chains; drag-and-drop with a keyboard alternative; create and delete user chains; set built-in policies; rules with unmodelled extensions preserved byte-for-byte and editable as a raw line |
| Draft and diff | Per-user staged draft based on a version; rule-level diff against live; conflict detection when live changed since the draft was based |
| Apply | Executor with backend detection; schema and semantic validation; per-chain freshness check; `--test`; atomic `--noflush` per-chain replacement of touched chains only; pre-validated rollback with three-way merge; journalled, executor-owned timer (default 60 s); confirm; rollback on timeout, SIGTERM and start-up; two-phase chain deletion |
| Safety | Lockout analysis (SSH, UI port, current source IP) with typed confirmation; global pending-apply banner |
| History | Versions with author, time, comment and diff; revert through the full apply flow |
| Audit | Hash-chained audit log for all security events, viewable in the UI |
| Coexistence and protection | Owner classification; tool-owned chains (Docker, ufw, …) locked by default, admin unlock per owner with step-up auth, per-apply owner acknowledgement, host-level `RULEWARDEN_FOREIGN_EDITS` gate enforced by the executor; runtime-only labelling; **Docker impact analysis** (published ports and egress); hooks placed correctly on Docker hosts |
| Deployment | `docker-compose.yml` (two services), `.env.example`, self-signed TLS on first run, health endpoint |
| UI | Light and dark themes, responsive (laptop and tablet), keyboard accessible, inline help for the core concepts |

### Production (Phase 3)

| Area | Added |
|---|---|
| IP sets | Named static IPv4 hosts and networks, groups of address sets, source and destination matches, staged membership changes, rollback and boot ordering |
| Rule authoring | Wizards (allow port or service, masquerade, port forward with Docker-aware FORWARD rule, block IP or range); built-in and user-defined templates |
| Import and export | `iptables-save` import into a draft with validation and a tool-owned-chain filter (skipped unless unlocked); export of the full live ruleset or the persistable part only |
| Drift | Periodic drift scan; adopt or discard; hook auto-repair with backoff; "tool overwrote your edit" detection with re-apply; move unowned rules into rulewarden's chain |
| Persistence | netfilter-persistent integration (ADR-0004), install detection, `rules.v4` hash check |
| Coexistence (full) | Native nft table viewer, ufw and firewalld banners, Docker info panel, Docker-on-nftables detection |
| Users and audit | Admin-enforced 2FA, step-up re-authentication, unlock and reset flows, audit JSON export, hash-chain verification UI, optional syslog |
| Hardening | Full CI/CD (lint, tests, integration, CodeQL, dependency review, Trivy gate, SBOM, multi-arch release to Docker Hub, `edge` from main), Dependabot, SHA-pinned Actions, image hardening, security headers audit, backup and restore (`VACUUM INTO` plus executor state), DB migrations and an upgrade path, health and readiness checks, structured logging |
| Docs | Operations runbook (install, upgrade, backup, restore, lockout recovery without the UI); final security review against the threat model |

### Out of scope for v1

ip6tables, native nftables management, SSO or LDAP, managing multiple hosts, dynamic ipsets,
and an HA or clustered deployment.

## 2. Test plan

### 2.1 Layers

| Layer | Tooling | What | Gate |
|---|---|---|---|
| Unit | `go test -race`, table-driven | Parser (fixtures from real `iptables-save` output: plain host, Docker 29, ufw, fail2ban, Kubernetes, legacy and nft variants, all sanitised to RFC 5737 addresses); renderer canonical form; validator (every option, both positive and negative); reference and loop checks; diff (insert, delete, move, modify, policy change); ownership classifier; lockout evaluator; Argon2id, TOTP and recovery codes; session lifecycle; rate limiter | **At least 80% line coverage** for `internal/rules`, `internal/diff`, `internal/lockout` and `internal/executor/apply`, enforced in CI |
| Fuzz | Go native fuzzing | `Parse` never panics; `Parse(Render(m)) == m` round trip; a rendered rule never contains a newline or an unescaped quote; validator never panics | `fuzz` job: 5 targets × 60 s on each PR, required on main (maintainer step). The nightly run (`fuzz-nightly.yml`, 10 min per target) is not a gate; it uploads failing inputs |
| Integration (kernel) | `go test -tags integration`, run as root inside `unshare --net` (GitHub-hosted Ubuntu runners allow this) | The real executor against real `iptables-nft` and `iptables-legacy` in a throwaway network namespace, seeded with a **Docker-like fixture ruleset**. Scenarios are in §2.2. | Required on every PR |
| HTTP and security | `httptest` | Every route × role (generated matrix); CSRF rejection on cross-site requests; cookie flags; security headers on 200/4xx/5xx; setup-token flow; login rate limit and lockout; step-up auth | Required |
| End to end (UI) | Playwright, as a CI-only dev dependency in the `e2e` job, on a GitHub-hosted runner only (see `e2e/README.md`) | Setup token, first admin and TOTP; edit, diff, apply, confirm; apply then timeout rollback; lockout warning shown; revert; keyboard-only reorder; axe accessibility scan on the key screens in both themes. The job also asserts the container hardening with `docker inspect` and that the runner's ruleset equals its baseline afterwards | `e2e` job, required on main (maintainer step) |
| Image | Trivy, BuildKit SBOM, Anchore SBOM action | `images` scans the repository and builds the dev images shared by both stack tests. Trivy checks images for fixable HIGH or CRITICAL vulnerabilities and secrets of any severity. On PRs, `release-images / build` scans and smoke-tests all four platform images. On main, `images` scans the dev images and Release checks all four platform images before publishing. BuildKit attaches SBOMs to images and GitHub releases carry amd64 SPDX files. | `images`, `release-images / build`, `e2e` and `upgrade-restore` |
| Static | `gofmt`, `go vet`, `golangci-lint`, `govulncheck` (the `lint` job), CodeQL (Go and JS) | — | `lint` and CodeQL, required on main (maintainer step) |
| Dependencies | `dependency-review` job (PRs only) | Fails a PR that adds a dependency with a HIGH or worse advisory | Required on PRs. It is skipped on pushes, which counts as passed |

Enforced today, by job in `.github/workflows/ci.yml` unless noted: `lint` (gofmt, `go mod tidy`,
vet, golangci-lint, govulncheck), `test` (unit tests with `-race` and the 80% coverage gate),
`fuzz`, `integration` (network namespace, plus the 80% gate on the executor apply path),
`images`, `e2e`, `upgrade-restore`, `release-images / build` (PRs), `dependency-review`
(PRs, HIGH and above) and CodeQL (`codeql.yml`). Nightly fuzzing is `fuzz-nightly.yml`.

### 2.2 Kernel integration scenarios (executor)

1. Apply a change to `RW-INPUT` → the touched chain equals the expected canonical text, and
   every **untouched** chain (including the Docker fixture chains) is **byte-identical** before
   and after.
2. Apply, then confirm → `last-confirmed.rules` and the persistence file are written, and the
   journal is cleared.
3. Apply with no confirm → rollback after the timer, and the live state equals the
   pre-apply state.
4. Apply, then SIGTERM the executor → rolled back before exit.
5. Apply, then SIGKILL the executor and restart it → rollback at start-up.
6. A payload with a kernel-only error (missing jump target) → rejected atomically, nothing
   changes, and the journal is cleared.
7. A chain removed whose last reference is removed in the same apply → phase 1 succeeds and
   phase 2 deletes the chain.
8. In-place edit of an unowned rule in built-in `INPUT` (`-F INPUT` + full contents) → atomic;
   a rule using an unmodelled extension (`-m recent`) in the same chain survives byte-for-byte.
   "Move into rulewarden's chain" → atomic; rollback restores the original position (`TestMoveIntoManagedIntegration`).
9. **Three-way rollback merge:** edit `nat POSTROUTING`, then add a Docker-style MASQUERADE rule
   to it mid-window (simulating `docker network create`) → rollback restores the pre-apply rules
   **and keeps** the new MASQUERADE rule. Same for a rule added to an untouched chain (never
   written at all).
10. A hook moved by a simulated Docker restart → detected and repaired.
11. Backend mismatch (rules only in legacy while configured for nft) → the executor refuses to
    start with a clear error.
12. The same suite on `iptables-legacy`, with `/run/xtables.lock` contention.
13. Policy change on INPUT → the built-in chain's other rules are preserved.
14. Concurrent apply requests → the second is rejected while one is pending.
15. **Freshness conflict:** a touched chain changes between draft and apply → rejected with
    `conflict`, nothing written.
16. **Protection policy:** an edit to a Docker fixture chain without an owner acknowledgement,
    or with `RULEWARDEN_FOREIGN_EDITS=deny` → rejected with `forbidden_owner`. With both
    present → applied, not written to the persistence file, and rolled back correctly.
17. **Docker impact probes:** a draft that sets FORWARD policy DROP and removes the
    `DOCKER-FORWARD` jump → the evaluator reports every fixture published port as broken.
18. **IP sets** → create an address set and a group with a rule referencing both, confirm,
    swap membership, roll it back, then remove the rule and both sets. Check for leaked sets.

### 2.3 Dev host end-to-end session (Phase 2, step 11)

Following the host safety rules, on the shared dev host:

1. Preparation, read-only: record `iptables-save`, `nft list ruleset`, `docker ps` and checks of
   published-port reachability (HTTP probes of the published container ports from the host and
   from the admin workstation).
2. Before **each** live-ruleset change: run
   `sudo iptables-save > ~/fw-baseline-<ts>.rules` and arm the dead-man switch:
   `sudo systemd-run --on-active=5min --unit=rw-deadman-<ts> /bin/sh -c '/usr/sbin/iptables-restore < /home/<user>/fw-baseline-<ts>.rules'`.
   After an SSH check from the workstation, cancel it with `systemctl stop rw-deadman-<ts>.timer`.
   - *Caveat:* a full restore of the baseline would remove rules Docker added since the baseline
     was taken. To limit this, the window is kept short and `docker ps` is compared afterwards. If
     the switch ever fires, restarting the affected containers (or the Docker daemon, with
     approval) recreates Docker's rules.
3. Deploy with `docker compose up -d` (local daemon, because Claude runs on the host). The UI
   binds to the LAN address on port 9473.
4. Scenarios: apply and confirm a harmless rule in RW-INPUT (`ACCEPT` for an unused test port
   from the workstation); apply and let it time out; apply then `docker compose stop executor`
   (SIGTERM rollback); a draft that blocks SSH from the workstation must trigger the lockout
   warning (**never applied**); revert to a previous version; container port probes still pass
   after every step. Editing **tool-owned** chains (Docker's) is exercised only in
   network namespaces with fixtures (§2.2 scenarios 9, 16 and 17), never against the shared
   host's real Docker chains (host safety rule 5).
5. Teardown: `docker compose down`; remove the `RW-*` chains and hooks through the app's "remove
   all rulewarden state" path, or with an atomic restore of the hooks-removed state; then diff
   `iptables-save` against the baseline, ignoring counters. **Expected: no differences other than
   Docker's own churn**, shown to the maintainer.

### 2.4 Acceptance criteria traceability

| Criterion | Evidence |
|---|---|
| README-only fresh install gives a working TLS UI with a securely bootstrapped admin | The `e2e` job loads the dev images from `images`, configures `.env`, starts the stack with the README's compose commands and runs spec 01 (setup token, first admin, TOTP) on a clean runner; the Phase 3 manual check is on a fresh VM |
| No apply leaves the host without a rollback | §2.2 scenarios 3–6; dev host scenario 4 |
| Docker keeps working after any apply | §2.2 scenarios 1 and 9; dev host container probes |
| CI green, Trivy gate, multi-arch release | CI green on the commit (`lint`, `test`, `fuzz`, `integration`, `images`, `e2e`, `upgrade-restore`, plus `dependency-review` and `release-images / build` on PRs and CodeQL). The Release workflow's gate job refuses a commit without a green CI push run; its `images` job scans and starts all four platform images (web and executor, amd64 and arm64) before logging in to push. Check the result with `docker manifest inspect` (runbook §8) |
| Every applied change is in history and audit with user, time and diff | HTTP tests plus E2E assertions |
| At least 80% coverage of parsing, validation, diff and apply/rollback | CI coverage gate per package |
