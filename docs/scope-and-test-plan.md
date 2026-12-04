# Scope (MVP vs production) and test plan

## 1. Scope

### MVP (Phase 2): must work end to end

| Area | Included |
|---|---|
| Auth | First-run setup token; local users; Argon2id; login rate limiting and temporary account lockout; optional TOTP with recovery codes; sessions; logout |
| Roles | admin, operator and viewer, enforced on every route (deny by default) |
| Browse | filter, nat, mangle and raw tables; chains, policies, counters and rule order; ownership badges (managed, foreign, unmanaged) |
| Edit | Rule create, edit and delete in managed chains; drag-and-drop reorder with a keyboard alternative; create and delete user chains (`RW-*`); set built-in policies |
| Draft and diff | Per-user staged draft based on a version; rule-level diff against live; conflict detection when live changed since the draft was based |
| Apply | Executor with backend detection; schema and semantic validation; `--test`; atomic `--noflush` apply; pre-validated rollback; journalled, executor-owned timer (default 60 s); confirm; rollback on timeout, SIGTERM and start-up; two-phase chain deletion |
| Safety | Lockout analysis (SSH, UI port, current source IP) with typed confirmation; global pending-apply banner |
| History | Versions with author, time, comment and diff; revert through the full apply flow |
| Audit | Hash-chained audit log for all security events, viewable in the UI |
| Coexistence (minimum) | Docker, ufw and other foreign chains strictly read-only and enforced by the executor; hooks placed correctly on Docker hosts |
| Deployment | `docker-compose.yml` (two services), `.env.example`, self-signed TLS on first run, health endpoint |
| UI | Light and dark themes, responsive (laptop and tablet), keyboard accessible, inline help for the core concepts |

### Production (Phase 3)

| Area | Added |
|---|---|
| Rule authoring | Wizards (allow port or service, masquerade, port forward with Docker-aware FORWARD rule, block IP or range); built-in and user-defined templates |
| Import and export | `iptables-save` import into a draft with validation and a foreign-chain filter; export of the full live ruleset (read-only) or the managed state only |
| Drift | Periodic drift scan; adopt or discard; hook auto-repair with backoff; adoption of unmanaged rules |
| Persistence | netfilter-persistent integration (ADR-0004), install detection, `rules.v4` hash check |
| Coexistence (full) | Native nft table viewer, ufw and firewalld banners, Docker info panel, Docker-on-nftables detection |
| Users and audit | Admin-enforced 2FA, step-up re-authentication, unlock and reset flows, audit JSON export, hash-chain verification UI, optional syslog |
| Hardening | Full CI/CD (lint, tests, integration, CodeQL, dependency review, Trivy gate, SBOM, multi-arch release to Docker Hub, `edge` from main), Dependabot, SHA-pinned Actions, image hardening, security headers audit, backup and restore (`VACUUM INTO` plus executor state), DB migrations and an upgrade path, health and readiness checks, structured logging |
| Docs | Operations runbook (install, upgrade, backup, restore, lockout recovery without the UI); final security review against the threat model |

### Out of scope for v1

ip6tables, native nftables management, SSO or LDAP, managing multiple hosts, ipset management,
and an HA or clustered deployment.

## 2. Test plan

### 2.1 Layers

| Layer | Tooling | What | Gate |
|---|---|---|---|
| Unit | `go test -race`, table-driven | Parser (fixtures from real `iptables-save` output: plain host, Docker 29, ufw, fail2ban, Kubernetes, legacy and nft variants, all sanitised to RFC 5737 addresses); renderer canonical form; validator (every option, both positive and negative); reference and loop checks; diff (insert, delete, move, modify, policy change); ownership classifier; lockout evaluator; Argon2id, TOTP and recovery codes; session lifecycle; rate limiter | **At least 80% line coverage** for `internal/rules`, `internal/diff`, `internal/lockout` and `internal/executor/apply`, enforced in CI |
| Fuzz | Go native fuzzing | `Parse` never panics; `Parse(Render(m)) == m` round trip; a rendered rule never contains a newline or an unescaped quote; validator never panics | 60 s per target on each PR, 10 min nightly |
| Integration (kernel) | `go test -tags integration`, run as root inside `unshare --net` (GitHub-hosted Ubuntu runners allow this) | The real executor against real `iptables-nft` and `iptables-legacy` in a throwaway network namespace, seeded with a **Docker-like fixture ruleset**. Scenarios are in §2.2. | Required on every PR |
| HTTP and security | `httptest` | Every route × role (generated matrix); CSRF rejection on cross-site requests; cookie flags; security headers on 200/4xx/5xx; setup-token flow; login rate limit and lockout; step-up auth | Required |
| End to end (UI) | Playwright, as a CI-only dev dependency in its own job | Login with TOTP, edit, diff, apply, confirm; apply then timeout rollback; lockout warning shown; revert; keyboard-only reorder; axe accessibility scan (WCAG 2.1 AA) on the key screens in both themes | Phase 3, required on main |
| Image | Trivy, Syft | No CRITICAL vulnerabilities; SBOM produced; no secrets in layers; `docker inspect` assertions on the compose stack | Required |
| Static | `gofmt`, `go vet`, `staticcheck`, `golangci-lint`, `govulncheck`, CodeQL (Go and JS) | — | Required |

### 2.2 Kernel integration scenarios (executor)

1. Apply new managed state → the live managed part equals the expected canonical text, and the
   foreign fixture chains are **byte-identical** before and after.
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
8. Adoption → the unmanaged rule moves into the managed chain atomically. Rollback re-inserts it
   at its original position.
9. A "Docker" fixture rule is added mid-window (simulating a container starting) → rollback
   keeps it.
10. A hook moved by a simulated Docker restart → detected and repaired.
11. Backend mismatch (rules only in legacy while configured for nft) → the executor refuses to
    start with a clear error.
12. The same suite on `iptables-legacy`, with `/run/xtables.lock` contention.
13. Policy change on INPUT → the built-in chain's other rules are preserved.
14. Concurrent apply requests → the second is rejected while one is pending.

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
4. Scenarios: apply and confirm a harmless managed INPUT rule (`ACCEPT` for an unused test port
   from the workstation); apply and let it time out; apply then `docker compose stop executor`
   (SIGTERM rollback); a draft that blocks SSH from the workstation must trigger the lockout
   warning (**never applied**); revert to a previous version; container port probes still pass
   after every step.
5. Teardown: `docker compose down`; remove the `RW-*` chains and hooks through the app's "remove
   all managed state" path, or with an atomic restore of the hooks-removed state; then diff
   `iptables-save` against the baseline, ignoring counters. **Expected: no differences other than
   Docker's own churn**, shown to Matt.

### 2.4 Acceptance criteria traceability

| Criterion | Evidence |
|---|---|
| README-only fresh install gives a working TLS UI with a securely bootstrapped admin | A CI job on a clean runner follows the README commands; the Phase 3 manual check is on a fresh VM |
| No apply leaves the host without a rollback | §2.2 scenarios 3–6; dev host scenario 4 |
| Docker keeps working after any apply | §2.2 scenarios 1 and 9; dev host container probes |
| CI green, Trivy gate, multi-arch release | GitHub Actions status; release workflow run; `docker manifest inspect` |
| Every applied change is in history and audit with user, time and diff | HTTP tests plus E2E assertions |
| At least 80% coverage of parsing, validation, diff and apply/rollback | CI coverage gate per package |
