# Threat model

- **Method:** STRIDE per trust boundary, with each threat mapped to its mitigations and residual
  risk.
- **Status:** reviewed 2026-12-11 in the security review PR (Phase 3; see
  [security-review.md](security-review.md) for the evidence for each threat, the fixes and the
  accepted risks). The design baseline was Checkpoint 2.

## 1. Scope and assets

| Asset | Why it matters |
|---|---|
| **A1. Host netfilter state** | Controls what reaches the host and its containers. Misuse can intercept, redirect or blackhole traffic, or lock everyone out. |
| A2. User credentials and TOTP secrets | Lead to A1 |
| A3. Sessions | Lead to A1 |
| A4. Audit log and version history | Accountability and forensics |
| A5. Executor socket | Direct path to A1 |
| A6. TLS private key | Lets an attacker impersonate the UI and phish credentials |
| A7. Persistence file `/etc/iptables/rules.v4` | Decides the firewall state after a reboot |
| A8. Availability of management access (SSH, UI) | Losing it means console-only recovery |

**Actors:** an unauthenticated attacker on a network that can reach the UI; an authenticated
viewer, operator or admin who is malicious or compromised; a malicious import file or template; a
compromised dependency or base image; a local user on the host.

**Out of scope:** an attacker who is already root on the host or in the `docker` group (they can
change netfilter directly), and physical access.

## 2. Trust boundaries

```mermaid
flowchart LR
    B[Browser] -- "TB1: HTTPS (untrusted network)" --> W[rulewarden-web<br/>no caps]
    W -- "TB2: Unix socket (structured ops)" --> E[rulewarden-executor<br/>CAP_NET_ADMIN]
    E -- "TB3: netlink / iptables-restore" --> K[(Kernel netfilter)]
    E -- "TB4: bind mounts" --> F[/etc/iptables, xtables.lock/]
    W -- "TB5: volume" --> D[(SQLite, TLS key)]
    O[Other tools: Docker, ufw, VPN] -- "TB6: shared ruleset" --> K
```

## 3. Threats and mitigations

IDs: S = Spoofing, T = Tampering, R = Repudiation, I = Information disclosure,
D = Denial of service, E = Elevation of privilege.

### Spoofing

| ID | Threat | Mitigations | Residual |
|---|---|---|---|
| S1 | Brute force or credential stuffing against login | Argon2id ([§4](#password-storage)); per-IP token bucket (5/min, burst 10); per-account temporary lockout (10 failures → 15 min, doubling up to 24 h); optional or enforced TOTP; generic error messages; usernames over 64 characters refused before any lookup or lockout key; every attempt whose password check finishes (one hash through the hashing limit, so Argon2id throughput bounds these rows) is counted and audited one row each, even if the client has gone since, with the typed name cut to 64 characters; a request that ends before its check finishes gets the busy answer whatever the name, and the result is dropped; attempts refused before any check are counted and audited as `auth.login_throttled` once per reason and refill period, never one row each (the per-IP limit per client; a request that ended before its check finished, and an attempt on a locked account, for the whole process) | Low |
| S2 | Session theft or fixation | 256-bit random IDs stored hashed; cookie `__Host-rulewarden_session` (`Secure`, `HttpOnly`, `SameSite=Strict`, no `Domain`); ID rotated on login and 2FA completion; a role change ends all of the user's sessions; idle timeout 30 min, absolute 12 h; "log out all sessions"; HSTS | Low |
| S3 | Attacker races the first-run setup and becomes admin | Setup page only exists while there are no users. It needs a 256-bit one-time **setup token** printed only to the container log (which takes host or Docker access to read). The token is stored hashed, expires after 60 min (a new one is generated on restart), is compared in constant time, and is single use. | Low |
| S4 | Spoofed `X-Forwarded-For` to dodge rate limits or fool lockout analysis | Proxy headers are ignored unless the peer is in `RULEWARDEN_TRUSTED_PROXIES` | Low |
| S5 | A local process impersonates web on the executor socket | Socket on a dedicated volume, mode `0660`; `SO_PEERCRED` uid check (web's uid, and uid 0 for the CLI inside the executor container); no TCP listener | Low (host root is out of scope) |
| S6 | MITM on the first connection to a self-signed certificate | The SHA-256 fingerprint is printed in the start-up log and shown on the setup page; the README says to verify it; you can bring your own certificate (ACME or an internal CA) | Medium until a trusted certificate is installed |

### Tampering

| ID | Threat | Mitigations | Residual |
|---|---|---|---|
| T1 | **Injection into restore payloads** (a crafted comment, interface or address adds extra lines or options) | No free text reaches iptables. Input is parsed into a typed model. Every option has an allowlist grammar (comments limited to `[A-Za-z0-9 _.,:/@()+=-]` and 255 characters, and the web forms and template text values to the same set without `=`; log prefixes to 29 printable ASCII characters without quotes or backslashes, so validated free text never needs an escape; no quotes or newlines anywhere). The renderer escapes explicitly. The **executor re-validates and renders independently**. The payload goes to `iptables-restore` on stdin with a fixed argv and no shell. Parser and renderer are fuzzed in CI (round-trip and "no newline in rendered rule"). | Low |
| T2 | A malicious import file (huge, deeply nested, odd encodings) | 1 MiB and 20,000-line limits; strict UTF-8; fuzzed parser; imports only land in a **draft** and still go through diff, validation (unknown match modules or targets cannot be introduced), lockout analysis and the timer; tool-owned chains are skipped unless unlocked; imports are audited | Low |
| T2b | A crafted template, or a crafted value typed into one, smuggles options or lines into a rule | Values are typed and checked before substitution (IPv4 address or subnet, port or range, interface name, comment-safe text without quotes, backslashes, newlines or braces); text values are inserted quoted, and a text placeholder must be a whole argument outside any quotes, so a value always stays one argument; every filled-in rule goes through the same parser and schema validation as a hand-written one, and T1's controls apply after that; template rules only land in a **draft**; only operators and admins create templates, and changes are audited | Low |
| T3 | rulewarden damages Docker or ufw rules **as a side effect** (a bug) | Only chains the draft touched are written (`--noflush`, per-chain replacement). Rules rulewarden can't model are carried byte-for-byte. Integration tests assert that untouched chains are byte-identical before and after every operation. A freshness check plus a three-way rollback merge preserve concurrent changes by other tools. | Low |
| T3b | A user **deliberately** edits Docker's or ufw's chains and breaks containers or the tool (mistake, or a compromised account) | Tool-owned chains are locked by default; unlocking is admin-only with step-up auth and audited; per-apply owner acknowledgement, checked by the executor; Docker impact analysis with typed confirmation; rollback timer; edits are runtime-only (never persisted); host-level `RULEWARDEN_FOREIGN_EDITS=deny` for hosts that don't need it | Medium (by design, an unlocked owner's chains can be changed) |
| T3c | A compromised web service abuses `repair-hooks` (hook repair runs without a rollback timer) | The request carries only hook names. The executor parses them strictly, re-checks each against its own live snapshot and last confirmed state, and repairs only a hook that is broken there. The payload is built from that check alone and holds only `-D` and `-I <parent> 1` lines for rulewarden's own jumps into `RW-*` chains. So the most web can make the executor do is re-insert or move a rulewarden hook that was first in its parent in the confirmed state to position 1 of that parent (or, for a hook confirmed in `DOCKER-USER`, of FORWARD while `DOCKER-USER` is absent), and delete stray copies of it. Web asks to re-insert a hook that is gone from every chain only on an explicit Repair now; drift scans never do, so the emergency unhook holds (D1). It cannot add or change any other rule, and a hook that isn't broken is left alone. Refused while read-only or an apply is pending; journalled, syntax-checked and verified; audited as `hook.repaired` | Low |
| T4 | Audit or history rows edited or deleted directly in SQLite | Hash-chained audit events, verified in the UI; the executor writes its own stdout audit trail; optional off-host syslog (RFC 5424, each message is the event's export line) and JSON export; a remote copy verifies offline with `rulewarden verify-audit` | Medium (an attacker with write access to the volume can rewrite the whole chain, but cannot change syslog that has already left the host. Limits: delivery is at least once, so duplicates are normal and verify fine; tcp/tls have no application-level acknowledgement, so an event written as a collector drops the connection can be lost, and the offline verifier reports the lost ids (exit 3, `intact but incomplete`), though not events before the first or after the last one in the copy; udp can lose events silently and skips events over 60 KiB; when the destination is switched, the old one can miss events after the switch point, which the Audit page flags until restart and the `settings.changed` event records; an attacker who controls the host can stop forwarding) |
| T5 | The persistence file is edited outside rulewarden (including `netfilter-persistent save`) | The body hash in its header is checked on every executor status (each page load); high-severity banner; admin rewrite from the executor's own last confirmed state (audited). The executor only ever writes confirmed state, and the `persist` op records only the current live state when it matches the hash the user reviewed, so web cannot place arbitrary rules in the file | Low |
| T6 | CSRF | `http.CrossOriginProtection` (Sec-Fetch-Site and Origin checks); `SameSite=Strict`; no state change on GET; web accepts no JSON request bodies (every state change is a form POST) | Low |
| T7 | XSS, for example through rule comments, chain names or nft table text written by other tools | `html/template` contextual escaping; CSP `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`; htmx with `allowEval=false` and `allowScriptTags=false`; no `innerHTML` in our JS | Low |
| T8 | Supply-chain compromise (Go modules, vendored JS, base images, GitHub Actions) | Minimal dependencies; `go.sum`; vendored JS with checksums recorded in the repo (`internal/web/vendor.sha256`, checked by a test); base images pinned by digest; Actions pinned by commit SHA (checked by `scripts/workflow-policy.sh`); Dependabot version updates; `govulncheck`; dependency review; CodeQL; Trivy (fails on fixable CRITICAL or HIGH vulnerabilities, and on any secret in an image); SBOM (SPDX) attached to releases | Medium (inherent) |
| T9 | An operator changes a protected rule indirectly through a group, injects ipset operations, or modifies a foreign set | Reserve `RWSET-` for rulewarden. Validate typed members, references and base hashes at the executor. Follow group references for owner checks. Use generated commands, random staging names and scoped cleanup. Limit inventory to 128 sets and 8,192 entries. The boot helper accepts only static create and add records. See [ADR-0006](adr/0006-ipset.md). | Medium if other tools use the reserved namespace or reference managed sets |

### Repudiation

| ID | Threat | Mitigations | Residual |
|---|---|---|---|
| R1 | A user denies making a change | Every apply, confirm, rollback, revert, adoption, import, login, 2FA change and user change is audited with user, source IP, session ID hash and timestamp. Apply events name the version, which stores the full diff; drift events carry their diff. The executor logs independently. | Low |
| R2 | Shared accounts make attribution meaningless | Local per-person accounts; the UI discourages sharing; admins can require 2FA per user | Process-dependent |

### Information disclosure

| ID | Threat | Mitigations | Residual |
|---|---|---|---|
| I1 | The ruleset reveals internal topology | No anonymous access; the viewer role is deliberate and can be withheld; audit export is admin only | Accepted |
| I2 | Secrets in the image, repo or logs | Secrets only from environment variables or Docker secrets (`*_FILE` variants); `.gitignore`; GitHub secret scanning and push protection; Trivy secret scans of both images; the audit log redacts sensitive detail keys, and no log line carries a secret except the one-time setup token, which is printed on purpose (S3) | Low |
| I3 | TOTP secrets or recovery codes leak from a DB backup | TOTP secrets encrypted with AES-256-GCM using `RULEWARDEN_SECRET_KEY`; recovery codes stored as Argon2id hashes; backups documented as sensitive | Low |
| I4 | **Web on host networking can reach the host's loopback services** | Web has no capabilities, runs as nonroot, has a read-only root filesystem and no shell (distroless); the documented bridge-network mode is available for stricter isolation (ADR-0002) | **Accepted residual** |
| I5 | Error pages leak internals | Generic user-facing errors with a correlation ID; details only in server logs | Low |

### Denial of service

| ID | Threat | Mitigations | Residual |
|---|---|---|---|
| D1 | **A bad rule locks out SSH, the UI or everyone** | Lockout analysis with typed confirmation; the executor-owned rollback timer (survives browser loss, SIGTERM, crash and restart); the rollback payload is validated before apply; only confirmed state is ever persisted; the runbook's one-command "unhook" kill switch, which drift scans respect (hook repair re-inserts a hook deleted from every chain only on an operator's Repair now) | Low (the native-nft blind spot is called out) |
| D2 | Login floods exhaust memory through Argon2id | Concurrency limit on hashing (2 at a time) on every path that hashes. Before hashing, login spends a token from the per-IP rate limit; first-run setup checks the setup token (and exists only while there are no users); step-up, password change and recovery codes need a session that has passed the password and stop at an account lockout, which their failures count towards. Each sign-in failed-login row for a wrong name or password stands for one finished hash; refusals that finish no check are counted per window (S1). Request size limits; bounded throttling maps (10,000 keys), usernames (64 characters) and logged request fields | Low |
| D3 | Account-lockout abuse against a known username | Lockout is temporary and escalating, with bounded settings (threshold 5–50, maximum lock at most 72 h); admins can unlock from a live session (no step-up needed); an admin locked out of every session recovers from the host with `rulewarden recover`; the per-IP limit triggers first | Low–Medium |
| D3b | Someone with host access uses `rulewarden recover` to take over an account (unlock, reset a password or 2FA, or put the security settings back to defaults) | Host access (Docker group or root) is the trust boundary: such a user can already read the database and secret key. `recover` cannot create users or change roles, never prompts, prints a temporary password on stdout only, ends the target's sessions, forces a password change, and records every change in the audit log with actor `recover` (actor id 0) and `"via":"recover"` | Medium (anyone with host access can reset an admin's password; the audit trail and the off-host syslog copy are the detection) |
| D4 | A pending apply blocks everyone | The timer always expires; any operator or admin can roll a pending apply back (only its requester or an admin can confirm it); a single global pending apply is visible to everyone | Low |
| D5 | The executor crashes mid-apply | Kernel restore is atomic; the journal is written before apply; start-up rollback; `restart: unless-stopped` | Low |
| D6 | Hook auto-repair fights another tool in a loop | 3 repairs of a hook within 10 minutes (failed repairs count too) pause automatic repair for that hook, and its drift item shows the paused text. It resumes after Repair now, adopting or discarding the drift, toggling the setting, or a web restart. The counts are in memory | Low |
| D7 | An apply breaks container networking (FORWARD policy, a Docker chain, MASQUERADE removed) | Docker impact analysis on published ports and egress, with typed confirmation; rollback timer; a three-way rollback merge keeps Docker's concurrent changes; untouched chains are never written | Low |
| D8 | A concurrent change by another tool to a **touched** chain is overwritten in the milliseconds between the freshness check and the commit | Freshness check immediately before commit; post-apply drift scan flags missing tool rules; fix by restarting the container or tool | Low (narrow window, limited to chains the user chose to edit) |

### Elevation of privilege

| ID | Threat | Mitigations | Residual |
|---|---|---|---|
| E1 | A viewer or operator reaches admin-only or write functions | Deny-by-default router (each route declares its minimum role); the role is re-checked from the DB on every request; tests generated for every route and role combination | Low |
| E2 | **A compromised web service gains `CAP_NET_ADMIN` power** | It can only send structured ops to the executor, which re-validates, enforces the protection policy, enforces the timer and allows one pending apply at a time (ADR-0002; the apply rate limit ADR-0002 names was not built, see security-review.md §6) | **Accepted residual:** it can apply any valid rule to any chain the executor allows. That includes tool-owned chains unless the host sets `RULEWARDEN_FOREIGN_EDITS=deny`. Every such apply is still timer-protected and logged by the executor. |
| E2b | The ufw or firewalld acknowledgement gate is bypassed by a compromised web service | It isn't a security boundary. The gate is a web-side safety check against applying while another tool rewrites the firewall, and the executor doesn't enforce it. A compromised web service is already covered by E2. Acknowledging needs an admin and step-up, and is audited | Low (accepted) |
| E3 | Container escape from the executor | Never `--privileged`; only `NET_ADMIN` (plus `NET_RAW` for legacy or ipset); `no-new-privileges`; default seccomp and AppArmor; read-only root filesystem; minimal Debian image scanned by Trivy | Low (kernel 0-days are out of scope) |
| E4 | An admin account is taken over and used to add a backdoor user or remove 2FA | Step-up re-authentication (password and TOTP, one 10-minute window) for creating users, every user action except Unlock, the Security and Syslog settings (and the syslog test), the hook-repair setting, the ufw/firewalld acknowledgement, and unlocking a tool owner (Unlock is exempt so a locked admin signed in elsewhere can still lift a lockout); audit; admins can require 2FA for everyone, including themselves | Low |

<a id="password-storage"></a>

## 4. Password storage

- **Argon2id** (RFC 9106) with memory 64 MiB, iterations 3, parallelism 2, a 16-byte random salt
  and a 32-byte key, stored in PHC string format so the parameters can be upgraded. Hashes are
  re-hashed on login when the parameters change.
- **Why not bcrypt:** Argon2id is memory-hard, which makes GPU and ASIC cracking more expensive.
  It has no 72-byte input truncation. OWASP recommends it first, and Go supports it through
  `golang.org/x/crypto`. bcrypt's advantages (wide library support) don't matter in a
  single-binary application.
- Password policy: at least 12 characters, at most 256; checked against a bundled list of the
  top 100k common passwords; no composition rules (NIST SP 800-63B).

## 5. Security controls checklist (verified in the Phase 3 review)

Each ticked box links the check that keeps it true. A box stays open until its check has run.

- [x] Every threat above has a test or a configuration check:
      [security-review.md §2](security-review.md#2-threat-by-threat).
- [x] `docker inspect` shows: no `Privileged`, expected `CapAdd` and `CapDrop`, `ReadonlyRootfs`,
      `no-new-privileges`: `scripts/e2e-inspect.sh` in the `e2e` job (and in `upgrade-restore`).
- [x] Response headers match §3 T6 and T7 on every route, including errors:
      `TestSecurityHeadersOnEveryRoute` and `TestSecurityHeadersOnErrorPaths`
      (`internal/web/routes_test.go`).
- [ ] Fuzzing has run for at least 10 minutes on the parser and renderer in CI nightly:
      `.github/workflows/fuzz-nightly.yml` (10 minutes per target). It is scheduled but had not
      run yet on 2026-12-11; tick this box after its first passing run. The CI `fuzz` job runs
      the same targets for 60 s on every PR.
- [x] Every route has a role test: `TestEveryRouteHasExpectedAccess` and
      `TestRolesDeniedBelowMinimum` (`internal/web/routes_test.go`).
- [x] No secrets appear in image layers (`trivy image --scanners secret`): the "Trivy secrets
      (…)" steps in the CI `images` job (both dev images on pushes to `main`) and in
      `.github/workflows/images.yml` (both images on both architectures; `release.yml` runs it
      before any push, and CI runs it on pull requests). Both first passed on `main` on
      2026-12-11, the per-platform scans then still in `release.yml`.
