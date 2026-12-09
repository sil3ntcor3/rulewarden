# Users and Audit Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the users/audit gaps: one step-up rule, a Security settings card (with 2FA for all admins), "End sessions", a fuller audit page, gap-free syslog forwarding configured in Settings, and a `rulewarden recover` command.

**Architecture:** Security limits become a `security` setting that `internal/auth` reads at the moment it uses them. A new `internal/syslog` package formats RFC 5424 messages and writes them over UDP, TCP or TLS; a sender in `internal/web` reads the audit table after a stored cursor and advances it. `rulewarden recover` is a subcommand of the web binary backed by a testable `internal/recovery` package.

**Tech Stack:** Go 1.27, `net/http`, `html/template`, `crypto/tls`, SQLite via `internal/store`. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-08-users-audit-design.md` (and ui-ux-spec §3.10–3.13, threat model E4, T4, D3).

## Global Constraints

- Only RFC 5737 addresses, `example.com` (syslog examples use `logs.example.com`) and users `alice`/`bob` in code, tests and docs. No hostnames or names of real people.
- One step-up window: `auth.StepUpWindow` = 10 minutes. Web's `stepUpWindow` constant is deleted.
- Step-up required: `POST /admin/users`, every `POST /admin/users/{id}/{action}` except `unlock`, `POST /admin/settings/security`, `POST /admin/settings/syslog`, `POST /admin/settings/syslog/test`, unlocking a tool owner. Nothing else.
- Security ranges (inclusive): idle 5–240 min (default 30), lifetime 1–72 h (default 12), lockout threshold 5–50 (default 10), first lock 1–240 min (default 15), maximum lock 1–72 h and ≥ first lock (default 24 h), admins require 2FA on/off (default off).
- Syslog: facility 13; MSG is the NDJSON export line byte for byte; octet-counting framing on tcp/tls; one datagram per event on udp, events > 60 KiB skipped with an error; TLS ≥ 1.2, system roots plus optional `ca_pem` (≤ 64 KiB); default ports 514 (udp/tcp), 6514 (tls); batches of 500; wake on append and every 5 s; backoff 1 s doubling to 60 s; switch flush limit 5 s.
- A syslog outage never blocks an audited action; delivery errors are logged (rate-limited), never audited.
- `recover` never creates users or changes roles; it never prompts; temporary passwords go to stdout only.
- Commits: Conventional Commits, repo-local identity `sil3ntcor3 <11862945+sil3ntcor3@users.noreply.github.com>`, trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Verify with `scripts/dev.sh go test ./...` and `scripts/dev.sh make lint` (0 issues). Measure coverage with a fresh profile (`-coverprofile=/tmp/cov.out`); the repo-root `coverage.out` is stale.

## Review Focus

1. An admin whose own account is locked, signed in elsewhere, can still unlock themselves and others from the Users page (Task 2 test `TestUnlockWithoutStepUp`).
2. Turning on "require 2FA for all admins" while the acting admin has no TOTP sends that admin to enrolment on the next request, not to an error page; viewers and operators are unaffected (Task 3 test `TestAdminsRequire2FA`).
3. A syslog server that accepts the connection and then stalls must not stall audited actions; the write has a deadline and the sender retries (Task 6 test `TestSenderStalledServer`).
4. An audit event appended by another process (`recover`) after web started must not make web's `Verify` report a broken chain (Task 7 test `TestVerifyAfterForeignAppend`).
5. Filter values on the audit page that are malformed (bad dates, unknown actor id, unknown category) are ignored, not a 500, and Export uses exactly the same filter as the page (Task 4 test `TestAuditFiltersLenient`).

---

### Task 1: Security settings in auth

**Files:**
- Create: `internal/auth/security.go`
- Modify: `internal/auth/session.go` (State, issueSession, ValidateSession, SweepSessions), `internal/auth/login.go` (lockout uses), `internal/auth/mfa.go` (enrollableSession, Reauthenticate, DisableTOTP), `internal/auth/users.go:56`, `internal/web/server.go:296`
- Test: `internal/auth/security_test.go`

**Interfaces:**
- Produces:
  - `const SettingSecurity = "security"`
  - `type Security struct { IdleMinutes int; LifetimeHours int; LockoutThreshold int; LockoutFirstMinutes int; LockoutMaxHours int; AdminsRequire2FA bool }` with JSON tags `idle_minutes`, `lifetime_hours`, `lockout_threshold`, `lockout_first_minutes`, `lockout_max_hours`, `admins_require_2fa`.
  - `func DefaultSecurity() Security` (30, 12, 10, 15, 24, false)
  - `func (s Security) Validate() []FieldError` where `type FieldError struct{ Field, Msg string }`; message names the range, e.g. `"Idle timeout: 5–240 minutes."`
  - `func (s Security) Lockout() store.LockoutPolicy`
  - `func (s *Service) Security(ctx context.Context) Security`: reads the setting each call; missing or invalid → `DefaultSecurity()` merged with non-zero `Config` overrides (tests' Config values keep working).
  - `func State(se store.Session, u store.User, adminsRequire2FA bool) AuthState`: `StateNeedsEnrollment` also when `adminsRequire2FA && u.Role == "admin" && !u.TOTPEnabled`.
  - `func (s *Service) SessionState(ctx context.Context, se store.Session, u store.User) AuthState`
  - `DisableTOTP` returns `ErrTwoFactorRequired` also when the user is an admin and `AdminsRequire2FA`.

- [ ] **Step 1: Write the failing tests** in `security_test.go`:
  - `TestSecurityValidate`: defaults valid; each field one below and one above its range gives exactly one FieldError for that field; first lock 120 min with maximum 1 h is an error (maximum shorter than the first lock).
  - `TestSecurityIsLive`: with a fake clock, store `{IdleMinutes: 5, ...defaults}` via `st.SetSetting(ctx, SettingSecurity, sec, 0)`; a session idle for 6 minutes is invalid (`ValidateSession` → `ErrSessionInvalid`), without restarting the Service. Threshold 5: five bad passwords lock the account (`ThrottledError.Account`).
  - `TestStateAdminsRequire2FA`: admin without TOTP → `StateNeedsEnrollment` when the flag is true, `StateAuthenticated` when false; operator without TOTP → `StateAuthenticated` either way; `DisableTOTP` on an admin with the flag on → `ErrTwoFactorRequired`.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/auth/ -run 'TestSecurity|TestStateAdmins'` — Expected: FAIL (undefined: Security).
- [ ] **Step 3: Implement** `security.go` and replace every `s.cfg.IdleTimeout`, `s.cfg.AbsoluteTimeout`, `s.cfg.Lockout` use with `s.Security(ctx)` values (pass ctx where a function lacks it; `SweepSessions` already has one). Update all `State(` callers (auth passes `false` where only `StateNeedsTOTP` is compared; web uses `s.Auth.SessionState`).
- [ ] **Step 4: Run** `scripts/dev.sh go test ./internal/auth/ ./internal/web/` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(auth): security limits as a live setting, 2FA for all admins`

### Task 2: One step-up rule, Unlock exempt, End sessions

**Files:**
- Modify: `internal/web/h_admin.go` (userCreate, userAction, protectionSet, settingsView), `internal/web/h_auth.go` (reauth flash, delete `stepUpWindow`), `internal/web/templates/users.html`, `internal/web/templates/settings.html`, `internal/web/templates/partials.html` (new `stepup` partial), `internal/web/handlers_test.go` (harness clock)
- Test: `internal/web/users_test.go` (new)

**Interfaces:**
- Consumes: `auth.StepUpWindow`, `Auth.RecentlyReauthenticated`, `Auth.SessionState`, `Auth.Security`.
- Produces:
  - `func (s *Server) steppedUp(w http.ResponseWriter, r *http.Request, back string) bool` — false after redirecting to `back` with flash `"Confirm it's you first: this change needs your password (and code) from the last 10 minutes."`
  - `type stepUpView struct{ Done bool; Until time.Time; HasTOTP bool; Next string }` rendered by `{{template "stepup" .}}`; Users and Settings page data carry a `StepUp stepUpView` field.
  - `userAction` action `revoke-sessions`: `Auth.LogoutAll` (others) or `Auth.LogoutOthers` (self); audit `user.updated` `{"change":"sessions ended","count":N}`; flash `"Ended N session(s) for <user>."`
  - Harness: `h.clk *testClock` (`func (c *testClock) Now() time.Time`, `func (c *testClock) advance(d time.Duration)`) passed as `auth.Config.Clock`.
- [ ] **Step 1: Write the failing tests** in `users_test.go`:
  - `TestStepUpRequired`: after `h.setup()`, `h.clk.advance(11*time.Minute)`; each of `POST /admin/users` (bob/viewer), `/admin/users/{bob}/role`, `/reset-password`, `/reset-2fa`, `/require-2fa`, `/disable`, `/delete`, `/revoke-sessions` and `POST /admin/settings/protection` with `unlock=1` leaves the store unchanged and the response body contains `"Confirm it's you first"`; after `POST /admin/reauth` with `pw`, `role` succeeds and the Users page shows `Confirmed until`.
  - `TestUnlockWithoutStepUp`: lock bob (10 bad logins), advance 11 minutes, `POST /admin/users/{bob}/unlock` → bob unlocked, `user.unlocked` audited once. Also lock alice herself via another client's bad logins; alice's existing session can still unlock alice.
  - `TestEndSessions`: bob signed in via `h.viewer()`; alice ends bob's sessions; bob's next `GET /` redirects to `/login`; `user.updated` audited with `"sessions ended"`.
  - `TestUsers2FAColumn`: bob with `require-2fa` and no TOTP shows `required, not set up ⚠`.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/web/ -run 'TestStepUp|TestUnlockWithout|TestEndSessions|TestUsers2FA'` — Expected: FAIL.
- [ ] **Step 3: Implement** the helper and apply it at the top of `userCreate`, `userAction` (skip for `unlock`) and `protectionSet` (unlock only). The reauth flash becomes `"Confirmed. You can make protected changes until HH:MM."`. Users and Settings render the `stepup` partial (password field; code field only when `HasTOTP`), posting to `/admin/reauth` with `next`.
- [ ] **Step 4: Run** `scripts/dev.sh go test ./internal/web/` — Expected: PASS (existing tests that act right after `setup()` still pass: the sign-in counts as step-up).
- [ ] **Step 5: Commit** `feat(web): one step-up rule for admin changes, end a user's sessions`

### Task 3: Settings → Security card

**Files:**
- Modify: `internal/web/server.go` (route), `internal/web/h_admin.go` (`securitySet`, settingsView data), `internal/web/templates/settings.html`, `internal/web/templates/users.html` (2FA column "required (all admins)")
- Test: `internal/web/security_test.go` (new)

**Interfaces:**
- Consumes: Task 1 `auth.Security`, `Validate`, `SettingSecurity`; Task 2 `steppedUp`.
- Produces: `POST /admin/settings/security` (admin) → `securitySet`. Form fields `idle_minutes`, `lifetime_hours`, `lockout_threshold`, `lockout_first_minutes`, `lockout_max_hours`, `admins_require_2fa` (checkbox). On errors: 422 with each FieldError message; nothing stored. On success: audit `settings.changed` `{"area":"security","old":{…},"new":{…}}`, flash `"Security settings saved."`; when turning on admins-require-2FA while the actor has no TOTP, the flash adds `" Set up two-factor authentication now: you'll be asked before anything else."`
- [ ] **Step 1: Write the failing tests:**
  - `TestSecuritySettings`: the card shows the defaults (`value="30"` for idle); posting idle `4` → 422 containing `"5–240 minutes"` and the stored setting is unchanged; posting valid values stores them, audits one `settings.changed` with `"area":"security"`, and the page shows the new values.
  - `TestAdminsRequire2FA`: alice (no TOTP) turns it on → her next `GET /` redirects to `/account/2fa/enroll`; bob as operator without TOTP is not redirected; the Users page shows `required (all admins)` for admins.
  - `TestSecurityNeedsStepUp`: after `advance(11*time.Minute)` the post is refused with the step-up message.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/web/ -run 'TestSecurity|TestAdminsRequire2FA'` — Expected: FAIL (404).
- [ ] **Step 3: Implement** the handler and card (each field with its range as help text).
- [ ] **Step 4: Run** `scripts/dev.sh go test ./internal/web/` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(web): security settings card`

### Task 4: Audit page

**Files:**
- Modify: `internal/audit/types.go` (`AuditExported Type = "audit.exported"`, category `audit`), `internal/audit/audit_test.go` (36 types), `internal/web/h_admin.go` (auditFilterFrom, auditList, auditExport, verify cache), `internal/web/templates/audit.html`, `internal/store/audit.go` (if needed: `ListAuditActors`)
- Test: `internal/web/audit_page_test.go` (new)

**Interfaces:**
- Produces:
  - `func (s *Server) auditFilterFrom(r *http.Request) audit.Filter` reading `category` (repeated), `actor` (user id; `0` = system; empty = any), `from`, `to` (YYYY-MM-DD, UTC, inclusive: `Until` = to + 24 h), `q`, `offset`. Malformed values are ignored.
  - `func (s *Store) ListAuditActors(ctx context.Context) ([]AuditActor, error)` with `type AuditActor struct{ ID int64; Name string }` (distinct non-zero actor ids with their newest name).
  - `type chainStatus struct{ OK bool; BrokenAt, Count, NewestID int64; NewestAt, CheckedAt time.Time }`; `func (s *Server) chainStatus(ctx context.Context, force bool) (chainStatus, error)` caching for 60 s on a mutex-guarded Server field; an error log `"audit chain verification failed"` only when the result changes to broken.
  - `auditExport` audits `audit.exported` with details `{"filter": {category, actor, from, to, q}}` and no longer writes `settings.changed`.
  - A query-string builder used by paging and the Export link so both carry the same filter.
- [ ] **Step 1: Write the failing tests:**
  - `TestAuditChainStatusOnOpen`: `GET /audit` shows `Chain verified:` and the event count without `verify=1`; tampering one row's details via `st` SQL (test-only helper or direct `db` exec as `audit_test.go` does) then `GET /audit?verify=1` shows `Chain broken at event #`.
  - `TestAuditFilters`: events from alice and system; `?actor=<alice id>` shows only alice's; `?category=user&category=settings` shows both categories and nothing else; `?from=2026-12-08&to=2026-12-08` includes today's events.
  - `TestAuditFiltersLenient`: `?from=yesterday&actor=abc&category=nope` → 200; the Export link on that page carries the same query; Export with `?actor=<alice id>` returns only alice's lines.
  - `TestAuditExportAudited`: one export → `h.auditCount(audit.AuditExported) == 1` and 0 `settings.changed` with `"action":"export"`.
  - `TestAuditDetails`: a row's details render inside `<details>` and pretty-printed (contains a newline and two-space indent).
  - Update `TestTypes` to 36 and `CategoryTypes("audit") == ["audit.*"]`.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/web/ ./internal/audit/ -run 'TestAudit|TestTypes'` — Expected: FAIL.
- [ ] **Step 3: Implement.** The category control becomes checkboxes; actor is a select of `ListAuditActors` plus "system"; dates are `<input type="date">` labelled "(UTC)".
- [ ] **Step 4: Run** `scripts/dev.sh go test ./internal/web/ ./internal/audit/ ./internal/store/` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(audit): chain status on open, actor and date filters, export event`

### Task 5: `internal/syslog` package

**Files:**
- Create: `internal/syslog/syslog.go`, `internal/syslog/conn.go`
- Test: `internal/syslog/syslog_test.go`
- Modify: `Makefile` (`GATED` += `internal/syslog`), `.github/workflows/ci.yml:44` (gate list)

**Interfaces:**
- Produces:
  - `type Config struct { Enabled bool; Transport string; Host string; Port int; CAPEM string }` (JSON tags `enabled`, `transport`, `host`, `port`, `ca_pem`)
  - `func (c Config) Validate() []string` — transport in `udp|tcp|tls`; host a DNS name or IPv4 (`^[A-Za-z0-9.-]{1,253}$`, no leading dot/hyphen); port 1–65535 (0 → default); `ca_pem` only with tls, ≤ 64 KiB, must contain ≥ 1 certificate.
  - `func (c Config) Addr() string` (applies default ports), `func (c Config) String() string` → `tls://logs.example.com:6514`
  - `type Message struct { Time time.Time; Severity int; MsgID string; Body []byte }`
  - `func Format(hostname string, m Message) []byte` → `<PRI>1 TIMESTAMP HOSTNAME rulewarden - MSGID - BODY` with PRI = 13*8+Severity, TIMESTAMP RFC 3339 with microseconds in UTC (`2006-01-02T15:04:05.000000Z`), `-` for empty fields; MSGID truncated to 32 printable ASCII chars.
  - `func Severity(eventType string) int` — 4 (warning) for exactly `auth.login_failed`, `auth.locked`, `apply.failed`, `apply.rolled_back`, `drift.detected`; 5 (notice) otherwise. A table test lists all five plus two notice types.
  - `type Conn interface { Write(ctx context.Context, msg []byte) error; Close() error }`
  - `func Dial(ctx context.Context, c Config) (Conn, error)` — tcp/tls write `len SP msg` (octet counting); udp one datagram, `ErrTooLarge` when `len(msg) > 60*1024`; every Write sets a 10 s deadline; TLS `MinVersion: tls.VersionTLS12`, `ServerName: host`, roots = system pool + CAPEM.
- [ ] **Step 1: Write the failing tests:**
  - `TestFormat`: exact bytes for a fixed time, severity 5, MsgID `user.created`, body `{"id":1}`, hostname `test` → `<109>1 2026-12-08T10:00:00.000000Z test rulewarden - user.created - {"id":1}`.
  - `TestValidate`: table of good and bad configs (bad transport, `host` with space, port 70000, `ca_pem` with udp, garbage PEM).
  - `TestTCPFraming` / `TestTLS` / `TestUDP`: in-process listeners (TLS with a CA and a server certificate for DNS name `localhost` generated in the test; dial `localhost`); two writes arrive as `"<len> <msg>"` frames; TLS with the wrong CA fails; UDP oversize returns `ErrTooLarge`.
  - `TestWriteDeadline`: a TCP server that accepts and never reads; writing 8 MiB returns an error within the deadline (inject the deadline via an unexported package variable set to 200 ms in the test).
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/syslog/` — Expected: FAIL (package does not exist).
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `scripts/dev.sh go test -coverprofile=/tmp/syslog.out ./internal/syslog/ && sh scripts/coverage-gate.sh /tmp/syslog.out 80 internal/syslog` — Expected: PASS, ≥ 80%.
- [ ] **Step 5: Commit** `feat(syslog): RFC 5424 formatter and udp/tcp/tls client`

### Task 6: Syslog forwarding in web

**Files:**
- Create: `internal/web/forward.go`, `internal/web/templates/` (Syslog card in `settings.html`, status line in `audit.html`)
- Modify: `internal/audit/log.go` (append hook), `internal/audit/query.go` (export one record as its line), `internal/web/server.go` (routes, Server field), `internal/web/h_draft.go` (`Start` launches the sender), `internal/web/h_admin.go`
- Test: `internal/web/forward_test.go`, `internal/audit/audit_test.go`

**Interfaces:**
- Consumes: Task 5 `syslog.Config`, `Dial`, `Format`, `Severity`, `ErrTooLarge`; Task 2 `steppedUp`.
- Produces:
  - `func (l *Log) OnAppend(f func())` — called (non-blocking, after commit) for every Append; one registered function.
  - `func ExportLine(r Record) ([]byte, error)` in audit — the exact NDJSON line `Export` writes for r (no trailing newline); `Export` uses it.
  - Settings keys `syslog` (`syslog.Config`) and `syslog.cursor` (int64).
  - `type forwarder struct` with `func (f *forwarder) run(ctx context.Context)`, `func (f *forwarder) status() forwardStatus` where `type forwardStatus struct{ Config syslog.Config; Cursor, Newest int64; LastSentAt time.Time; LastErr string; RetryAt time.Time; Missed int64 }`, and `func (f *forwarder) switchTo(ctx context.Context, next syslog.Config, eventID int64) (missedAfter int64)`.
  - Routes: `POST /admin/settings/syslog` → `syslogSet`; `POST /admin/settings/syslog/test` → `syslogTest` (sends `MsgID "rulewarden.test"`, body `{"test":true}` using the form's values; nothing is saved or audited; shows "Test message sent to …" or the error).
  - `syslogSet` order: validate → append `settings.changed` `{"area":"syslog","old":…,"new":…}` with `ca_pem` replaced by `"sha256:<hex>"` → `switchTo(new, thatEventID)` → store `syslog` and `syslog.cursor = thatEventID-1` when enabled.
  - HOSTNAME = `Cfg.HostLabel` or `os.Hostname()`.
- [ ] **Step 1: Write the failing tests** (in-process TCP listener collecting frames; parse MSG after the 7th space-separated header field):
  - `TestForwardCatchUp`: enable forwarding; first frame received is the enabling `settings.changed`; three further audited actions arrive in order; collected MSG lines pass `audit.VerifyNDJSON`.
  - `TestForwardOutage`: stop the listener, perform two actions, restart it on the same port; both events arrive (cursor resumed), status shows "up to date" afterwards; while down, the Settings page shows `events behind` and the last error.
  - `TestForwardRestart`: a second `Server` on the same store (new forwarder) resumes after the stored cursor without re-sending everything (duplicates of at most the last batch are allowed; assert no event before the cursor is re-sent).
  - `TestForwardSwitch`: switching to a second listener delivers the `settings.changed` event to the old listener and starts the new listener at that same event; turning forwarding off delivers the disabling event to the old listener; with the old listener unreachable the switch completes within ~5 s and the page reports `missed events after #`.
  - `TestSenderStalledServer`: a listener that accepts and never reads; 20 audited actions each complete in < 1 s.
  - `TestSyslogSettingsValidation`: bad host → 422 with the message; `ca_pem` is never in any audit event's details (search all details for `BEGIN CERTIFICATE`).
  - `TestSyslogTestButton`: sends exactly one `rulewarden.test` frame; no cursor change.
  - Audit: `TestExportLineMatchesExport`, `TestOnAppend`.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/web/ ./internal/audit/ -run 'TestForward|TestSender|TestSyslog|TestExportLine|TestOnAppend'` — Expected: FAIL.
- [ ] **Step 3: Implement.** One goroutine; wake channel of capacity 1 fed by `OnAppend`; 5 s ticker; `EachAudit` with `AfterID: cursor, Limit: 500`; store the cursor after each batch; on error close, back off (1 s → 60 s), retry from the cursor; `ErrTooLarge` on udp logs and advances past that event. Delivery errors go to `s.Log.Warn` at most once per minute per distinct message.
- [ ] **Step 4: Run** `scripts/dev.sh go test -race ./internal/web/ ./internal/audit/` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(web): forward audit events to syslog from a stored cursor`

### Task 7: `rulewarden recover`

**Files:**
- Create: `internal/recovery/recovery.go`
- Modify: `cmd/rulewarden/main.go` (`case "recover"`), `internal/audit/log.go` only if Task 7's foreign-append test fails
- Test: `internal/recovery/recovery_test.go`, `internal/audit/audit_test.go`

**Interfaces:**
- Consumes: `auth.Service.Unlock`, `ResetTOTP`, `ResetPassword`; `auth.SettingSecurity`, `auth.DefaultSecurity`; `audit.Log.Append`.
- Produces:
  - `func Run(ctx context.Context, d Deps, args []string, stdout, stderr io.Writer) int` (exit code) with `type Deps struct{ Store *store.Store; Auth *auth.Service; Audit *audit.Log }`.
  - Subcommands: `unlock <user>`, `reset-2fa <user>`, `reset-password <user>` (prints `Temporary password for <user>: <pw>` and a line saying it must be changed at next sign-in), `security-defaults`, `list-admins` (username, 2FA on/off, locked until, disabled). Usage text on no or unknown subcommand, exit 2; unknown user, exit 1 with `no user "<name>"`.
  - Audit events: actor 0, empty IP, details include `"via":"recover"`: `user.unlocked`; `user.updated` `{"change":"2fa reset"|"password reset"}`; `settings.changed` `{"area":"security","new":defaults}`. `list-admins` audits nothing.
  - `main.go` builds Deps the way `serve` does (LoadConfig, LoadSecretKey, store.Open, auth.New, audit.New) without starting HTTP.
- [ ] **Step 1: Write the failing tests:**
  - `TestRecoverUnlock`, `TestRecoverReset2FA` (sessions gone, TOTP off), `TestRecoverResetPassword` (stdout has the password, old password fails, user must change it), `TestRecoverSecurityDefaults`, `TestRecoverListAdmins`, `TestRecoverUsage` (exit 2), `TestRecoverUnknownUser` (exit 1). Each mutating test asserts one audit event with `"via":"recover"`.
  - `TestVerifyAfterForeignAppend` (audit): two `audit.Log` on the same store file (separate `store.Open`); A appends, B appends, A's `Verify` → ok.
  - `TestNoGrantSubcommands`: `create-user`, `set-role` → usage, exit 2.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/recovery/ ./internal/audit/ -run 'TestRecover|TestVerifyAfterForeign|TestNoGrant'` — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `scripts/dev.sh go test ./...` — Expected: PASS.
- [ ] **Step 5: Commit** `feat: rulewarden recover for admins locked out of the UI`

### Task 8: Docs

**Files:**
- Modify: `docs/ui/ui-ux-spec.md` (§3.10, §3.12, §3.13 "As built"), `docs/threat-model.md` (T4, E4, D3, new row for `recover`), `docs/operations-runbook.md` (syslog setup with `logs.example.com`; verifying a remote copy; "Locked out of the UI (accounts)" using `recover`), `README.md` (feature list), `CHANGELOG.md` (Added), `docs/scope-and-test-plan.md:117` (replace the maintainer's name with "the maintainer")

- [ ] **Step 1:** Write the doc changes. The runbook's remote-copy check: extract MSG from each syslog line and feed the lines to the offline verifier (document the exact command using `rulewarden`'s existing verifier if one is exposed; if none is, document it as a short Go snippet calling `audit.VerifyNDJSON`, or add `rulewarden verify-audit <file>` here — Ruling at execution).
- [ ] **Step 2:** Grep docs, README.md and CHANGELOG.md for private data (the dev host name, LAN addresses, the maintainer's name; values in the gitignored `.env.dev.local`) — Expected: no matches.
- [ ] **Step 3: Run** `scripts/dev.sh go test ./... && scripts/dev.sh make lint` — Expected: PASS, 0 issues.
- [ ] **Step 4: Commit** `docs: users, audit, syslog and recover`
