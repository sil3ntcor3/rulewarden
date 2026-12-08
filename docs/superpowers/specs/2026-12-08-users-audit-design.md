# Users and audit (Phase 3, item 4): design

## Intent

Close the gaps between what the MVP built for users and the audit log and what the threat model
promises: an admin account taken over must not be able to quietly add a backdoor user, remove
2FA or weaken the log (threat model E4, T4, R1), and the audit trail must survive someone
rewriting the database (an off-host copy). The scope row in `docs/scope-and-test-plan.md` is
"Admin-enforced 2FA, step-up re-authentication, unlock and reset flows, audit JSON export,
hash-chain verification UI, optional syslog".

## What already exists (not rebuilt)

- Users page actions: create, change role, disable/enable, unlock, require 2FA / make optional,
  reset password (temporary password shown once, sessions revoked), reset 2FA, delete (refused
  for the last admin and for a user who authored versions).
- Step-up: `auth.Reauthenticate` (password, plus a TOTP or recovery code when 2FA is on),
  `RecentlyReauthenticated(session, window)`, `POST /admin/reauth` and `POST /account/reauth`.
  Only unlocking a tool owner uses it in web (5-minute window); TOTP enrolment uses it in auth
  (10-minute `auth.StepUpWindow`).
- Audit: hash chain with `Verify`, NDJSON `Export` with hashes and `VerifyNDJSON`, a page with
  a category filter, free text and a "Verify hash chain" link. `audit.Filter` already supports
  `Since`, `Until` and `ActorID`; the page does not expose them.

## Goals

1. One step-up rule for every sensitive admin action, with one window.
2. A Settings → Security card, including "require 2FA for all admins".
3. Admins can end another user's sessions.
4. An audit page that shows the chain status when opened, filters by actor and date range,
   shows each event's details readably, and records exports as their own event type.
5. Optional syslog forwarding of every audit event, configured on the Settings page, that
   catches up after outages and restarts.
6. A recovery command for when no admin can sign in.

## Non-goals

- Backups (Hardening item), Playwright (item 6), SSO/LDAP, per-user audit visibility, audit
  retention or pruning, forwarding the executor's own log (it stays on stdout).

## Anti-goals

- A syslog outage must never block or slow logins, applies or any audited action.
- Forwarding must never send a secret: it sends exactly what the audit log stores (already
  redacted).
- Nothing in this work may let a change to security settings lock every admin out without a
  documented way back. Today there is none (no recovery command; the web image has no shell),
  so this work adds `rulewarden recover` (§7).

## Approaches

### Where syslog is configured

1. **Settings page (picked by the maintainer, 2026-12-08)**, as ui-ux-spec §3.13 says.
   Mitigations for the stolen-admin case: changing it needs step-up, is audited, and the audit
   event for the change is delivered to the old destination before the new setting takes
   effect, so switching forwarding off is still visible off-host.
2. A host environment variable shown read-only in Settings (not picked): harder for a stolen
   admin account to turn off, but less convenient.

### How events are delivered

1. **Catch-up from the audit table (picked by the maintainer, 2026-12-08).** A background
   sender in web reads events after a stored cursor (the id of the last event delivered) and
   advances the cursor after each successful write. Outages and restarts leave no gap.
2. An in-memory queue fed by `Append` (not picked): simpler, but loses events when the server
   is down for long or web restarts, which weakens the off-host copy T4 relies on.

## Design

### 1. Step-up

- One window: `auth.StepUpWindow` (10 minutes). Web's `stepUpWindow` (5 minutes) is removed and
  its flash text updated.
- Step-up is required for: `POST /admin/users` and every `POST /admin/users/{id}/{action}`
  except `unlock`; `POST /admin/settings/security`; `POST /admin/settings/syslog` (and its test
  button); unlocking a tool owner (already). Not required for: **unlocking a user** (decided by
  the maintainer, 2026-12-08: `Reauthenticate` refuses a locked account, so with step-up a
  mass lockout of admins could not be undone from a live session; unlock only lifts a
  temporary lock and stays audited), locking a tool owner, drift interval, persistence
  re-write, audit export, viewing anything.
- One helper (for example `s.steppedUp(w, r) bool`) checks it and, when stale, redirects back
  to the page with the flash "Confirm it's you first: this change needs your password (and
  code) from the last 10 minutes." Pages that offer such actions (Users, Settings) show a
  "Confirm it's you" form (password, and code when the admin has 2FA) when the session is not
  stepped up, and a "Confirmed until HH:MM" note when it is. That form posts to the existing
  `POST /admin/reauth` with `next` set to the page; `next` keeps its `/admin/` allowlist.
- A failed step-up is audited as now (`auth.login_failed`, step `reauth`) and counts toward the
  account lockout (existing `Reauthenticate` behaviour; verify it, and make it so if not).

### 2. Settings → Security

Stored as one setting, `security` (JSON), read by auth at the moment it is used, so changes
apply without a restart. Defaults equal today's constants.

| Field | Range | Default | Takes effect |
|---|---|---|---|
| Idle timeout | 5–240 min | 30 min | Every request (existing sessions too) |
| Session lifetime (absolute) | 1–72 h | 12 h | Sessions created after the change |
| Lockout threshold | 5–50 failures | 10 | Next failure |
| Lockout duration (first) | 1–240 min | 15 min | Next lockout (still doubles up to the maximum) |
| Lockout maximum | 1–72 h, ≥ first | 24 h | Next lockout |
| Require 2FA for all admins | on/off | off | Next request |

- Require 2FA for all admins: `auth.State` treats an admin without TOTP as
  `StateNeedsEnrollment` when it is on, exactly like a per-user requirement. Admin role is
  read from the user row, so a promotion takes effect at once. The Users page shows
  "required (all admins)". If the admin turning it on has no TOTP, the confirmation says they
  will have to enrol before doing anything else; it is not refused.
- Disabling your own 2FA is refused while either requirement applies (existing check extended).
- Out-of-range values are refused with the field's range in the message; nothing is stored.
- Changes are audited as `settings.changed` with the old and new values.
- Implementation shape is the builder's (a getter on `auth.Service` fed by web, or auth reading
  the store); the rule is that no limit is cached for longer than one request.

### 3. Users page

- New action `revoke-sessions` ("End sessions"): deletes all of that user's sessions; on
  yourself it keeps the current session (same as the Account page's button). Audited as
  `user.updated` with `{"change":"sessions ended","count":N}`.
- The 2FA column shows "required, not set up ⚠" when a requirement applies and TOTP is off.
- Everything on the page that changes something sits behind step-up (§1), except Unlock.

### 4. Audit page

- **Chain status when opened.** The page shows "✓ Chain verified: N events, newest #ID at
  HH:MM (checked HH:MM)" or "⛔ Chain broken at event #ID …". The result is cached in memory
  for 60 seconds; "Verify now" (`?verify=1`) always re-runs it. A failed verification is logged
  at error level once per change of result.
- **Filters:** category (multi-select checkboxes; any number), actor (select: every user that
  appears in the log, plus "system"), from and to dates (inclusive days, UTC as stored, shown
  with "UTC"), free text. Paging and Export carry all of them.
- **Details:** each row's details render in a `<details>` element as pretty-printed JSON. The
  summary line stays one line.
- **Export** is audited as a new type `audit.exported` (category `audit`, added to the
  category list) with the filter used as details. It replaces today's
  `settings.changed`/`export` event.

### 5. Syslog forwarding

**Setting** `syslog` (JSON): `enabled`, `transport` (`udp`, `tcp`, `tls`), `host` (name or
IPv4), `port` (1–65535; defaults 514 for udp/tcp, 6514 for tls), `ca_pem` (optional PEM bundle
for tls, ≤ 64 KiB, must parse). Changing it needs step-up; the audit event records everything
except the PEM, which is recorded as its SHA-256 fingerprint.

**Cursor** `syslog.cursor` (setting, last delivered event id). When forwarding is first
enabled the cursor is set to the id of the enabling event minus one, so the destination starts
with the event that turned it on. History before that is not sent (export it with NDJSON if
needed).

**Switching** (changing destination or turning it off): the `settings.changed` event is
appended first, then the sender delivers up to and including it to the old destination with a
5-second limit, then the new setting takes effect. On a new destination the cursor starts at
that event's id minus one. If the old destination can't be reached in 5 seconds, the switch
still happens and the Settings page says the old destination missed events after #ID.

**Sender** (one goroutine in web, started with the server):
- Wakes when an event is appended (non-blocking notify from the audit log) and every 5 s.
- Reads up to 500 events after the cursor (`store.AuditFilter.AfterID`), writes them, stores
  the cursor after each batch.
- On error: closes the connection, backs off 1 s doubling to 60 s, retries from the cursor.
  Delivery is at least once: after a reconnect a few events may repeat. Receivers can
  de-duplicate by event id.
- Errors are logged to stdout (rate-limited) and shown as status; they are not audited
  (that would feed itself).

**Wire format** (RFC 5424): `<PRI>1 TIMESTAMP HOSTNAME rulewarden - TYPE - MSG`
- Facility 13 (log audit). Severity 4 (warning) for `*.failed`, `*.broken`, rollbacks and
  drift detection; 5 (notice) otherwise. The builder lists the exact types.
- TIMESTAMP is the event's own time (not the send time). HOSTNAME is
  `RULEWARDEN_HOST_LABEL` or the OS hostname. MSGID is the event type.
- MSG is the event's NDJSON export line, byte for byte (`exportLine`, with `prev_hash` and
  `hash`). So the remote copy can be checked by extracting MSG lines and running the existing
  offline verifier.
- tcp and tls use octet-counting framing (RFC 6587 / RFC 5425). udp sends one datagram per
  event; an event too large for one datagram (over 60 KiB) is logged as an error and skipped,
  and the Settings page warns that UDP can lose events without anyone knowing.
- tls: TLS 1.2+, server certificate verified against the system roots plus `ca_pem`, server
  name = `host`. No client certificates in this version.
- Hand-written formatter and framing; no new dependencies (Go's `log/syslog` does not support
  TLS or RFC 5424 properly).

**Status** shown on Settings → Syslog and in the Audit page header when enabled: "Forwarding to
tls://logs.example.com:6514: up to date (#1234 at 14:31)" or "N events behind; last error:
…, retrying at HH:MM".

**Test connection** button on the Syslog card: sends one RFC 5424 test message (MSGID
`rulewarden.test`, not an audit event) with the form's values before they are saved, and shows
the result. Needs step-up.

### 6. Audit types

New: `audit.exported`. Settings changes for security and syslog use the existing
`settings.changed` with `{"area":"security"|"syslog", "old":…, "new":…}`. Ending sessions uses
`user.updated`. Update the type count in the audit test.

### 7. Recovery command (`rulewarden recover`)

Decided by the maintainer (2026-12-08). Host shell access is the trust boundary: whoever can
run `docker compose exec` on the host can already do anything.

```
docker compose exec web rulewarden recover unlock <user>
docker compose exec web rulewarden recover reset-2fa <user>
docker compose exec web rulewarden recover reset-password <user>   # prints a temporary password once
docker compose exec web rulewarden recover security-defaults        # puts the security setting back
docker compose exec web rulewarden recover list-admins              # read-only: admins and their state
```

- A subcommand of the web binary (the image is distroless; `exec` runs the binary directly).
  It opens the same database and secret key as `serve`, using the same config loading.
- Safe while web runs: SQLite WAL with the store's serialised writes. Changes behave as if an
  admin made them: reset-password and reset-2fa end the user's sessions; reset-password forces
  a change at next sign-in.
- Each use appends an audit event (actor "system", `actor_ip` empty, details
  `{"via":"recover","command":…}`): `user.unlocked`, `user.updated` (`2fa reset` / `password
  reset`) or `settings.changed` (`area":"security"`). Web's syslog sender picks it up on its
  5-second poll. Web's tail-truncation check only remembers its own appends, so an append from
  this process must not make `Verify` report a break (test it).
- Refuses unknown users with a non-zero exit and a plain message; never prompts; writes the
  temporary password only to stdout.
- No subcommand creates users or changes roles: recovery restores access, it doesn't grant it.

## Constraints

- CLAUDE.md invariants: no private data in the repo (examples use `logs.example.com` and RFC
  5737 addresses), web has no extra capabilities, no shell.
- The web container uses the host network, so it reaches a syslog server like any host process.
  A host firewall that blocks the web host's outbound traffic will show as a sender error.
- Tests: syslog sender against an in-process TCP/TLS/UDP listener (test CA generated in the
  test); no external services. Coverage gate unchanged (the new sender lives in a package that
  is held to 80% if it is new, for example `internal/syslog`).

## Docs to update

ui-ux-spec §3.10, §3.12, §3.13 "As built" notes; threat model T4 (off-host copy now exists, with
its limits: UDP, switching), E4 (step-up list, unlock exempt), D3 (admins can unlock from a
live session; `recover`), a new row for the recover command (host access is the boundary);
operations runbook (syslog setup, verifying a remote copy, a new "Locked out of the UI
(accounts)" section using `rulewarden recover`); README feature list; CHANGELOG.

## Calls made by Claude (check these)

- One step-up window of 10 minutes (the longer of the two today), matching threat model E4.
- Lockout ranges: threshold at least 5 and maximum lock 72 h, narrower than first drafted,
  to limit lockout abuse against known usernames.
- Chain status cached for 60 s; Verify now always re-runs.
- Syslog: facility 13 (log audit), MSG is the NDJSON export line, at-least-once delivery,
  5-second limit when switching destinations, UDP oversize events skipped with a warning,
  no client certificates, a Test connection button.
- `recover` has no create-user or change-role subcommand.

## Left to the builder

- Exact file layout, helper names, and how auth reads the security setting.
- Page markup and wording beyond the strings fixed above.
- Which event types count as severity 4 (listed in code and the runbook).
