# Security review against the threat model

- **Date:** 2026-12-11.
- **Code reviewed:** `main` plus the review's tests and fixes (§5), on the security review PR
  (branch `chore/security-review`). Every `path:line` below resolves at the commit that last
  changed this document.
- **Result:** every threat in [threat-model.md](threat-model.md) §3 has a mitigation in the code
  and a test, a script or a configuration check that keeps running. The review fixed two Medium
  and nine Low findings (F1–F11, §5) and corrected eleven rows of the threat model. It found
  nothing rated High or Critical.
  Five of the six boxes in threat-model §5 are ticked. The image secret scans first passed on
  `main` on 2026-12-11. The nightly fuzz run exists but had not run yet; its box stays open
  until it has.

## 1. Scope and method

**Scope.** Threat-model §3 (S1–S6, T1–T8 with T2b, T3b and T3c, R1–R2, I1–I5, D1–D8 with D3b,
E1–E4 with E2b), the checklist in §5, the web→executor socket and the GitHub workflows and
repository settings.

**Method.**

1. For each threat, find the code that implements each listed mitigation and the test that
   proves it. Where no test existed and one was cheap, add it. Where the threat model says
   something the code does not do, correct the threat model (§2 lists the corrections).
2. Two attack passes: the executor socket (§3) and the release and CI workflows (§4).
3. Read the live repository settings with `gh api` GET requests only (§4). Nothing was changed.
4. Rate each finding Critical, High, Medium, Low or Accepted. Medium and Low findings are fixed
   test-first (§5) or accepted with a reason (§6).
5. Each fix is a separate commit on the review PR, with a test that failed first. `main` takes
   pull requests as one squashed commit, so §5 names each fix by its F-number and its commit
   subject rather than by a commit ID.

**Tools.** The checks CI already runs: golangci-lint with gosec, `go vet`, govulncheck, CodeQL
(Go, JavaScript/TypeScript, Actions), Trivy (image and repository vulnerabilities, repository
secrets) and dependency review. Added by this review and run in CI from this PR on: the Trivy
secret scans of both images, `scripts/workflow-policy.sh` and actionlint. Plus the Go tests named below, the kernel
integration tests in a throwaway network namespace (`scripts/integration.sh`) and `make lint
cover` in the dev container. No web scanner was used (spec decision).

**What was not done.** Nothing ran against a live host's ruleset. The Playwright and
upgrade-restore jobs were not run locally; they run in CI on GitHub-hosted runners.

## 2. Threat by threat

Verdicts: **Holds** (the code does what the threat model says), **Holds, corrected** (the code
is sound and the threat model's text was wrong; the correction is in the threat model now),
**Fixed** (a finding fixed in this review; §5 has its rating), **Accepted** (a residual risk,
§6).
Tests marked *(new)* were added by this review.

### Spoofing

| ID | Mitigation (code) | Evidence | Verdict |
|---|---|---|---|
| S1 | Per-IP bucket before any hashing `internal/auth/login.go:77`; names over 64 characters fail next, before any lookup or lockout key, after a dummy-hash check `internal/auth/login.go:83`; defaults 5/min, burst 10 `internal/auth/service.go:69`; lockout 10 failures `internal/auth/service.go:60`; hashing bounded `internal/auth/password.go:146`; every attempt whose password check finishes (one hash through the two-slot limiter) is counted and audited one row each, even if the client has gone since, with the name cut to 64 characters `internal/auth/login.go:161`, `internal/web/h_auth.go:92`, `internal/web/h_auth.go:103`; a request that ends before its check finishes is a busy refusal for every name alike, and the hash result is dropped (F11) `internal/auth/password.go:173`, `internal/auth/login.go:187`; attempts refused before any check are counted and audited as `auth.login_throttled` once per reason and refill period `internal/auth/throttle.go:46`, `internal/web/h_auth.go:144`: the per-IP limit per client `internal/auth/throttle.go:115`, and a request that ended waiting for a hashing slot or an attempt on a locked account (at login or the second factor) for the whole process `internal/auth/service.go:175`, `internal/auth/service.go:184` | `TestLoginRateLimitedBeforeHashing`, `TestLoginLockoutEscalation`, `TestLoginLockoutUnknownUserLooksTheSame`, `TestLoginSuccessAndGenericFailures`, `TestTOTPFailuresLockAccount`, `TestOversizedLoginIsThrottledAndAudited` *(new)*, `TestLoginThrottleReportedOncePerWindow` *(new)*, `TestLoginBusyReportedOncePerWindow` *(new)*, `TestLockedRefusalsReportedOncePerWindow` *(new)*, `TestBusyLoginsAuditedOncePerWindow` *(new)*, `TestRequestEndingDuringHashIsBusy` *(new)*, `TestRecoveryCodeEndingDuringHashIsBusy` *(new)*, `TestFailureAfterRequestEndsUsesThePolicyInForce` *(new)*, `TestLoginEndingDuringHashIsBusy` *(new)*, `TestLoginRowSurvivesAnEndedRequest` *(new)*, `TestLoginAndSecondFactorLockoutsAreAudited` *(new)*, `TestLoginRejectsOverLongUsername` *(new)*, `TestLoginUsernameIsBounded` *(new)*, `TestUsernameLength` *(new)* | Fixed (F5, F7, F11) |
| S2 | `__Host-` cookie `internal/auth/session.go:20`, attributes `internal/auth/session.go:224`; IDs stored as SHA-256 `internal/auth/session.go:39`; rotation after 2FA `internal/auth/mfa.go:124`; pre-login session deleted `internal/auth/login.go:138`; role change ends all sessions `internal/auth/users.go:110` | `TestCookies`, `TestSessionTimeouts`, `TestSessionValidation` (includes the role change), `TestLoginRehashAndPreviousSession`, `TestEndSessions` | Holds, corrected (a role change ends the user's sessions; it does not rotate the ID) |
| S3 | Token only while no users exist `internal/auth/setup.go:22`; constant-time compare `internal/auth/setup.go:46`; single use, one transaction `internal/auth/setup.go:83` | `TestFirstRunSetup`, `TestSetupTokens` | Holds |
| S4 | `X-Forwarded-For` only from trusted peers, right-most untrusted hop `internal/web/middleware.go:69` | `TestClientIPFromTrustedProxies` *(new)*, `TestAccessLogHasClientIP` | Holds |
| S5 | Mode 0660 `internal/executor/server.go:70`; `SO_PEERCRED` `internal/executor/server.go:119`; uid check `internal/executor/server.go:138`; socket volume shared by the two services only `docker-compose.yml:34` | `TestListenSocketMode` *(new)*, `TestServeConnOverUnixSocket` (peer refused), `TestSocketRoundTrip` (integration) | Holds, corrected (uid 0 is also admitted, for the local CLI) |
| S6 | Self-signed certificate `internal/web/tlsboot.go:30`; fingerprint logged `cmd/rulewarden/main.go:292` and shown on the setup page | `TestLoadOrCreateCert` *(new)* | Accepted (as in the threat model) |

### Tampering

| ID | Mitigation (code) | Evidence | Verdict |
|---|---|---|---|
| T1 | Comment allowlist `internal/rules/values.go:839`; log prefix `internal/rules/values.go:819`; the executor re-validates `internal/executor/engine.go:207`; fixed argv, payload on stdin `internal/executor/runner.go:51`, `internal/executor/runner.go:74` | `TestValidateRuleRejects`, `TestValidateFreeTextRejectsEscapedCharacters`, `TestRenderQuoting`, `FuzzParse`, `FuzzRenderRoundTrip`, `FuzzRenderSafety` (CI 60 s, nightly 10 min) | Holds, corrected (comments also allow `(` and `)`, and the limit is 255 characters) |
| T2 | 1 MiB and 20,000 lines `internal/rules/parse.go:13`; strict UTF-8 `internal/rules/parse.go:70`; imports audited `internal/web/h_transfer.go:246` | `TestParseLimits`, `TestParseDocumentErrors`, `TestImportFromAnotherHost`, `TestImportUnlockedOwner`, `TestImportPreviewAddApply`, `FuzzParse` | Holds |
| T2b | Typed values `internal/web/tpl.go:61`; text quoted as one argument `internal/web/tpl.go:162`; every filled rule re-parsed and validated `internal/web/tpl.go:200` | `TestParamValues`, `TestRenderTemplate`, `TestTemplateCheck`, `TestApplyTemplateRefuses`, `TestUserTemplates` | Holds |
| T3 | Per-chain payload with `--noflush` `internal/rules/restore.go:142`; three-way rollback merge `internal/diff/merge.go:25` | `TestBuildRestore`, `TestApplyChangeSetPreservedRules`, `TestRollbackMergeKeepsDockerChanges`, `TestFreshnessConflict` and `assertUntouched` in the integration tests, `FuzzMergeRollback` | Holds |
| T3b | Owners re-derived by the executor `internal/executor/protect.go:14`, enforced `internal/executor/engine.go:226`; unlock needs admin and step-up `internal/web/h_admin.go:416`; tool rules never persisted `internal/persist/persist.go:28` | `TestProtectionPolicy` (integration), `TestApplyFailures` (deny), `TestToolOwnedNeedsUnlockAndAck`, `TestPersistableDropsToolStateAndHoistsHook` | Accepted (as in the threat model) |
| T3c | `repair-hooks` decided by the executor `internal/executor/repair.go:27`; payload holds only hook moves `internal/rules/restore.go:287`, checked `internal/rules/restore.go:103` | `TestRepairOnlyRequested`, `TestRepairWrong`, `TestRepairPending`, `TestRepairReadOnly`, `TestRepairJournalBeforeKernel`, `TestCheckRepairPayload`, `TestPayloadRefusesNonHook`, `TestScanDoesNotReinsertMissingHook` | Holds |
| T4 | Hash-chain verify `internal/audit/log.go:135`; offline verify `internal/audit/verifycopy.go:30`; syslog forwarder `internal/web/forward.go:108` | `TestVerifyDetectsTampering`, `TestVerifyDetectsRechainedRow`, `TestVerifyCopy`, `TestVerifyAuditCmd`, `TestForwardOutage`, `TestForwardSwitch` | Accepted (as in the threat model) |
| T5 | Header hash check `internal/persist/persist.go:195`, run on every status `internal/executor/persist.go:58`; `persist` records live state only when it matches the reviewed hash `internal/executor/persist.go:95` | `TestFileAndCheck`, `TestPersistOp`, `TestBootFileBannerAndRewrite`, `TestAdoptPersistsOrRefuses` | Holds |
| T6 | `http.CrossOriginProtection` `internal/web/server.go:133`; `SameSite=Strict` `internal/auth/session.go:224` | `TestRolesAndCSRF`, `TestSecurityHeadersOnErrorPaths` (cross-site POST) | Holds, corrected (web has no JSON request endpoints, so the JSON content-type rule has nothing to apply to) |
| T7 | CSP `internal/web/middleware.go:25`; htmx config `internal/web/templates/layout.html:6`; `html/template` | `TestSecurityHeadersOnEveryRoute`, `TestSecurityHeadersOnErrorPaths`, `TestUntrustedTextIsEscaped` *(new)* | Holds |
| T8 | Pins enforced by `scripts/workflow-policy.sh`; govulncheck `.github/workflows/ci.yml:37`; Dependabot `.github/dependabot.yml:3`; CodeQL `.github/workflows/codeql.yml:29`; Trivy (§4); vendored JS checksums `internal/web/vendor.sha256:1` | `workflow-policy_test.sh`, actionlint, the `images` and `dependency-review` jobs, `TestVendoredJSChecksums` *(new)* | Fixed (F4) and corrected (Trivy fails on HIGH too; see §4 for Dependabot alerts) |

### Repudiation

| ID | Mitigation (code) | Evidence | Verdict |
|---|---|---|---|
| R1 | Every request event carries user, IP and session `internal/web/server.go:371`; apply events `internal/web/h_draft.go:342`; rollback events `internal/web/h_draft.go:510` | `TestOnlyRequesterOrAdminConfirms` *(new)*, `TestManualRollbackIsAuditedWithSession` *(new)*, `TestAuditRowsSurviveAnEndedRequest` *(new)*, `TestImportPreviewAddApply`, `TestUserTemplates`, `TestAuditExportAudited`, `TestReauthLockoutIsAudited`, `TestRepairAuditedAfterCancel` | Fixed (F3) and corrected (apply events name the version; the full diff is stored with that version) |
| R2 | Per-user 2FA requirement and "admins require 2FA" `internal/auth/session.go:77` | `TestStateAdminsRequire2FA`, `TestAdminsRequire2FA` | Holds (process-dependent) |

### Information disclosure

| ID | Mitigation (code) | Evidence | Verdict |
|---|---|---|---|
| I1 | No anonymous route; viewer exports `internal/web/server.go:250`; audit export admin only `internal/web/server.go:273` | `TestEveryRouteHasExpectedAccess`, `TestRolesDeniedBelowMinimum`, `TestExports` | Accepted (as in the threat model) |
| I2 | Audit details redacted `internal/audit/canonical.go:74`; key from a file `internal/auth/secretbox.go:17`; only the setup token is logged, on purpose `cmd/rulewarden/main.go:307` | `TestSecretsAreRedacted`, `TestLoadSecretKey`, Trivy secret scans, GitHub secret scanning and push protection (§4) | Holds, corrected (there is no slog-level redaction) |
| I3 | AES-256-GCM `internal/auth/secretbox.go:30`; recovery codes Argon2id-hashed | `TestSecretBox`, `TestRecoveryCodes`, `TestCorruptTOTPSecret` | Holds |
| I4 | Web on host networking, no capabilities, nonroot, read-only `docker-compose.yml:47` | `scripts/e2e-inspect.sh` in the `e2e` job | Accepted (as in the threat model) |
| I5 | Generic error page `internal/web/server.go:462`; panic recovery `internal/web/middleware.go:161` | `TestSecurityHeadersOnErrorPaths` (the panic body is only the reference) | Holds |

### Denial of service

| ID | Mitigation (code) | Evidence | Verdict |
|---|---|---|---|
| D1 | Lockout analysis `internal/lockout/probes.go:48`; typed phrase `internal/web/h_draft.go:295`; rollback payload `--test` before apply `internal/executor/engine.go:252`; timer `internal/executor/engine.go:298`; scans don't re-insert a missing hook `internal/web/hookrepair.go:208` | `TestAnalyzeLockout`, `TestRiskyApplyNeedsPhrase`, `TestTimerFiresWithFakeClock`, `TestTimeoutRollsBack`, `TestShutdownRollsBack`, `TestRestartRollsBack`, `TestScanDoesNotReinsertMissingHook` | Holds |
| D2 | Two hashes at a time on every path `internal/auth/limiter.go:25`. Before hashing: login spends a per-IP token `internal/auth/login.go:77`; setup checks the setup token, and exists only while there are no users `internal/auth/setup.go:72`; step-up `internal/auth/mfa.go:315`, password change `internal/auth/users.go:59` and the second factor `internal/auth/mfa.go:96` need a session that passed the password and stop at an account lockout, which their failures count towards. Audit rows: at sign-in, each `auth.login_failed` row for a wrong name or password stands for one finished hash through the limiter, so Argon2id throughput bounds them; at the second step each wrong code counts towards the lockout, which ends the pending session; refusals that finish no check (per-IP limit, busy, locked account) are counted per window (F7, F11). Body limit `internal/web/middleware.go:183`; header limit `cmd/rulewarden/main.go:333`; usernames at most 64 characters `internal/store/users.go:94`; request path and method cut in logs `internal/web/middleware.go:153` | `TestLimiterBoundsConcurrentHashes`, `TestLoginRateLimitedBeforeHashing`, `TestSetupChecksTokenBeforeHashing` *(new)*, `TestLoginBusyReportedOncePerWindow` *(new)*, `TestBusyLoginsAuditedOncePerWindow` *(new)*, `TestRequestEndingDuringHashIsBusy` *(new)*, `TestReauthLockoutIsAudited`, `TestTOTPFailuresLockAccount`, `TestOversizedLoginIsThrottledAndAudited` *(new)*, `TestLoginUsernameIsBounded` *(new)*, `TestAccessLogBoundsRequestFields` *(new)* | Fixed (F5, F6, F7, F8, F11) and corrected (the per-IP limit guards login only; the other paths are bounded as listed) |
| D3 | Bounded settings `internal/auth/security.go:50` | `TestSecurityValidate`, `TestUnlockWithoutStepUp`, `TestRecoverUnlock`, `TestPhantomLockouts` | Holds |
| D3b | `recover` `internal/recovery/recovery.go:38` | `TestNoGrantSubcommands`, `TestRecoverResetPassword`, `TestRecoverReset2FA` | Accepted (as in the threat model) |
| D4 | One pending apply `internal/executor/engine.go:181`; confirm by requester or admin `internal/web/h_draft.go:459`; any operator may roll back | `TestSinglePendingAndPolicy` (integration), `TestTimeoutRollsBack`, `TestOnlyRequesterOrAdminConfirms` *(new)* | Holds, corrected (any operator can roll back, not only an admin) |
| D5 | Start-up recovery `internal/executor/engine.go:99`; journal first `internal/executor/journal.go:46`; `restart: unless-stopped` `docker-compose.yml:24` | `TestRestartRollsBack`, `TestRecoverWithoutAfterText`, `TestJournalAndIDs`, `TestRecoverInterruptedRepair` | Holds |
| D6 | Backoff window `internal/web/hookrepair.go:26` | `TestScanBackoff`, `TestRepairBackoff`, `TestScanFailedCountsTowardBackoff`, `TestRepairNowClearsBackoff` | Holds |
| D7 | Docker impact in the lockout report `internal/lockout/probes.go:48`; rollback merge `internal/diff/merge.go:25` | `TestDockerImpact`, `TestPublishedPortsAndBridges`, `TestRollbackMergeKeepsDockerChanges` | Holds |
| D8 | Snapshot taken immediately before apply `internal/executor/engine.go:201`; base-hash check `internal/executor/engine.go:207` | `TestFreshnessConflict` (integration), `TestApplyChangeSetIssues` | Holds |

### Elevation of privilege

| ID | Mitigation (code) | Evidence | Verdict |
|---|---|---|---|
| E1 | Route table `internal/web/server.go:193`; `minRole` `internal/web/server.go:149`; role re-read on every request `internal/web/server.go:348` | `TestEveryRouteHasExpectedAccess`, `TestRolesDeniedBelowMinimum`, `TestRolesServedAtOrAboveMinimum` *(§6.1)*, `TestRolesAndCSRF`, `TestOnlyRequesterOrAdminConfirms` *(new)* | Holds |
| E2 | Structured ops only `internal/executor/server.go:158`; timer bounds `internal/executor/server.go:201`; apply checks `internal/executor/engine.go:174`; start-up timer window `cmd/rulewarden-executor/main.go:51`, checked only after start-up recovery `cmd/rulewarden-executor/main.go:81`, `cmd/rulewarden-executor/main.go:263`; `rollback_seconds` bounded before conversion `internal/executor/server.go:201`; trailing data refused `internal/executor/server.go:158` | Task 3 tests (§3), `TestProtectionPolicy`, `TestTimerBounds` *(new)*, `TestTimerConfigNeverBlocksRecovery` *(new)*, `TestSettingsConfigNeverBlocksRecovery` *(§6.1)* | Accepted (as in the threat model), fixed (F1, F9, F10) and corrected (there is no apply rate limit; ADR-0002 has an as-built note) |
| E2b | Web-side gate `internal/web/coexist.go:101` | `TestApplyBlockedUntilAck`, `TestAckRequiresAdmin`, `TestAckNeedsStepUp` | Accepted (as in the threat model) |
| E3 | `cap_drop: [ALL]`, `NET_ADMIN` only, `no-new-privileges`, read-only root `docker-compose.yml:19` | `scripts/e2e-inspect.sh` in the `e2e` and `upgrade-restore` jobs; Trivy in the CI `images` job and in `images.yml` (release and pull requests) | Holds |
| E4 | Step-up check `internal/web/h_admin.go:45`; 10-minute window `internal/auth/mfa.go:14` | `TestStepUpRequired`, `TestUnlockWithoutStepUp`, `TestSecurityNeedsStepUp`, `TestAckNeedsStepUp`, `TestHookRepairSettingStepUp`, `TestEnrollStepUp` | Holds, corrected (the hook-repair setting and the ufw/firewalld acknowledgement also need step-up) |

### Inputs collected during the earlier tasks

| Input | Verdict |
|---|---|
| `POST /login` with a body over 1 MiB | Holds. The form parse fails, so the attempt runs with an empty username. It costs a token from the per-IP bucket, runs the dummy hash, is audited as `auth.login_failed` with the client IP and no target, and charges no real account. Once the bucket is empty, the refusals are audited as one `auth.login_throttled` event per refill period with a count (F7). Ten failures lock the empty name like any unknown name; those refusals are counted the same way. `TestOversizedLoginIsThrottledAndAudited` proves all three. A typed name over 64 characters is refused the same way and audited cut to 64 characters (F5). |
| `POST /drift/hooks/repair` is operator-level | Policy. ADR-0005 §5 gives operators the Repair now button. It only puts a rulewarden hook back where the last confirmed version had it. Turning automatic repair on or off stays admin-only with step-up. |
| Viewer exports of full rulesets | Policy, under I1. |
| Static 404s carry no `Cache-Control` | Accepted (§6). |
| `rollback_seconds` bounded before conversion; trailing data after the JSON request refused | Fixed (F9, F10, both Low). Listed in §5. |
| Workflow policy limits | Accepted (§6). |
| Local test runs have no `-race` | Accepted (§6). CI's `test` job runs `go test -race`. |
| Web `restore` and a running web container; fail-open on an executor error reply | The fail-open is fixed (F2). The web-container case is accepted (§6). |
| Coverage gate includes `internal/archive` and `internal/backup` | Holds. `.github/workflows/ci.yml:55`. |
| Secret scans | Pass. The scans (§4) first passed on `main` on 2026-12-11 for both images; the threat-model §5 box is ticked. |

### Unauthenticated inputs

Every value an unauthenticated client controls was traced to the audit log, the logs and the
in-memory maps. Each one is bounded:

| Input | Where it goes | Bound |
|---|---|---|
| Login and setup username | Lookup, phantom-lockout key, audit, page | 64 characters (F5): `internal/auth/login.go:83`, `internal/store/users.go:94` |
| Login password | Argon2id | Over 1,024 bytes it is checked as empty against the dummy hash `internal/auth/login.go:15` |
| Setup password | Password policy, then Argon2id only after a valid token (F8) | 12–256 characters `internal/auth/policy.go:25` |
| Setup token | SHA-256, constant-time compare, before any hashing (F8) | Never stored or logged in clear `internal/auth/setup.go:46` |
| 2FA code and kind | Compared only (the session already passed the password) | Not stored or logged |
| `X-Forwarded-For` | Client address for limits, logs and audit | Parsed to an IP address `internal/web/middleware.go:84` |
| Client address | Per-IP bucket key; audit | At most 10,000 buckets (and phantom-lockout entries) `internal/auth/throttle.go:15`; a per-IP refusal costs one `auth.login_throttled` event per client per refill period (F7) `internal/auth/throttle.go:115`. A source with more addresses than the map holds meets fresh buckets, so it is bounded by what each attempt does instead: a password check costs a hash through the two-slot limiter, and busy and locked-account refusals share one process-wide count per reason `internal/auth/service.go:168` |
| `User-Agent` | Session row, after a successful sign-in only | Cut to 256 bytes `internal/auth/session.go:100` |
| Session cookie | SHA-256 lookup | Never stored or logged |
| Flash cookie | Shown escaped on the next page | Not stored or logged `internal/web/helpers.go:41` |
| Request path and method | Access and internal-error logs | 512 and 32 bytes (F6) `internal/web/middleware.go:153` |
| Request body and headers | Everything above | 1 MiB body `internal/web/middleware.go:183`; 64 KiB headers `cmd/rulewarden/main.go:333` |

## 3. Socket attack pass (web → executor)

Task 3 of this review covered the socket. Its tests are in
`internal/executor/server_test.go`:

- `TestDecodeRequest`: malformed, oversized, unknown-field and trailing-data requests.
- `TestDispatchRejectsHostileRequests`: wrong protocol version, an unknown op, a missing
  change set, out-of-range, negative, overflowing and wrapping `rollback_seconds`, confirm
  and rollback of an apply that is not pending, a Docker chain without the owner
  acknowledgement, and an acknowledged one while `RULEWARDEN_FOREIGN_EDITS=deny`.
  `TestApplyRequestChecks` and `TestRepairBadRequest` cover bad apply IDs, families and hook
  names at the engine.
- `TestExportStateIgnoresRequestFields`: `export-state` is read-only whatever the request
  carries.
- `TestServeConnOverUnixSocket`: a real socket, including a refused peer uid.
- `FuzzDecodeRequest`: in the CI `fuzz` job (60 s) and in `fuzz-nightly.yml` (10 min).
- `TestListenSocketMode` *(new)*: the socket's mode and group.

The owner acknowledgement and `RULEWARDEN_FOREIGN_EDITS` are also covered by
`TestApplyFailures` (deny) and `TestProtectionPolicy` (integration, both settings).

**Findings.** `rollback_seconds` could wrap into the allowed range when converted to a
duration (F9, fixed: `internal/executor/server.go:201`). Data after the JSON request is now
refused (F10, fixed: `internal/executor/server.go:158`). Both are Low: a peer
that can reach the socket can already ask for any value in the allowed range. This review
found one more Low item on the executor side: the timer window itself came from unbounded
environment variables (F1).

## 4. Workflow and settings pass

**Workflows (Task 4).**

- `scripts/workflow-policy.sh` (with `scripts/workflow-policy_test.sh` and its fixtures) runs
  in the CI `lint` job. It fails on `pull_request_target`, on an action not pinned to a
  40-character SHA, on a `docker://` or `image:` reference without a digest, and on a workflow
  without a top-level `permissions:` key. It passes at this commit.
- actionlint runs in the `lint` job, from an image pinned by digest.
- No workflow uses `pull_request_target`. CI and CodeQL run on `pull_request` and on pushes to
  `main`.
- Script injection: the only `${{ }}` expression inside a `run:` block is the static fuzz
  matrix in `.github/workflows/fuzz-nightly.yml:36`. Every other value reaches a shell through
  `env:`.
- Secret reach: in `.github/workflows/release.yml` only the `push` job names the
  `dockerhub` environment (`.github/workflows/release.yml:153`). The build, the scans and the
  smoke runs happen before it, in `.github/workflows/images.yml`, which has no secrets. The `gate` job runs first.
  It accepts a `workflow_run` only for a successful CI push run on `main` of this repository,
  or a tag push matching `vX.Y.Z` on a commit of `main` whose CI succeeded.
- Secrets in image layers: "Trivy secrets (…)" steps scan both images at every severity
  before any push. In CI they are in the `images` job (`.github/workflows/ci.yml:454`,
  `.github/workflows/ci.yml:469`), on every push and pull request. Every platform image is
  scanned in `.github/workflows/images.yml` (`.github/workflows/images.yml:154`,
  `.github/workflows/images.yml:169`, `.github/workflows/images.yml:184`,
  `.github/workflows/images.yml:199`), which the release runs before its `push` job and CI
  runs on every pull request. Until the release-hardening PR these four steps were in
  `release.yml`'s `publish` job, where they first passed on 2026-12-11.
- The CI coverage gate includes `internal/archive` and `internal/backup`
  (`.github/workflows/ci.yml:55`), and, since the follow-ups in §6, `internal/executor` in
  unit tests as well as in the integration run.

**Live repository settings.** Read on 2026-12-11 with `gh api` GET requests. Nothing was
changed.

| Setting | Value |
|---|---|
| Ruleset "Branch integrity" | Active on the default branch. Blocks deletion and force pushes. Requires 12 status checks: `lint`, `test`, `fuzz`, `integration`, `images`, `e2e`, `dependency-review`, `analyze (go)`, `analyze (actions)`, `analyze (javascript-typescript)`, `CodeQL`, `upgrade-restore`. Not strict (branches need not be up to date). No bypass actors. No pull-request review rule. |
| Ruleset "Release tags" | Active on `refs/tags/v*`. Restricts creation, update and deletion. Bypass: the repository admin role, always. |
| Environment `dockerhub` | Custom deployment policies: branch `main` and tag `v*`. Holds the secrets `DOCKERHUB_TOKEN` and `DOCKERHUB_USERNAME`. |
| Repository Actions secrets | None (no `DOCKERHUB_*` at repository level). |
| Default `GITHUB_TOKEN` permissions | `read`; Actions cannot approve pull requests. |
| Allowed actions | All actions allowed; the "require SHA pinning" setting is off. The policy script enforces SHA pins in the repository. |
| Approval of fork workflow runs | Required for first-time contributors. |
| Secret scanning | Enabled. Push protection: enabled. Non-provider patterns and validity checks: disabled. Open alerts: 0. |
| Dependabot alerts | Disabled (the API answers "Dependabot alerts are disabled for this repository"). Dependabot security updates: disabled. Dependabot version updates run from `.github/dependabot.yml` (gomod, github-actions, docker, npm for `e2e/`). |
| Open code-scanning alerts | 7, all from CodeQL on `main`. Six are `go/log-injection` (in the web access log, the internal-error log and the hook-repair logs). One is `actions/untrusted-checkout/medium` on the `publish` job's checkout. Triage in §6. |

**Judgement.** The workflow design keeps the Docker Hub credentials away from pull requests.
Two settings are weaker than the rest of the setup: Dependabot alerts are off, and SHA pinning
is enforced only by the repository's own script. Both are the maintainer's call; this review
does not change settings (§6).

## 5. Fixed in this review

Each fix is its own commit on the review PR, named here by its subject, with a test that
failed first. Two Medium and nine Low; none was High or Critical.

- **F1** (Low) `fix(executor): limit the rollback timer window to 15-600 s at start-up`. The
  executor refuses to start unless `RULEWARDEN_MIN_TIMER` and `RULEWARDEN_MAX_TIMER` lie
  within 15–600 s and min ≤ max (`cmd/rulewarden-executor/main.go:51`, `TestTimerBounds`).
  A follow-up commit, `fix(executor): run start-up recovery before refusing a bad timer
  window`, corrects the first version of this fix before any release: `rollback-pending`
  ignores the timer variables, and `serve` rolls back a pending apply with the default window
  before it refuses to start (`cmd/rulewarden-executor/main.go:81`,
  `TestTimerConfigNeverBlocksRecovery`). It is part of F1, not a finding against `main`.
- **F2** (Low) `fix(backup): treat an executor error reply as a running executor`. The web
  restore now refuses when the executor answers with an error, such as "peer not allowed"
  (`internal/backup/restore.go:35`, `TestRestoreWebRefusesWhenExecutorRepliesWithError`).
- **F3** (Low) `fix(web): audit a manual rollback with the acting session`.
  `apply.rolled_back` from Roll back now carries the session reference
  (`internal/web/h_draft.go:510`, `TestManualRollbackIsAuditedWithSession`).
- **F4** (Low) `fix(web): record and check the vendored JS checksums`.
  `internal/web/vendor.sha256` records the SHA-256 of the vendored htmx and SortableJS files.
  They match the npm releases htmx.org 2.0.11 and sortablejs 1.15.7.
  `TestVendoredJSChecksums` fails on any mismatch or unrecorded file.
- **F5** (Medium) `fix(auth): bound the username length at login`. Usernames are at most 64
  characters, the forms' `maxlength`: the store refuses longer ones at creation and setup
  (`internal/store/users.go:94`), login fails a longer name after the per-IP bucket and a
  dummy-hash check, before any lookup or lockout key (`internal/auth/login.go:83`), and the login page and audit
  events carry at most 64 characters of what was typed (`internal/auth/login.go:22`). Tests:
  `TestLoginRejectsOverLongUsername`, `TestUsernameLength`, `TestLoginUsernameIsBounded`.
  `fix(web): name only the length rule in the username error` makes the setup and user-creation
  messages say what is checked (1–64 characters); no character rule was added.
- **F6** (Low) `fix(web): bound the request path and method in logs`. The access log and the
  internal-error log keep at most 512 bytes of the path and 32 of the method
  (`internal/web/middleware.go:153`, `TestAccessLogBoundsRequestFields`).
- **F7** (Medium) `fix(web): audit a throttled source once per window`. Every login the
  per-IP limit refused wrote its own `auth.login_failed` row, so an unauthenticated client could
  grow the audit table by one row per request. Now the limiter reports a client the first time
  its bucket runs dry and then at most once per refill period (burst/rate, 2 minutes with the
  defaults) while it stays refused (`internal/auth/throttle.go:115`), and web audits that as
  `auth.login_throttled` with a reason and the number of refused attempts
  (`internal/web/h_auth.go:144`). A follow-up commit before any release, `fix(web): report busy
  login refusals once per window`, closes the remaining per-request paths. The per-IP map has a
  cap, and a source with more addresses than the cap meets fresh buckets. So refusals that do
  no password check are now also counted for the whole process, one report per reason and
  window: a request that ended while waiting for a hashing slot (`busy`), and an attempt on a
  locked or simulated-locked account at login or at the second factor (`locked`)
  (`internal/auth/service.go:175`, `internal/auth/service.go:184`). A name over 64 characters
  is checked against the dummy hash (`internal/auth/login.go:83`). Every sign-in
  `auth.login_failed` row for a wrong name or password therefore stands for one finished hash
  through the two-slot limiter, and Argon2id throughput bounds those rows. A pending count is
  reported by the next refusal of the same kind (for the per-IP limit, from the same client)
  after its window ends; if those refusals stop, or the client's bucket is evicted, it stays
  unreported. Tests: `TestLoginThrottleReportedOncePerWindow`,
  `TestLoginBusyReportedOncePerWindow`, `TestLockedRefusalsReportedOncePerWindow`,
  `TestOversizedLoginIsThrottledAndAudited`, `TestBusyLoginsAuditedOncePerWindow`.
- **F8** (Low) `fix(auth): check the setup token before hashing the password`. Setup hashed
  the password with Argon2id before it looked at the token, on a page that has no per-IP
  limit. The token is now checked first, in constant time (`internal/auth/setup.go:72`,
  `TestSetupChecksTokenBeforeHashing`).
- **F9** (Low) `fix(executor): bound rollback_seconds before converting it`. The executor
  checks `rollback_seconds` against the timer window in whole seconds before converting it to
  a duration (`internal/executor/server.go:201`, `TestDispatchRejectsHostileRequests`).
- **F10** (Low) `test(executor): socket request decoding, hostile dispatch and export-state
  table tests, fuzz target`. The executor refuses data after the first JSON value of a
  request (`internal/executor/server.go:158`, `TestDecodeRequest`).
- **F11** (Low) `fix(auth): treat a request that ends during hashing as busy`. This was already
  on `main`. A sign-in request that ended while its password was being hashed still had its
  result used. The store writes after it then failed, so for a known name the attempt was
  neither counted towards the lockout nor audited, and it answered with an internal error,
  while an unknown name answered as a wrong password. Now a hash that does not finish before
  the request ends returns no result (`internal/auth/password.go:173`), and an ended request
  never takes a free slot (`internal/auth/limiter.go:26`). The sign-in steps answer any error
  caused by the request ending as a counted busy refusal, the same for every name
  (`internal/auth/login.go:187`). A check that did finish is counted towards the lockout, and
  its row written, even if the client has gone since (`internal/auth/login.go:161`). Step-up
  and password change drop the result the same way and count nothing. Two follow-up commits
  close the rest of this class. `fix(auth): read the lockout policy past an ended request for
  unknown names too` makes an unknown name lock under the configured policy, exactly like a
  real account (`internal/auth/login.go:161`). `fix(web): write audit rows even when the
  request has ended` makes every audit write outlive the request, so a sign-in that issued a
  session, a recovery-code use or a counted step-up failure keeps its row
  (`internal/web/server.go:382`). Tests: `TestRequestEndingDuringHashIsBusy`,
  `TestRecoveryCodeEndingDuringHashIsBusy`, `TestFailureAfterRequestEndsUsesThePolicyInForce`,
  `TestLoginEndingDuringHashIsBusy`, `TestAuditRowsSurviveAnEndedRequest`,
  `TestLoginRowSurvivesAnEndedRequest`. `TestLoginAndSecondFactorLockoutsAreAudited` checks
  that sign-in and second-factor lockouts still write `auth.locked`.

## 6. Accepted risks

None of these hands an unauthenticated client a working attack. Each needs host access, a
compromised web service or account, a change merged by the maintainer, or (S6) a position on
the network path before a trusted certificate is installed. The others are gaps in test or
tooling coverage with nothing to exploit: the plain-HTTP 400, static 404s, `-race` and the
CodeQL false positives.

Carried over from the threat model, unchanged:

- **I4.** Web on host networking can reach the host's loopback services. Web has no
  capabilities, and bridge mode is documented (ADR-0002).
- **E2.** A compromised web service can apply any valid rule to any chain the executor allows.
  Every apply is still timer-protected and logged by the executor.
- **T3b.** An unlocked tool owner's chains can be changed, by design.
- **T4.** Someone with write access to the volume can rewrite the whole audit chain. Syslog
  copies that have left the host are the detection.
- **D3b.** Anyone with host access can reset an admin's password with `rulewarden recover`.
  The audit trail and syslog are the detection.
- **S6.** The first connection to a self-signed certificate can be intercepted until a
  trusted certificate is installed.

New in this review:

- **The TLS server's own plain-HTTP rejection** is not covered by the headers test. Go's TLS
  server answers a plain-HTTP request itself with a bare 400, before the handler chain runs.
  The response has no body worth protecting.
- **Static 404s have no `Cache-Control`.** `http.FileServer` drops headers on its error path.
  The other security headers are present (`TestSecurityHeadersOnErrorPaths`).
- **No apply rate limit in the executor.** The threat model (E2) and ADR-0002 named one; the
  code has none. One pending apply at a time and the mandatory timer bound what a peer can do.
  A rate limit would not bound E2: a compromised web can apply and confirm any valid rule.
  The threat model now says what the code does, and ADR-0002 has an as-built note.
- **Web `restore` does not detect a running web container.** It refuses unless the executor
  is clearly stopped (F2, and the follow-up in §6.1). The runbook says to stop the stack
  first, and restore needs host access, which is the trust boundary. A lock file taken by
  `serve` would close the gap; it is left as later hardening.
- **Detached audit writes have no time limit.** `auditEvent` writes with
  `context.WithoutCancel` and no deadline (`internal/web/server.go:387`). A deadline would
  bound how long a handler goroutine waits for the single writer connection on a stalled
  disk, but each expiry would drop the audit row of an action that has already happened, and
  only a log line would remain. A stalled writer blocks every other store write as well, so
  a deadline would not bring the service back; it would only turn a wait into a lost record.
  The waiting is bounded in practice: every detached write follows work the request already
  did through the same store, sign-in rows are bounded by the two-slot hashing limiter (F7),
  SQLite lock waits stop at the 5-second `busy_timeout` (`internal/store/store.go:75`), and
  shutdown stops waiting after its own timeout. Decision: keep the row; no deadline.
- **Workflow policy limits.** The policy script is line-based: flow-style steps
  (`- { uses: … }`) and `uses :` are not detected, `@${{ … }}` digest expressions are accepted,
  and `docker run` lines are not checked. actionlint and review cover the rest.
- **No `-race` locally.** The dev image builds with `CGO_ENABLED=0`. CI's `test` job runs the
  race detector.
- **CodeQL `go/log-injection` (6 alerts).** Both services log through `slog`'s JSON handler
  (`cmd/rulewarden/main.go:255`), which escapes control characters, so a request value cannot
  start a new log line. These are false positives in production.
- **CodeQL `actions/untrusted-checkout/medium`.** The release's `push` job (formerly
  `publish`) checks out the commit chosen by the `gate` job. The gate accepts only a
  successful CI push run on `main` of this repository, or a `vX.Y.Z` tag on a commit of `main`
  whose CI succeeded. Pull-request code never reaches that job. The release-hardening PR adds
  a second alert of this kind on the checkout in `.github/workflows/images.yml:60`: on a pull
  request, CI passes it the run's own commit, the same one a plain checkout would use, in a
  job with `contents: read` and no secrets. Its cache entries are scoped to the pull request,
  so release builds can't restore them.
- **Repository settings.** Dependabot alerts are off and the "require SHA pinning" Actions
  setting is off. govulncheck, dependency review and the policy script cover these in CI.
  Turning the settings on is the maintainer's decision.

### 6.1 Follow-ups closed after the review

The review deferred these as non-blocking. Each is its own commit on the follow-up PR, named
here by its subject, with a test.

- `fix(executor): run start-up recovery before refusing bad host settings`. A bad
  `RULEWARDEN_FOREIGN_EDITS`, `RULEWARDEN_PERSIST` or `RULEWARDEN_EXTRA_TOOL_PREFIXES` no
  longer stops recovery, as F1's follow-up already did for the timer window.
  `rollback-pending` ignores the first two; `serve` rolls back a pending apply with safe
  defaults (deny, none) and then refuses, naming each bad variable. Without valid extra
  prefixes the executor cannot tell tool-owned chains apart, so both commands skip only the
  start-up restore of missing chains (`cmd/rulewarden-executor/main.go:123`,
  `TestSettingsConfigNeverBlocksRecovery`).
- `fix(backup): refuse a web restore unless the executor is clearly stopped`. Only a missing
  socket or a refused connection counts as stopped. A permission error, a timeout, a
  malformed reply or any other error now refuses, with the cause in the message
  (`internal/backup/restore.go:35`, `TestRestoreWebFailsClosedUnlessExecutorIsClearlyDown`).
- `test(web): check that viewers and operators are served on their routes`.
  `TestRolesServedAtOrAboveMinimum` complements `TestRolesDeniedBelowMinimum`: a viewer and
  an operator get the expected page, redirect or validation error on every role-guarded route
  at or below their role, so a guard that is too strict fails as well as one that is too loose.
- `test(web): end the sign-in request from a wrapper around the audit append`.
  `TestLoginRowSurvivesAnEndedRequest` no longer counts `Header()` calls. It ends the request
  from a wrapper around the audit append (`internal/web/server.go:76`), so it fails exactly
  when the write is not detached from the request.
- `test(executor): add internal/executor to the unit-test coverage gate`.
  `TestClientServerRoundTrip` drives every client call through `Listen` and `Serve` on a real
  socket and ends with `Shutdown` rolling back a pending apply. Unit-test coverage of the
  package is 84.0%, gated at 80% by `make cover` and the CI `test` job.
- A time limit on detached audit writes was weighed and not added: see "Detached audit
  writes have no time limit" above.

## 7. How to re-run

```sh
scripts/dev.sh make lint cover        # gofmt, vet, golangci-lint (gosec), unit tests, coverage gates
scripts/integration.sh                # kernel tests in the dev container's own network namespace
sh scripts/workflow-policy_test.sh && sh scripts/workflow-policy.sh
docker run --rm -v "$PWD:/repo" -w /repo rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667
(cd internal/web && sha256sum -c vendor.sha256)
```

The settings in §4 come from read-only calls such as `gh api repos/OWNER/REPO/rulesets`,
`…/environments/dockerhub/deployment-branch-policies`, `…/actions/secrets`,
`…/actions/permissions/workflow`, `…/actions/permissions/fork-pr-contributor-approval`, the
repository's `security_and_analysis` field, `…/dependabot/alerts` and
`…/code-scanning/alerts?state=open`.

Never run these checks, or any iptables command, against a live host's ruleset.
