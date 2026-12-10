# Coexistence Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Keep rulewarden's hooks first automatically (executor `repair-hooks` op triggered by the drift scan, with backoff), answer the Docker 29 restart question in CI, and make the UI explain and gate coexistence with ufw, firewalld, Docker (iptables or nftables backend) and native nftables tables.

**Architecture:** A new pure package `internal/hooks` finds broken hooks (confirmed vs live), computes each hook's effective parent (`DOCKER-USER` or FORWARD), and gives drift an "expected" confirmed state so the FORWARD fallback isn't drift. `internal/rules` renders a `-D`/`-I`-only restore payload. The executor recomputes everything from its own `last-confirmed.rules` and applies the repair without a timer, journalled. Web triggers it from `ScanDrift`, audits `hook.repaired`, keeps backoff in memory, and caches ufw/firewalld conflicts for banners and the apply gate.

**Tech Stack:** Go 1.27, `net/http`, `html/template`, SQLite via `internal/store`, GitHub Actions. No new Go dependencies.

**Spec:** `docs/superpowers/specs/2026-12-10-coexistence-design.md` (and ADR-0004, ADR-0005, ui-ux-spec §3.9 and §3.13).

## Global Constraints

- Only RFC 5737 addresses, `example.com` and users `alice`/`bob` in code, tests and docs. No host names or names of real people.
- No shell, fixed argv, payloads rendered from the typed model. A repair payload contains only `-D` and `-I <chain> 1` lines for rulewarden hook rules; no chain declaration (`:CHAIN`), no `-A`, `-F`, `-X`, `-P`, `-R`.
- A hook = a rule in a non-`RW-*` chain whose `-j` target starts with `RW-`. Only hooks at position 1 of their parent in the confirmed state are repairable.
- FORWARD hook effective parent: `DOCKER-USER` if that chain exists live, else `FORWARD`. Every other hook: its confirmed parent.
- Repair is refused while an apply is pending (`apply_pending`) and in read-only mode (`read_only`); it is **not** blocked by `RULEWARDEN_FOREIGN_EDITS=deny`.
- Repair has no rollback timer; the journal record is written before the kernel is touched and deleted after verification.
- Backoff: 3 repairs of the same hook within 10 minutes pause automatic repair of that hook; in memory only.
- `drift.hook_repair` default on; changing it needs step-up and is audited as `settings.changed`.
- `coexistence.ack`: acknowledging needs step-up, audited as `settings.changed`; an acknowledgement is dropped after the tool is absent in 3 consecutive drift scans.
- firewalld is "active" for banners and the apply gate only when the native table `inet firewalld` exists or a chain matches `^(INPUT|FORWARD|OUTPUT|PREROUTING|POSTROUTING)_(direct|ZONES|ZONES_SOURCE)$`. The classifier's broader patterns are unchanged.
- Fixed copy (verbatim):
  - ufw banner: "ufw is managing this firewall. Running `ufw reload`, `ufw enable` or `ufw disable` rewrites its chains and can conflict with rulewarden. Pick one tool for INPUT rules."
  - firewalld banner: "firewalld is managing this firewall. A firewalld reload can reset policies and flush iptables rules on some versions. Pick one tool."
  - Paused repair: "rulewarden repaired this hook 3 times in 10 minutes; something keeps moving it (often Docker restarting containers). Repair is paused for this hook."
- Kernel tests only in a network namespace (`scripts/dev.sh --priv`, CI `unshare --net`). Real Docker only in the non-blocking CI workflow on a GitHub-hosted runner.
- Pin Actions by commit SHA (reuse the SHAs in `.github/workflows/ci.yml`); verify the current Docker Engine 29 patch release before pinning it.
- Commits: Conventional Commits, repo-local identity `sil3ntcor3 <11862945+sil3ntcor3@users.noreply.github.com>`, trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Verify with `scripts/dev.sh go test ./...` and `scripts/dev.sh make lint` (0 issues). Write coverage profiles inside the repo (for example `.superpowers/cov.out`); the dev container's `/tmp` is not the host's.

## Review Focus

1. A hook with matches (`-i eth0 -j RW-INPUT`, a comment, `-m conntrack …`) is deleted and re-inserted with exactly its own spec; nothing else in the parent moves (Task 1 `TestPayloadHookWithMatches`, Task 3 integration `TestRepairHookWithMatches`).
2. Duplicate copies of our hook (Docker reinserting, or a person adding one by hand) end as exactly one copy at position 1 (Task 1 `TestCheckDuplicates`, Task 3 `TestRepairDuplicates`).
3. No confirmed state yet (fresh install) or `last-confirmed.rules` unreadable: repair declines everything quietly; web doesn't count it toward backoff (Task 3 `TestRepairNoConfirmed`, Task 4 `TestScanDeclinedNotCounted`).
4. An apply starts between web's check and the executor call: the executor refuses with `apply_pending`; web audits nothing and counts nothing (Task 4 `TestScanRepairPendingRace`).
5. A hook the user deliberately confirmed at position 3 is never repaired and its drift item stays (Task 1 `TestCheckIgnoresLowerHooks`, Task 4 `TestScanLeavesLowerHookAsDrift`).

---

### Task 1: `internal/hooks` (find, expect, payload, verify) and drift equivalence

**Files:**
- Create: `internal/hooks/hooks.go`, `internal/hooks/hooks_test.go`
- Modify: `internal/rules/restore.go` (add `BuildHookRepair`), `internal/rules/render.go` (exported line helpers if needed), `internal/drift/drift.go` (`Compare` uses `hooks.Expected`), `internal/drift/drift_test.go`, `Makefile:10` and `.github/workflows/ci.yml:44` (add `internal/hooks` to the gated list)

**Interfaces:**
- Produces:
  - `type hooks.Ref struct{ Table, Parent, Target string }` — `Parent` is the *confirmed* parent; `func (r Ref) String() string` → `"filter/INPUT→RW-INPUT"`; `func ParseRef(s string) (Ref, bool)`.
  - `type hooks.Problem struct{ Ref; Effective string; Missing bool; Below int; Front string; Copies []string; Rule *rules.Rule }` — `Effective` = effective parent; `Below` = rules in front of the first live copy (0 when missing); `Front` = rendered first rule of the effective parent when the hook isn't first ("" otherwise); `Copies` = one chain name per live copy to delete (effective parent and, for FORWARD, the other parent); `Rule` = the hook rule from confirmed.
  - `type hooks.Declined struct{ Ref; Reason string }`
  - `func hooks.Check(confirmed, live *rules.Ruleset) ([]Problem, []Declined)` — sorted by `Ref.String()`.
  - `func hooks.EffectiveParent(ref Ref, live *rules.Ruleset) string`
  - `func hooks.Expected(confirmed, live *rules.Ruleset) *rules.Ruleset` — clone of confirmed with each position-1 hook whose confirmed parent is `DOCKER-USER` moved to FORWARD position 1 when `DOCKER-USER` doesn't exist live; returns confirmed itself when nothing changes.
  - `func hooks.Verify(after *rules.Ruleset, before *rules.Ruleset, ps []Problem) error`
  - `type rules.HookMove struct{ Table string; DeleteFrom []string; InsertInto string; Rule *Rule }` and `func rules.BuildHookRepair(moves []HookMove) (string, error)` — one `*table … COMMIT` block per table (tables in `filter, nat, mangle, raw` order), `-D` lines first then one `-I <InsertInto> 1 <spec>`; passes the existing payload checks.

- [ ] **Step 1: Write the failing tests** in `internal/hooks/hooks_test.go` and `internal/rules/restore` tests, using small `iptables-save` fixtures (RFC 5737 addresses only):
  - `TestCheckMoved`: confirmed `INPUT: -j RW-INPUT` first; live has `-A INPUT -s 192.0.2.1/32 -j ACCEPT` in front → one Problem, `Below==1`, `Front=="-s 192.0.2.1/32 -j ACCEPT"`, `Copies==["INPUT"]`, `Effective=="INPUT"`.
  - `TestCheckMissing`: hook gone live → `Missing`, `Copies` empty.
  - `TestCheckDuplicates`: two live copies, one first → Problem with `Copies` length 2.
  - `TestCheckRebootStray`: confirmed hook in `DOCKER-USER`; live has `DOCKER-USER` (empty) and FORWARD with Docker's jumps then `-j RW-FORWARD` → Problem `Effective=="DOCKER-USER"`, `Copies==["FORWARD"]`.
  - `TestCheckNoDockerUser`: confirmed hook in `DOCKER-USER`; live has no `DOCKER-USER`, FORWARD has `-j RW-FORWARD` first → no Problem; without the FORWARD copy → Problem `Effective=="FORWARD"`, `Missing`.
  - `TestCheckIgnoresLowerHooks`: confirmed hook at position 3 → no Problem, no Declined.
  - `TestCheckTargetMissing`: `RW-INPUT` absent live → Declined with a reason containing "RW-INPUT".
  - `TestCheckParentMissing`: non-FORWARD confirmed parent absent live → Declined.
  - `TestExpectedFallback`: `Expected` moves the hook into FORWARD position 1 when `DOCKER-USER` is gone, and is the identity (same pointer) otherwise.
  - `TestPayloadHookWithMatches`: hook `-i eth0 -m comment --comment "rw hook" -j RW-INPUT` → payload is exactly `*filter\n-D INPUT -i eth0 -m comment --comment "rw hook" -j RW-INPUT\n-I INPUT 1 -i eth0 -m comment --comment "rw hook" -j RW-INPUT\nCOMMIT\n`.
  - `TestPayloadRefusesNonHook`: a `HookMove` whose rule's target isn't `RW-*` → error.
  - `TestVerify`: passes when the hook is first exactly once and the other rules keep their relative order; fails (error names the chain) when a non-hook rule disappeared or two copies remain.
  - In `internal/drift/drift_test.go`, `TestCompareForwardFallbackIsNotDrift`: confirmed hook in `DOCKER-USER`, live without `DOCKER-USER` and the hook first in FORWARD → no `ClassHook`/`ClassManaged` item.

- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/hooks/ ./internal/rules/ ./internal/drift/` — Expected: FAIL (package/functions undefined).

- [ ] **Step 3: Implement** the interfaces above. `Check` walks every non-`RW-*` chain of confirmed for a position-1 hook; FORWARD hooks (confirmed parent `FORWARD` or `DOCKER-USER`) use `EffectiveParent` and look for copies in both parents. Reuse `rules.RenderRule` for comparisons (same approach as `drift.hookMoved`). `drift.Compare` calls `hooks.Expected(confirmed, live)` first and compares that against live.

- [ ] **Step 4: Run** the same command — Expected: PASS. Then `scripts/dev.sh go test ./...` — PASS, and the coverage gate with `internal/hooks` added is ≥ 80 %.

- [ ] **Step 5: Commit** `feat(hooks): find and render hook repairs, FORWARD fallback is not drift`

---

### Task 2: owners: conflicts, Docker backend, native base chains

**Files:**
- Modify: `internal/owners/owners.go`, `internal/owners/nft.go`, `internal/owners/owners_test.go`

**Interfaces:**
- Produces:
  - `func owners.Conflicts(rs *rules.Ruleset, native []NativeTable) []string` — sorted subset of `{"firewalld","ufw"}`: ufw when any `ufw-*`/`ufw6-*` chain exists; firewalld by the narrow test in Global Constraints.
  - `func owners.DockerBackend(rs *rules.Ruleset, native []NativeTable) string` — `"iptables"` if any `DOCKER*` chain exists, else `"nftables"` if a native table has `Owner=="docker"`, else `""`.
  - `type owners.BaseChain struct{ Name, Type, Hook, Priority, Policy string }`, `func (b BaseChain) Drops() bool` (policy `drop` on hook `input` or `forward`), `func owners.ParseNftBaseChains(text string) []BaseChain`.

- [ ] **Step 1: Write the failing tests:** `TestConflictsUfw`, `TestConflictsFirewalldNativeTable`, `TestConflictsFirewalldFixedChains` (`INPUT_direct` → firewalld), `TestConflictsIgnoresUserChains` (`IN_SSH`, `FWD_lab` → none), `TestDockerBackend` (three cases), `TestParseNftBaseChains` on a fixture like `table inet vpnclient { chain input { type filter hook input priority filter; policy drop; } chain helper { } }` → one base chain `{input filter input filter drop}` with `Drops()==true`; unknown lines ignored; a regular chain is not listed.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/owners/` — Expected: FAIL.
- [ ] **Step 3: Implement.** Line-based parse: track `chain <name> {`; within it, a line containing `type … hook … priority …;` and optional `policy …;`.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** `feat(owners): detect ufw/firewalld conflicts, Docker backend and nft base chains`

---

### Task 3: executor `repair-hooks` operation

**Files:**
- Create: `internal/executor/repair.go`, `internal/executor/repair_test.go`
- Modify: `internal/executor/proto.go` (op, request field, outcome field), `internal/executor/server.go` (dispatch), `internal/executor/client.go`, `internal/executor/journal.go` (repair record), `internal/executor/engine.go` (`Recover` handles a leftover record), `internal/executor/integration_test.go`

**Interfaces:**
- Consumes: Task 1 `hooks.Check`, `hooks.Verify`, `rules.BuildHookRepair`, `hooks.Ref`, `hooks.ParseRef`.
- Produces:
  - `OpRepairHooks = "repair-hooks"`; `Request.Hooks []string` (`json:"hooks,omitempty"`, each a `Ref.String()`).
  - `type executor.Repair struct{ Hook, Parent, Wrong, Front string }` (`json` snake_case) — `Hook` = ref string, `Parent` = effective parent, `Wrong` = `"missing"` or `"moved below N rules"` ("rule" when N is 1), `Front` = rendered rule that had been first.
  - `Outcome.Repairs []Repair` (`json:"repairs,omitempty"`); `Outcome.Result` `"hooks-repaired"` or `"failed"`; declined hooks go in `Outcome.Notes` as `"<ref>: <reason>"`.
  - `func (e *Engine) RepairHooks(ctx context.Context, actor string, hooks []string) (*Outcome, error)`
  - `func (c Client) RepairHooks(ctx context.Context, actor string, hooks []string) (*Outcome, error)`
  - Journal: `func (j Journal) WriteRepair(r *RepairRecord) error`, `ReadRepair() (*RepairRecord, error)`, `DeleteRepair() error`, file `repair.json`; `type RepairRecord struct{ Started time.Time; Hooks []string; BeforeText string }`.

- [ ] **Step 1: Write the failing unit tests** (fake runner in `engine_test.go`):
  - `TestRepairHooksMoved`: last-confirmed has `INPUT -j RW-INPUT` first, live has a rule in front → one `Restore(test=true)` then one `Restore(test=false)` with the `-D`/`-I` payload; outcome `hooks-repaired`, `Repairs[0]=={Hook:"filter/INPUT→RW-INPUT", Parent:"INPUT", Wrong:"moved below 1 rule", Front:"-s 192.0.2.1/32 -j ACCEPT"}`; journal `repair.json` absent afterwards.
  - `TestRepairOnlyRequested`: two broken hooks, one requested → only that one in the payload.
  - `TestRepairPending`: pending apply → error code `apply_pending`, no `Restore` call.
  - `TestRepairReadOnly` → `read_only`.
  - `TestRepairBadRequest`: empty list or unparsable ref → `bad_request`.
  - `TestRepairNoConfirmed`: no `last-confirmed.rules` → outcome `hooks-repaired`, no `Repairs`, a note, no `Restore` call.
  - `TestRepairForeignDenyAllowed`: `ForeignEdits=false`, hook in `DOCKER-USER` → repaired.
  - `TestRepairJournalBeforeKernel`: the fake runner's `Restore(test=false)` asserts `repair.json` exists.
  - `TestRecoverInterruptedRepair`: a leftover `repair.json` → `Recover` deletes it and `Status().Recent` has an outcome `failed` with reason containing "interrupted".
  - `TestRepairVerifyFails`: fake runner returns an unchanged snapshot after restore → outcome `failed`, reason names the chain.
- [ ] **Step 2: Write the failing integration tests** (`integration_test.go`, netns, using `dockerBase` plus an `RW-FORWARD`/`RW-INPUT` setup and a written last-confirmed state): `TestRepairMovedIntegration`, `TestRepairHookWithMatches`, `TestRepairDuplicates`, `TestRepairRebootStray` (hook in FORWARD after Docker's jumps, `DOCKER-USER` exists → ends first in `DOCKER-USER`, no copy in FORWARD, Docker's FORWARD jumps unchanged), `TestRepairNoDockerUser` (`DOCKER-USER` deleted → hook first in FORWARD), `TestRepairConcurrentDelete` (hook removed by hand between snapshot and restore via a runner wrapper → outcome `failed`, ruleset otherwise unchanged).
- [ ] **Step 3: Run** `scripts/dev.sh go test ./internal/executor/` and `scripts/dev.sh --priv go test -tags integration ./internal/executor/ -run Repair` — Expected: FAIL.
- [ ] **Step 4: Implement.** Under `e.mu`: refuse pending/read-only; read last-confirmed (missing → note, no change); snapshot live, classify both; `hooks.Check`; keep requested problems; build moves; `--test`; write journal; restore; snapshot; `hooks.Verify`; delete journal; `e.record(outcome)`.
- [ ] **Step 5: Run** both commands — Expected: PASS; executor coverage gate ≥ 80 %.
- [ ] **Step 6: Commit** `feat(executor): repair-hooks puts rulewarden's hooks back first without a timer`

---

### Task 4: web: automatic repair from the drift scan, backoff, setting

**Files:**
- Create: `internal/web/hookrepair.go`, `internal/web/hookrepair_test.go`
- Modify: `internal/web/server.go` (`Executor` interface gains `RepairHooks`; routes), `internal/web/h_drift.go` (`ScanDrift`, `driftView`), `internal/web/h_admin.go` (settings view data), `internal/web/templates/settings.html`, `internal/web/templates/drift.html`, `internal/web/handlers_test.go` (`fakeExec.RepairHooks`)

**Interfaces:**
- Consumes: Task 1 `hooks.Check`, `hooks.Ref`; Task 3 `executor.Outcome.Repairs`, `Client.RepairHooks`.
- Produces:
  - `const settingHookRepair = "drift.hook_repair"`; `func (s *Server) hookRepairOn(ctx context.Context) bool` (default true).
  - `type repairBackoff struct{ mu sync.Mutex; times map[string][]time.Time; now func() time.Time }`, `func (b *repairBackoff) Paused(ref string) bool`, `Record(ref string)`, `Clear(ref string)`, `ClearAll()`; window 10 min, limit 3.
  - Routes: `POST /admin/settings/hook-repair` (admin, step-up via `s.steppedUp(w, r, "/admin/settings")`, audit `settings.changed` `{old,new}`, clears backoff); `POST /drift/hooks/repair` (operator+, form field `hook` = ref string; clears backoff for it and repairs once).
  - Audit `hook.repaired`: actor "drift-scan" (or the user for Repair now), target `"<table>/<effective parent>"`, details `{"hook": ref, "parent": …, "wrong": …, "front": …}` (omit `front` when empty).

- [ ] **Step 1: Write the failing tests** (fake executor, `testClock`):
  - `TestScanRepairsHook`: confirmed version with `INPUT -j RW-INPUT` first, live moved → `RepairHooks` called with `["filter/INPUT→RW-INPUT"]`; one `hook.repaired` event with the details above; no open drift event afterwards.
  - `TestScanRepairOff`: setting false → no call; a hook drift event is recorded as today.
  - `TestScanBackoff`: 3 repairs within 10 min (clock advanced 2 min each) → 4th scan doesn't call; drift page shows the paused copy verbatim and a "Repair now" form; advancing 10 min resumes.
  - `TestRepairNowClearsBackoff`: operator POSTs `/drift/hooks/repair` → one call, backoff cleared; a viewer gets 403.
  - `TestScanDeclinedNotCounted`: executor returns only notes → no audit, backoff unchanged, drift event recorded with the note in the diff text.
  - `TestScanRepairPendingRace`: executor returns `apply_pending` → no audit, no backoff count, no drift event created by the repair path.
  - `TestScanLeavesLowerHookAsDrift`: confirmed hook at position 3, moved → no call; drift event recorded.
  - `TestHookRepairSettingStepUp`: POST without step-up → redirected to step-up, setting unchanged; with step-up → changed and audited `{old:true,new:false}`.
  - `TestDriftPageRecentRepair`: after a repair, `/drift` shows the time and hook of the last `hook.repaired` and a link to the audit page with `q=hook.repaired` (free-text filter).
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/web/ -run 'Scan|RepairNow|HookRepair|DriftPageRecent'` — Expected: FAIL.
- [ ] **Step 3: Implement.** In `ScanDrift`, after `computeDrift` and before `syncDrift`: if the setting is on and `hooks.Check(d.ConfirmedRS, ls.RS)` has problems not paused, call `RepairHooks` (timeout 30 s); audit each `Repairs` entry and `Record` its hook; on success with repairs, reload `ls` and recompute `d`; then `syncDrift`. Declined notes are appended to the matching drift item text as a `# note: …` line. Executor errors are logged, not audited. Backoff state lives on `Server`; the settings toggle and a resolved (adopted/discarded) drift item for that scope clear it.
- [ ] **Step 4: Run** — Expected: PASS; full `scripts/dev.sh go test ./internal/web/` PASS.
- [ ] **Step 5: Commit** `feat(web): repair hooks from the drift scan with backoff and a setting`

---

### Task 5: web: ufw/firewalld banners, acknowledgement and apply gate

**Files:**
- Create: `internal/web/coexist.go`, `internal/web/coexist_test.go`
- Modify: `internal/web/server.go` (`pageData.Conflicts`, route), `internal/web/h_drift.go` (`ScanDrift` refreshes the cache and ack counters), `internal/web/h_draft.go` (`review` / `CanApply` blocker), `internal/web/templates/layout.html`, `internal/web/templates/draft.html`

**Interfaces:**
- Consumes: Task 2 `owners.Conflicts`.
- Produces:
  - `const settingCoexAck = "coexistence.ack"`; `type coexAck struct{ By string; At time.Time; Absent int }` stored as `map[string]coexAck`.
  - `type conflictBanner struct{ Tool, Text string; Acked bool; By string; At time.Time }`; `pageData.Conflicts []conflictBanner`, rendered from an in-memory cache `s.conflicts` (refreshed by each drift scan and by `/coexistence` loads); red (`banner-error`, role alert) when not acknowledged, amber (`banner-warn`) when acknowledged with "<tool> is active alongside rulewarden; acknowledged by <user> on <date UTC>".
  - `POST /coexistence/ack` (admin, step-up via `s.steppedUp(w, r, "/coexistence")`, field `tool` ∈ active conflicts, audit `settings.changed` target `coexistence.ack` details `{"tool": …, "new": "acknowledged"}`).
  - Draft review blocker: while an active conflict is unacknowledged, `CanApply()` is false and the draft page shows the banner text plus "An admin must acknowledge this on the Coexistence page before changes can be applied." with a link.

- [ ] **Step 1: Write the failing tests:** `TestUfwBannerEveryPage` (live has `ufw-before-input` → dashboard and `/ruleset` show the ufw banner text verbatim, red); `TestFirewalldBannerNarrow` (`IN_SSH` only → no banner); `TestApplyBlockedUntilAck` (draft apply → 422 with the gate text; after admin ack with step-up → apply proceeds; banner turns amber with "acknowledged by alice"); `TestAckNeedsStepUp`; `TestAckRequiresAdmin` (operator → 403); `TestAckDroppedAfterThreeAbsentScans` (ufw chains gone for 2 scans → ack kept; 3rd → dropped; ufw back → red again); `TestAckUnknownTool` (tool not active → flash error, nothing stored).
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/web/ -run 'Banner|Ack|ApplyBlocked'` — Expected: FAIL.
- [ ] **Step 3: Implement** as specified. The gate lives in web only.
- [ ] **Step 4: Run** — Expected: PASS; full web tests PASS.
- [ ] **Step 5: Commit** `feat(web): ufw and firewalld banners with an acknowledged apply gate`

---

### Task 6: Coexistence page

**Files:**
- Modify: `internal/web/h_admin.go` (`coexPage`, `coexistence`, `protectionSet` honours `back`), `internal/web/templates/coexistence.html`, `internal/web/audit_page_test.go` or a new `internal/web/coexistence_test.go`

**Interfaces:**
- Consumes: Task 2 `owners.DockerBackend`, `owners.ParseNftBaseChains`, `owners.DefaultPrefixes`; Task 5 conflict cache and ack form; `Status.ExtraPrefixes`.
- Produces: `coexPage` fields `Docker string` (backend), `ForwardHook string` ("DOCKER-USER", "FORWARD" or ""), `Conflicts []conflictBanner`, `NativeChains map[string][]owners.BaseChain` (key `"family name"`), `Prefixes []owners.Prefix` (extra first, then defaults), `IsAdmin bool`. `protectionSet` accepts hidden `back` and redirects there only if it is exactly `/coexistence` (else `/admin/settings`).

- [ ] **Step 1: Write the failing tests** (`internal/web/coexistence_test.go`): `TestCoexDockerIptables` (card shows the §3.9 explanation, lock state, an Unlock form for admins posting to `/admin/settings/protection` with `back=/coexistence`, none for operators, and "FORWARD hook: DOCKER-USER"); `TestCoexDockerNftables` (no `DOCKER*` chains, native table `ip docker` (fixture) → text that Docker's rules live in a native nftables table, are evaluated separately and can't be edited in v1); `TestCoexNativeSummary` (fixture `inet vpnclient` with `policy drop` on input → row "input · filter · priority filter · drop" flagged, and a "View rules" link to `/ruleset/nft`); `TestCoexUfwFirewalldCards` ("not seen" with the detection rule; active shows ack state and, for admins, the acknowledge form); `TestCoexPrefixes` (extra prefix `MYAGENT-=myagent` from `Status.ExtraPrefixes` listed before defaults, with `RULEWARDEN_EXTRA_TOOL_PREFIXES`); `TestProtectionBackRedirect` (`back=/coexistence` honoured, `back=https://example.com/` ignored).
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/web/ -run 'Coex|ProtectionBack'` — Expected: FAIL.
- [ ] **Step 3: Implement** the cards in the order: iptables, Docker, ufw, firewalld, native nftables tables, other tools. Explanation copy follows ui-ux-spec §3.9.
- [ ] **Step 4: Run** — Expected: PASS; full web tests PASS.
- [ ] **Step 5: Commit** `feat(web): coexistence page explains each component`

---

### Task 7: Docker restart workflow (non-blocking)

**Files:**
- Create: `.github/workflows/docker-hooks.yml`, `internal/executor/dockerhost_test.go` (build tag `dockerhost`)

**Interfaces:**
- Consumes: Task 3 `Engine.RepairHooks`.

- [ ] **Step 1: Write the test file** `dockerhost_test.go` (`//go:build dockerhost`), skipped unless `RW_DOCKERHOST=1` and root: `TestDockerRestartKeepsHook` creates `RW-FORWARD` with a marker rule (`-m comment --comment rw-marker -j RETURN`) and inserts `-j RW-FORWARD` at `DOCKER-USER` 1, runs a container with `-p 8080:80` (image pinned by digest), runs `systemctl restart docker`, restarts the container, then records to `$GITHUB_STEP_SUMMARY` whether `DOCKER-USER` exists, whether the hook exists and its position (the test does not fail on these findings); `TestRepairAgainstDocker` moves the hook down by inserting `-I DOCKER-USER 1 -s 192.0.2.1/32 -j RETURN`, writes a last-confirmed state, calls `RepairHooks`, and asserts the hook is first (this one fails on error).
- [ ] **Step 2: Write the workflow:** triggers `workflow_dispatch` and `schedule` (weekly); `runs-on: ubuntu-latest`; `permissions: contents: read`; steps: checkout and setup-go (same SHAs as `ci.yml`), install Docker Engine 29 pinned to the verified patch version from Docker's apt repository, `go test -c -tags dockerhost -o bin/dockerhost.test ./internal/executor`, `sudo RW_DOCKERHOST=1 bin/dockerhost.test -test.v`. Not referenced by branch protection.
- [ ] **Step 3: Validate locally:** `scripts/dev.sh go vet -tags dockerhost ./internal/executor/` — Expected: no output; `actionlint` if available via `scripts/dev.sh make lint`, else note it.
- [ ] **Step 4: Commit** `ci: weekly Docker 29 restart check for the DOCKER-USER hook`

---

### Task 8: Docs and invariant amendment

**Files:**
- Modify: `CLAUDE.md` (invariant 3), `docs/adr/0005-coexistence.md`, `docs/adr/0004-persistence.md`, `docs/architecture.md`, `docs/ui/ui-ux-spec.md` (§3.9, §3.13), `docs/threat-model.md`, `docs/operations-runbook.md`, `README.md`, `CHANGELOG.md`

- [ ] **Step 1:** CLAUDE.md invariant 3: add "Two exceptions have no timer because they only re-establish confirmed state: the start-up restore (ADR-0004) and hook repair (ADR-0005 §5)."
- [ ] **Step 2:** ADR-0005: status Accepted; §5 as built (effective parent, stray copies, `-D`/`-I` payload, backoff, setting); §6 ufw row "installed but disabled" removed with the reason; prefix list is host configuration. ADR-0004: the Docker 29 question now has a weekly CI check; record "pending first run" (the finding is added after the first run, not invented).
- [ ] **Step 3:** ui-ux-spec §3.9 to match Task 6, §3.13 drift page repair line and paused copy; architecture §5.3/§5.4 mention repair; threat model: what a compromised web can make the executor do with `repair-hooks` (only move existing rulewarden hooks to position 1 of their confirmed or fallback parent); runbook: "A hook repair is paused" (what it means, how to find what moves it: audit `hook.repaired`, `docker events`), and the ufw/firewalld acknowledgement; README feature list; CHANGELOG Unreleased.
- [ ] **Step 4: Run** `grep -rn -i -f <(grep -oE '^[A-Z_]+=.+' .env.dev.local | cut -d= -f2- | tr -d '"' | grep -v '^$' | grep -vx default) CLAUDE.md docs README.md CHANGELOG.md` — Expected: no output (no host-specific values).
- [ ] **Step 5: Commit** `docs: hook repair, coexistence page, invariant 3 exceptions`

---

### Task 9: Live check on the dev host (maintainer present; stop point)

Not an implementation task: run only after the maintainer says they are ready, following the spec's §6 and CLAUDE.md's host-safety rules (read-only discovery; baseline and 5-minute dead-man switch armed only on the maintainer's go; INPUT hook only; never `DOCKER-USER`; diff against the baseline at the end).

- [ ] **Step 1:** Read-only: confirm no rulewarden hook in FORWARD or `DOCKER-USER`; record the current ruleset.
- [ ] **Step 2:** With the maintainer: baseline, dead-man switch, hook `RW-INPUT` at INPUT 1 through the UI, confirm.
- [ ] **Step 3:** Insert `-I INPUT 1 -s 192.0.2.1/32 -j ACCEPT` by hand; after one scan expect the hook at position 1, the inserted rule still present, `hook.repaired` in the audit log.
- [ ] **Step 4:** Maintainer confirms SSH; cancel the dead-man switch; remove the test hook and rule through the normal flows; show the diff against the baseline.
