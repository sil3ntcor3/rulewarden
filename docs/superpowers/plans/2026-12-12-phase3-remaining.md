# Remaining Phase 3 scope Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the last four Phase 3 items: "tool overwrote your edit" notices with Re-apply
and Dismiss, Move into rulewarden's chain, native nft change notices, and `/readyz`.

**Architecture:** Everything lives in web except one additive executor field (stateless nft
text). Pure comparison logic goes in `internal/drift` (new files `overwrite.go`, `native.go`);
storage in `internal/store` (two migrations); handlers, scan hooks and templates in
`internal/web`. Re-apply and Move only build drafts; the normal apply flow does the rest.

**Tech Stack:** Go (stdlib `net/http`, `html/template`), SQLite via `internal/store`,
iptables-nft / nft in the executor.

**Spec:** `docs/superpowers/specs/2026-12-12-phase3-remaining-design.md` (approved 2026-12-12).

## Global Constraints

- CLAUDE.md invariants hold: no shell or string-built commands (fixed argv via `exec.Command`);
  an apply writes only touched chains; tool-owned edits are runtime-only and never persisted;
  the executor enforces `RULEWARDEN_FOREIGN_EDITS` and owner acks; web has no capabilities.
- Re-apply and Move never apply anything themselves: they only change the user's draft.
- Fixtures use RFC 5737 addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24),
  `example.com`, users `alice`/`bob`. No hostnames, LAN addresses or real usernames.
- Go runs only through `scripts/dev.sh` (dev container, `--network none`). Kernel tests only
  through `scripts/dev.sh --priv` (its own network namespace). Never against the host.
- Coverage gates (≥ 80%) stay green: `scripts/dev.sh make cover`.
- New POST routes are operator-minimum and CSRF-protected; `/readyz` is public. The generated
  route × role tests must pass without special-casing.
- Commits: Conventional Commits, made with
  `git -c user.name=sil3ntcor3 -c user.email=11862945+sil3ntcor3@users.noreply.github.com commit`,
  message ending `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Add files by
  explicit path; never commit `.superpowers/` or `.claude/`.
- Copy fixed by the spec (use verbatim):
  - Move warning: "rulewarden's rules are checked before the rest of INPUT, so this rule will
    now be evaluated earlier. Review the order before you apply." (`INPUT` → the chain's name)
  - Re-apply refusal with a draft on the chain: "finish or discard your draft's changes to
    nat/DOCKER first" (table/chain substituted)
  - Locked owner: "Unlock Docker to re-apply" (owner's display name substituted)
  - Notice title: "Docker overwrote your change from v43 in nat/DOCKER"
- Audit types: `drift.detected` (with `class: "overwrite"`), `drift.cleared`,
  `drift.dismissed` (new), `nft.table_added` (new), `nft.table_removed` (new). nft content
  changes are not audited.
- `native_changes` keeps the newest 200 rows.
- `/readyz`: 200 body `ready\n`; 503 body `database unavailable` or `executor unreachable`;
  3 s timeout; pending apply or read-only executor is still ready.

## Review Focus

1. Docker adds or removes its **own** rules in a chain the user edited (a container starts) →
   no overwrite notice. Pinned by `TestDockerChurnDoesNotRaiseOverwrite` (Task 4).
2. Duplicate identical rules: the user added a second copy of a rule Docker also has, and
   Docker removes one copy → reported missing (multiset counts). Pinned by
   `TestCheckOverwriteCountsDuplicates` (Task 2).
3. A host with **no** native nft tables at the first scan, where a table appears later → it is
   reported as `added` and audited, not swallowed as the baseline. Pinned by
   `TestNativeAppearsAfterEmptyBaseline` (Task 9).
4. The executor is unreachable or an apply is pending during a scan → no notice opened or
   cleared, no nft table "removed". Pinned by `TestScanWithoutSnapshotChangesNothing`
   (Task 4) and `TestNativeNoListingRecordsNothing` (Task 9).
5. Two tool owners edited in one built-in chain (Docker's jump and a fail2ban jump in
   FORWARD/INPUT) → tracked as two separate rows, each with its own notice. Pinned by
   `TestExtractToolEditsSplitsOwners` (Task 2).

---

### Task 1: `/readyz`

**Files:**
- Modify: `internal/web/server.go` (route list near `pub("GET /healthz", …)`, handler next to `healthz`)
- Modify: `internal/web/middleware.go` (access-log exclusion that names `/healthz`, ~line 172 and the `/healthz` check near `server.go:339`)
- Modify: `docs/operations-runbook.md` (monitoring section)
- Test: `internal/web/readyz_test.go`

**Interfaces:**
- Produces: `func (s *Server) readyz(w http.ResponseWriter, r *http.Request)`

- [ ] **Step 1: Write failing tests** in `readyz_test.go` using `newHarness(t)`:
  - `TestReadyzReady`: `h.get("/readyz", 200)` body `ready\n`.
  - `TestReadyzExecutorDown`: make the fake executor's `Status` fail (add a `statusErr error`
    field to `fakeExec` if none exists) → 503, body contains `executor unreachable`.
  - `TestReadyzPendingApplyStillReady`: with `fakeExec.pending` set → 200.
  - `TestHealthzUnchangedWhenExecutorDown`: `/healthz` → 200 `ok (executor unreachable)`.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/web/ -run 'Readyz|HealthzUnchanged' -count=1` → FAIL (404).
- [ ] **Step 3: Implement** `readyz` (DB `SchemaVersion`, then `Exec.Status`, 3 s context), register `pub("GET /readyz", s.readyz)`, exclude `/readyz` from access logging wherever `/healthz` is excluded.
- [ ] **Step 4: Run** the same command → PASS; then `scripts/dev.sh go test ./internal/web/ -count=1` → PASS (route matrix included).
- [ ] **Step 5: Runbook** — in the monitoring part, add: use `/readyz` for an external monitor or reverse-proxy check; the container `HEALTHCHECK` stays on `/healthz` so web is not restarted while the executor is down.
- [ ] **Step 6: Commit** `feat(web): add a readiness endpoint that fails while the executor is unreachable`.

### Task 2: Tool-edit extraction and overwrite check (`internal/drift`)

**Files:**
- Create: `internal/drift/overwrite.go`
- Modify: `internal/drift/drift.go` (`ClassOverwrite`, `Item.Actionable`)
- Test: `internal/drift/overwrite_test.go`

**Interfaces:**
- Produces:
  ```go
  const ClassOverwrite Class = "overwrite"   // Item.Actionable() returns false for it

  // ToolEdit is one tool owner's part of an applied change to one chain.
  type ToolEdit struct {
      Owner, Table, Chain string
      Before, After       []string // whole chain, canonical rule lines, in order
      Added, Removed      []string // this owner's tool-owned rules: after−before, before−after (multisets)
  }
  func ExtractToolEdits(before, after *rules.Ruleset, touched []rules.ChainChange) []ToolEdit

  type OverwriteCheck struct {
      Missing   []string // Added rules with fewer live copies than in After
      Back      []string // Removed rules with more live copies than in After
      ChainGone bool
  }
  func (c OverwriteCheck) Overwritten() bool // ChainGone || len(Missing)>0 || len(Back)>0
  func CheckOverwrite(e ToolEdit, live *rules.Ruleset) OverwriteCheck
  ```
- Canonical line = `rules.RenderRule(r)` (the text `internal/diff` compares on). Both
  rulesets must already be owner-classified. "Tool-owned rules of owner O in a chain" uses the
  same rule as `toolView`: in a tool-owned chain every non-hook rule belongs to the chain's
  owner; in other chains, rules with `Owner.Kind == rules.OwnerTool && Owner.Name == O`.
- `ExtractToolEdits` returns one `ToolEdit` per (owner, table, chain) whose owner's rules
  differ between before and after; deterministic order (table, chain, owner).

- [ ] **Step 1: Write failing tests** (build rulesets from small `iptables-save` texts with RFC 5737 addresses, classified the way existing `drift_test.go` does):
  - `TestExtractToolEditsAddedRule`: DOCKER gains `-A DOCKER -d 192.0.2.10/32 -p tcp --dport 8080 -j ACCEPT` → one edit, Owner `docker`, `Added` = that line, `Removed` empty, `Before`/`After` are the whole chain.
  - `TestExtractToolEditsIgnoresUnowned`: only an unowned INPUT rule changes → no edits.
  - `TestExtractToolEditsSplitsOwners`: FORWARD edit changes a Docker jump and an `f2b-*` jump → two edits, owners `docker` and `fail2ban` (use the owner names the classifier produces).
  - `TestCheckOverwriteMissing`: live lacks the added rule → `Missing` = [line], `Overwritten()` true.
  - `TestCheckOverwriteBack`: a removed rule is live again → `Back` = [line].
  - `TestCheckOverwriteCountsDuplicates`: After has the rule twice, live once → `Missing` = [line].
  - `TestCheckOverwriteChainGone`: chain absent live → `ChainGone` true.
  - `TestCheckOverwriteIgnoresOtherChurn`: live has extra Docker rules and lacks other Docker rules that the edit didn't touch → `Overwritten()` false.
  - `TestOverwriteItemNotActionable`: `Item{Class: ClassOverwrite}.Actionable()` is false.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/drift/ -count=1` → FAIL (undefined).
- [ ] **Step 3: Implement** the interfaces above.
- [ ] **Step 4: Run** the same command → PASS.
- [ ] **Step 5: Commit** `feat(drift): extract tool-owned edits and check whether a tool undid them`.

### Task 3: `tool_edits` storage

**Files:**
- Create: `internal/store/migrations/0003_tool_edits.sql`
- Create: `internal/store/tooledits.go`
- Test: `internal/store/tooledits_test.go`

**Interfaces:**
- Table per spec §6.1, plus: status CHECK includes `'pending'` (rows of an unconfirmed apply),
  and columns `added_text`, `removed_text` (newline-joined lines), so detection needs no
  re-classification. All `*_text` columns are newline-joined canonical lines.
- Produces:
  ```go
  type ToolEditStatus string
  const (ToolEditPending, ToolEditWatching, ToolEditOverwritten, ToolEditDismissed, ToolEditSuperseded ToolEditStatus = "pending","watching","overwritten","dismissed","superseded")
  type ToolEdit struct {
      ID, VersionID int64
      Owner, Table, Chain string
      Before, After, Added, Removed []string
      Status ToolEditStatus
      DriftEventID int64 // 0 if none
      CreatedAt, UpdatedAt time.Time
  }
  type NewToolEdit struct { Owner, Table, Chain string; Before, After, Added, Removed []string }
  func (s *Store) InsertToolEdits(ctx context.Context, versionID int64, edits []NewToolEdit) error          // status pending
  func (s *Store) ActivateToolEdits(ctx context.Context, versionID int64) (superseded []ToolEdit, err error) // one tx
  func (s *Store) DropPendingToolEdits(ctx context.Context, versionID int64) error
  func (s *Store) ListToolEdits(ctx context.Context, statuses ...ToolEditStatus) ([]ToolEdit, error)
  func (s *Store) GetToolEdit(ctx context.Context, id int64) (ToolEdit, error) // ErrNotFound
  func (s *Store) SetToolEditStatus(ctx context.Context, id int64, st ToolEditStatus, driftEventID int64) error
  ```
- `ActivateToolEdits`: in one transaction, every `watching`/`overwritten` row with the same
  (owner, tbl, chain) as one of this version's pending rows becomes `superseded` (returned, so
  web can resolve their drift events), then this version's `pending` rows become `watching`.

- [ ] **Step 1: Write failing tests** with `openTest(t)`: insert a version, then
  - `TestToolEditsActivate`: pending → watching.
  - `TestToolEditsSupersede`: row A (v1, docker nat/DOCKER) watching; v2 inserts same key and activates → A superseded and returned; a different-chain row untouched.
  - `TestToolEditsDropPending`: rows gone; watching rows of other versions untouched.
  - `TestToolEditsRoundTripLines`: Before/After/Added/Removed with 3 lines each survive.
  - `TestMigration0003FromExistingDB`: a DB at schema 2 with a version row migrates and keeps it.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/store/ -count=1` → FAIL.
- [ ] **Step 3: Implement** the migration and methods, following `versions.go`/`drift.go` style (time via the store clock).
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(store): record tool-owned edits for overwrite detection`.

### Task 4: Record edits on apply/confirm, detect overwrites on scan

**Files:**
- Create: `internal/web/overwrite.go`
- Modify: `internal/web/h_draft.go` (after `SetVersionSnapshot` ~line 363; `applyConfirm` ~449; `finishFromOutcome` ~508)
- Modify: `internal/web/h_drift.go` (`syncDrift`, `ScanDrift`)
- Test: `internal/web/overwrite_test.go`

**Interfaces:**
- Consumes: Task 2 (`drift.ExtractToolEdits`, `drift.CheckOverwrite`, `drift.ClassOverwrite`), Task 3 store methods.
- Produces:
  ```go
  func (s *Server) recordToolEdits(ctx context.Context, versionID int64, before *rules.Ruleset, observedText string, cs rules.ChangeSet)
  func (s *Server) settleToolEdits(ctx context.Context, versionID int64, confirmed bool)
  func (s *Server) syncOverwrites(ctx context.Context, ls *liveState)
  func overwriteScope(table, chain string) string // "overwrite:<table>/<chain>"
  ```
- `recordToolEdits`: `before` is the pre-apply live ruleset (`ls.RS` in `draftApply`, which
  passed the freshness check); the observed text is parsed and classified with the same steps
  `s.live` uses (`rules.ParseLive` + `s.classifier(st).Classify`). Stores pending rows.
- `settleToolEdits`: confirmed → `ActivateToolEdits`, then resolve each superseded row's open
  drift event as `cleared` (audit `drift.cleared`); not confirmed → `DropPendingToolEdits`.
  Called from **both** `applyConfirm` and `finishFromOutcome` (every outcome).
- `syncOverwrites`: for each `watching`/`overwritten` row, `drift.CheckOverwrite` against
  `ls.RS`. watching→overwritten opens a drift event (scope `overwrite:<t>/<c>`, diff text
  listing `Missing` as `- ` lines and `Back` as `+ ` lines, plus `# chain no longer exists`
  when gone) and audits `drift.detected` with `class:"overwrite"`, `owner`, `since:"v<N>"`;
  overwritten with an updated diff updates the event text; overwritten→fully live again sets
  watching and resolves the event `cleared`. Two rows can share a scope only if superseded, so
  one open event per scope holds.
- `syncDrift`: only events whose scope starts with `managed:` or `hook:` take part in its
  resolve loop.
- `ScanDrift`: call `syncOverwrites` after `syncDrift`, under the same lock; it never runs when
  the scan bailed out (pending apply, no snapshot).

- [ ] **Step 1: Write failing tests** with the harness (`newHarnessText` with a Docker-style ruleset; owner `docker` unlocked through Settings as existing coexistence tests do; set `h.exec.text` to simulate Docker):
  - `TestToolEditRecordedOnConfirm`: apply a draft adding a DOCKER rule, confirm → one `watching` row with that `Added` line.
  - `TestToolEditRecordedOnTimerConfirmPath`: confirmation recorded through `finishFromOutcome` (outcome `confirmed` in `fakeExec.recent`, then `Reconcile`) → row `watching`.
  - `TestToolEditDroppedOnRollback`: rollback → no rows.
  - `TestUnownedChangeRecordsNoToolEdit`.
  - `TestOverwriteOpensEventAndBanner`: after confirm, remove the rule from `h.exec.text`, `ScanDrift` → open event `overwrite:filter/DOCKER` (or the fixture's table), audit `drift.detected` class `overwrite`, dashboard shows the drift banner.
  - `TestOverwriteNotClearedByManagedSync`: second `ScanDrift` keeps the same open event.
  - `TestOverwriteNotInAdoptOrGate`: with an open overwrite event and no managed drift, Adopt reports nothing to adopt and an unrelated draft applies (no gate refusal).
  - `TestOverwriteClearedWhenLiveAgain`: put the rule back, scan → event `cleared`, row `watching`.
  - `TestNewerEditSupersedes`: a second confirmed edit to the same chain → old row `superseded`, its event resolved.
  - `TestDockerChurnDoesNotRaiseOverwrite`: Docker adds and removes **other** rules in that chain → no event.
  - `TestScanWithoutSnapshotChangesNothing`: with `fakeExec.snapshotErr` set, an overwritten state produces no event; with a pending apply, an open event is not resolved.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/web/ -run 'ToolEdit|Overwrite|DockerChurn|ScanWithoutSnapshot' -count=1` → FAIL.
- [ ] **Step 3: Implement** the interfaces above.
- [ ] **Step 4: Run** → PASS; then `scripts/dev.sh go test ./internal/web/ -count=1` → PASS.
- [ ] **Step 5: Commit** `feat(web): detect when a tool overwrites a confirmed edit`.

### Task 5: Drift page group, Re-apply and Dismiss

**Files:**
- Modify: `internal/web/overwrite.go`, `internal/web/h_drift.go` (`driftPage` gets `Overwrites []overwriteView`), `internal/web/templates/drift.html`, `internal/web/server.go` (routes), `internal/audit/types.go` (`DriftDismissed Type = "drift.dismissed"`, plus any list of known types)
- Test: `internal/web/overwrite_test.go`

**Interfaces:**
- Consumes: Task 4, `diff.MergeRollback(ours, base, theirs []string) ([]string, []diff.Conflict)`, `EditChain`/`findChange` in `draftops.go`, the lines→chain approach in `persist.MergeChain` (`internal/persist/restore.go:70`).
- Produces:
  ```go
  type overwriteView struct {
      ID int64; Owner, OwnerLabel, Table, Chain string; Version int64
      Diff string; FirstSeen time.Time
      ChainGone, Locked bool
  }
  func (s *Server) overwriteReapply(w http.ResponseWriter, r *http.Request) // o("POST /drift/overwrite/{id}/reapply")
  func (s *Server) overwriteDismiss(w http.ResponseWriter, r *http.Request) // o("POST /drift/overwrite/{id}/dismiss")
  func ReapplyChain(live *rules.Chain, before, after []string) (*rules.Chain, []diff.Conflict, error)
  ```
- `ReapplyChain` = `diff.MergeRollback(ours=after, base=before, theirs=live lines)` turned
  back into a chain with the live chain's name and policy.
- Re-apply order of checks: row is `overwritten` (else flash "This notice is no longer open.");
  chain exists live (else flash that the chain no longer exists); owner unlocked (else flash
  "Unlock Docker to re-apply"); user's draft does not touch the chain (else the refusal copy);
  merge has no conflicts (else flash listing them). Then set the chain in the user's draft and
  redirect to `/draft`. The row and event stay open until the re-apply is confirmed (Task 4's
  supersede closes them).
- Dismiss: row `dismissed`, event resolved `store.DriftIgnored` by the user, audit
  `drift.dismissed` with `version`, `table/chain`, `owner`.
- Page: group "Tool overwrote your edit" between hooks and tool-owned; each item shows the
  notice title, first seen, diff, and the two buttons (Re-apply hidden and replaced by the
  locked/gone text when it can't be used). Buttons only for operator and above.

- [ ] **Step 1: Write failing tests:**
  - `TestOverwriteReapplyBuildsMergedDraft`: after the overwrite, Docker has also added `-A DOCKER -d 192.0.2.20/32 -p tcp --dport 9090 -j ACCEPT`; Re-apply → draft's DOCKER chain contains both the user's rule and the new Docker rule.
  - `TestOverwriteReapplyLockedOwner`: lock docker → flash contains "Unlock Docker to re-apply", draft unchanged.
  - `TestOverwriteReapplyDraftTouchesChain`: draft already edits that chain → refusal copy, draft unchanged.
  - `TestOverwriteReapplyChainGone`: chain removed live → refused; page shows no Re-apply button.
  - `TestOverwriteReapplyThenConfirmCloses`: apply and confirm the re-apply draft, scan → old row superseded, event resolved, banner gone.
  - `TestOverwriteDismiss`: row dismissed, event `ignored`, audit `drift.dismissed`, banner gone, and a later scan does not reopen it.
  - `TestDriftPageShowsOverwriteGroup`: page contains "Docker overwrote your change from v" and both buttons for an operator, no buttons for a viewer.
  - `TestReapplyChainMergeConflict` (unit, on `ReapplyChain`): inputs where `MergeRollback` reports a conflict → conflicts returned, nil chain.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/web/ -run 'OverwriteReapply|OverwriteDismiss|DriftPageShowsOverwrite|ReapplyChain' -count=1` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** → PASS; `scripts/dev.sh go test ./internal/web/ ./internal/audit/ -count=1` → PASS.
- [ ] **Step 5: Commit** `feat(web): re-apply or dismiss an overwritten tool edit`.

### Task 6: Move into rulewarden's chain

**Files:**
- Modify: `internal/web/draftops.go`, `internal/web/h_ruleset.go` (handler), `internal/web/server.go` (route), `internal/web/templates/chain.html` (row menu + confirm step)
- Test: `internal/web/draftops_test.go`, `internal/web/movemanaged_test.go`

**Interfaces:**
- Consumes: `ensureManaged(base *rules.Ruleset, cs *rules.ChangeSet, table, builtin string) ([]string, error)` (`wizards.go:367`), `DraftChain`, `EditChain`.
- Produces:
  ```go
  var (
      ErrMoveReturn     = errors.New("RETURN rules can't be moved: inside rulewarden's chain RETURN continues the built-in chain instead of applying its policy")
      ErrMoveGoto       = errors.New("goto (-g) rules can't be moved: their return would land somewhere else")
      ErrMoveNotUnowned = errors.New("only unowned rules can be moved into rulewarden's chain")
      ErrMoveNotBuiltin = errors.New("only rules in built-in chains can be moved into rulewarden's chain")
  )
  func MoveIntoManaged(base *rules.Ruleset, cs *rules.ChangeSet, table, builtin string, idx int) error // idx 0-based in the draft chain
  func MovableIntoManaged(c *rules.Chain, r *rules.Rule) error // nil if allowed; the menu uses it
  func (s *Server) ruleMoveManaged(w http.ResponseWriter, r *http.Request) // o("POST /ruleset/{table}/{chain}/rules/{n}/move-managed"), n 1-based
  ```
- Refusals: target `RETURN`; `Goto`; rule not unowned (tool-owned, rulewarden's hook, or any
  rule in an `RW-*` chain); chain not built-in; table not filter/nat/mangle/raw.
- Effect: `ensureManaged` for (table, builtin), remove the rule at idx from the built-in
  chain, append the same `*rules.Rule` (cloned; unmodelled raw text unchanged) to the end of
  `RW-<builtin>`.
- Menu: for unowned rules in built-in chains, "Move into rulewarden's chain"; when
  `MovableIntoManaged` refuses, a disabled item with the reason. Choosing it shows an inline
  confirm (warning copy from Global Constraints, a Move button, a Cancel link), reachable by
  keyboard like the other row actions.

- [ ] **Step 1: Write failing tests:**
  - `TestMoveIntoManagedAppends` (`RW-INPUT` exists with one rule): moved rule is last in `RW-INPUT`, gone from INPUT.
  - `TestMoveIntoManagedCreatesChainAndHook`: no `RW-INPUT` live → draft creates it and the hook first in INPUT.
  - `TestMoveIntoManagedDockerForward`: on the Docker fixture, moving an unowned FORWARD rule puts the hook in `DOCKER-USER`.
  - `TestMoveIntoManagedRefuses`: table-driven over RETURN, goto, Docker-owned rule, the hook rule, a rule in a user chain → the matching `Err…`, draft unchanged.
  - `TestMoveIntoManagedKeepsUnmodelled`: `-A INPUT -m recent --name bad --rcheck --seconds 60 -j DROP` moves with identical rendered text.
  - `TestRuleMoveManagedRoute`: operator POST redirects to the chain page with a flash; the draft diff shows the move; a RETURN rule POST shows `ErrMoveReturn`'s message.
  - `TestChainPageMoveMenu`: unowned rule has the menu item; RETURN rule shows it disabled with the reason; tool-owned rule has none.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/web/ -run 'MoveIntoManaged|MoveManaged|MoveMenu' -count=1` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** → PASS; `scripts/dev.sh go test ./internal/web/ -count=1` → PASS.
- [ ] **Step 5: Commit** `feat(web): move an unowned rule into rulewarden's chain`.

### Task 7: Kernel test for Move (scenario 8, second half)

**Files:**
- Modify: `internal/executor/integration_test.go`

**Interfaces:**
- Consumes: the existing integration helpers used by `TestRollbackMergeKeepsDockerChanges` and `TestTimeoutRollsBack`. The ChangeSet is written by hand (the executor tests can't import web): replace INPUT (hook first, the moved rule gone) and create `RW-INPUT` holding the moved rule.

- [ ] **Step 1: Write** `TestMoveIntoManagedIntegration`: seed INPUT with `-A INPUT -s 198.51.100.7/32 -p tcp -m tcp --dport 8080 -j ACCEPT` then `-A INPUT -m recent --name bad --rcheck --seconds 60 -j DROP`; apply the ChangeSet; assert INPUT is `-j RW-INPUT` then the `-m recent` rule byte-identical to before, and `RW-INPUT` holds the moved rule; let the minimum timer expire (as `TestTimeoutRollsBack` does) and assert INPUT equals its original text exactly and `RW-INPUT` is gone.
- [ ] **Step 2: Run** `scripts/dev.sh --priv sh -c 'make itest-build && make itest-run'` → the new test PASSES (it exercises existing executor code; if it fails, that is a real executor bug: debug it, don't weaken the test). Coverage gate line prints ≥ 80%.
- [ ] **Step 3: Commit** `test(executor): cover moving a rule into rulewarden's chain in the kernel`.

### Task 8: Stateless nft text in the executor snapshot

**Files:**
- Modify: `internal/executor/runner.go` (Runner interface + `ExecRunner`), `internal/executor/engine.go` (`Snapshot`, ~line 161), `internal/executor/proto.go` (`Snapshot`), every fake `Runner` in executor tests
- Test: the executor's existing snapshot/runner unit tests

**Interfaces:**
- Produces:
  ```go
  // Runner
  NftListTableStateless(ctx context.Context, family, name string) (string, error) // argv: nft --stateless list table <family> <name>
  // proto.Snapshot
  NativeStateless map[string]string `json:"native_stateless,omitempty"` // "family name" -> stateless text
  ```
- Same `safeNftIdent` check as `NftListTable`. Filled only where `NativeText` is (nft
  backend). A table whose stateless listing fails is left out of the map.

- [ ] **Step 1: Write failing tests:** `TestSnapshotFillsNativeStateless` (fake runner returns distinct stateful/stateless text; both maps filled under `"inet vendor"`), `TestSnapshotStatelessFailureOmitsTable`, and an argv test for `NftListTableStateless` if the package has argv tests for `NftListTable` (follow that pattern).
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/executor/ -count=1` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** → PASS; `scripts/dev.sh make cover` → gates pass.
- [ ] **Step 5: Commit** `feat(executor): report native nft tables without stateful values`.

### Task 9: Native nft change notices

**Files:**
- Create: `internal/drift/native.go`, `internal/store/migrations/0004_native_tables.sql`, `internal/store/native.go`, `internal/web/native.go`
- Modify: `internal/web/h_drift.go` (`ScanDrift`, `driftPage`), `internal/web/templates/drift.html`, dashboard coexistence card (template + handler), `internal/audit/types.go`
- Test: `internal/drift/native_test.go`, `internal/store/native_test.go`, `internal/web/native_test.go`

**Interfaces:**
- Consumes: Task 8 (`Snapshot.NativeStateless`).
- Produces:
  ```go
  // drift
  type NativeState struct { Family, Name, Fingerprint, Text string } // Fingerprint = hex sha256 of Text
  type NativeChange struct { Family, Name, Kind, Diff string }      // Kind: "added" | "removed" | "changed"
  func CompareNative(prev []NativeState, stateless map[string]string) (next []NativeState, changes []NativeChange)
  // store
  type NativeTable struct { Family, Name, Fingerprint, Text string; FirstSeen, LastChanged time.Time }
  type NativeChangeRow struct { ID int64; DetectedAt time.Time; Family, Name, Kind, Diff string }
  func (s *Store) NativeTables(ctx context.Context) ([]NativeTable, error)
  func (s *Store) ReplaceNativeTables(ctx context.Context, tables []NativeTable) error
  func (s *Store) InsertNativeChanges(ctx context.Context, changes []NativeChangeRow) error // prunes to newest 200
  func (s *Store) ListNativeChanges(ctx context.Context, limit int) ([]NativeChangeRow, error)
  // web
  func (s *Server) syncNative(ctx context.Context, snap *executor.Snapshot)
  // audit
  NftTableAdded Type = "nft.table_added"; NftTableRemoved Type = "nft.table_removed"
  ```
- `CompareNative` keys tables by `"family name"`. A key missing from `stateless` but present
  in `prev` is **removed** only if the snapshot listed native tables at all and the table is
  not in `snap.NativeTables`; a table listed in `NativeTables` without stateless text keeps its
  previous state (skipped). Pass that through by having `syncNative` call `CompareNative` only
  with keys it can judge: it adds prev entries for listed-but-textless tables to `stateless`
  with their previous text. Diff format: lines only in the old text, in old order, as `- `;
  then lines only in the new text, in new order, as `+ ` (multiset difference).
- `syncNative`: does nothing if `snap.NativeStateless == nil` (legacy backend, older executor,
  listing failed). First run is marked by the setting `native.baseline_recorded`; until it is
  set, store the tables, set it, record no changes. Afterwards, store changes, replace tables,
  audit `added`/`removed` (actor `drift-scan`, target `"family name"`). Called from
  `ScanDrift` after `syncOverwrites`.
- Drift page: "Native nftables" group, newest first, diff in a collapsed `<details>`, under the
  existing read-only note. Dashboard coexistence card: "changed N min ago" when the newest
  change is under 24 h old.

- [ ] **Step 1: Write failing tests:**
  - drift: `TestCompareNativeAddedRemovedChanged`, `TestCompareNativeUnchanged`, `TestCompareNativeDiffFormat`.
  - store: `TestNativeTablesReplace`, `TestNativeChangesPrunedTo200` (insert 205 → 200 left, oldest gone), `TestMigration0004`.
  - web: `TestNativeFirstScanBaselineSilent`, `TestNativeTableAddedAudited`, `TestNativeTableRemovedAudited`, `TestNativeChangedRecordsDiffNoAudit`, `TestNativeCounterOnlyChangeIgnored` (stateful text differs, stateless same → nothing), `TestNativeNoListingRecordsNothing` (`NativeStateless` nil → no change, tables kept), `TestNativeTableWithoutTextSkipped`, `TestNativeAppearsAfterEmptyBaseline` (first scan with zero tables sets the baseline; a later table → `added` + audit), `TestDriftPageShowsNativeChanges`, `TestDashboardNativeChangedRecently`.
  - Extend `fakeExec` with `nativeStateless map[string]string` returned in `Snapshot`.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/drift/ ./internal/store/ ./internal/web/ -run 'Native' -count=1` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** → PASS; `scripts/dev.sh make test` → PASS.
- [ ] **Step 5: Commit** `feat(web): show changes to native nftables tables on the Drift page`.

### Task 10: Docs and CHANGELOG

**Files:**
- Modify: `docs/architecture.md` (§3 unowned row; §5.3 replace the "Not yet implemented" paragraph), `docs/ui/ui-ux-spec.md` (§3.4 item 3, §3.8), `docs/adr/0005-coexistence.md` ("Runtime-only": Dismiss), `CHANGELOG.md` (`[Unreleased]` → `### Added`: the four features, one line each)

- [ ] **Step 1: Edit** per spec §7, describing what was built (including the supersede rule, `ignored` resolution, `/readyz` semantics, the stateless fingerprint and the 200-row limit). No private data.
- [ ] **Step 2: Verify** `grep -n "Not yet implemented" docs/architecture.md` → no match; `scripts/dev.sh make lint` → clean.
- [ ] **Step 3: Commit** `docs: describe overwrite notices, moving rules, nft change notices and readiness`.

### Final check (after all tasks)

- [ ] `scripts/dev.sh make lint`, `scripts/dev.sh make cover`, `scripts/dev.sh --priv sh -c 'make itest-build && make itest-run'` all pass.
- [ ] `git diff main --stat` shows no files under `.superpowers/` or `.claude/`, and a grep of the diff for private hostnames, LAN addresses and real usernames finds none.
