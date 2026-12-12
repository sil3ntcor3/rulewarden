# Backup, restore, upgrade test and runbook §4–7: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An operator can back up, restore and upgrade rulewarden from the runbook alone, and a CI
job proves upgrade, backup and restore on a GitHub runner for every PR.

**Architecture:** A small archive format package (`internal/archive`) is shared by both binaries.
Web assembles the archive (`rulewarden backup`) from a compacted database copy and a new
read-only executor socket operation, `export-state`. Restore is offline and per container: web
restores its database (`internal/backup`), the executor restores its own state files
(`internal/executor/restore.go`); neither touches the kernel or the boot file. A new CI job,
`upgrade-restore`, starts from the published `edge`, upgrades to the PR's images, backs up,
wipes, restores twice (same host, rebuilt host) and compares the runner's ruleset.

**Tech Stack:** Go 1.27 (`archive/tar`, `crypto/sha256`, `syscall.Flock`, modernc SQLite),
Playwright 1.66 (TypeScript, Node from `e2e/.nvmrc`), GitHub Actions, Docker Compose.

**Spec:** `docs/superpowers/specs/2026-12-11-ops-and-security-review-design.md` (§4 is this plan;
§5 is PR 2 and out of scope).

## Global Constraints

- All CLAUDE.md invariants. No shell and no string-built commands in product code; web holds no
  capabilities; only confirmed state is persisted; RFC 5737 addresses, `example.com` and users
  `alice`/`bob` only; nothing private in the repo.
- **Neither restore command touches the kernel or the boot file.** The executor's `restore`
  runs before backend detection and never constructs a `Runner`.
- **Web gains no write path into executor state.** `export-state` is read-only.
- **No pending state in an archive.** Backup refuses when the executor has a pending apply or a
  `repair.json`, or when web's store has a pending apply.
- Protocol stays compatible both ways: the `Request` struct gets no new fields (an old executor
  decodes with `DisallowUnknownFields`); `Response` gains only an optional field. A new web
  against an executor without `export-state` fails `backup` with a clear message and writes
  **zero bytes** to stdout.
- Archive members, exactly: `manifest.json` (always first), `web/rulewarden.db`,
  `executor/last-confirmed.rules` (absent when nothing was confirmed), `executor/outcomes.json`.
  `archive.FormatVersion = 1`.
- The archive's database copy has an **empty `sessions` table**; drafts are kept.
- Files written by either restore are mode `0600`, written to a temp file in the target
  directory, fsynced, renamed, then the directory is fsynced.
- `backup` refuses to write to a terminal. Exit codes for `backup` and both `restore`s: 0 done,
  1 refused or failed, 2 usage.
- The exact operator commands (the images' `ENTRYPOINT` is the binary, so `docker compose run`
  takes the subcommand only, while `exec` takes the binary name):
  - `docker compose exec -T web rulewarden backup > rulewarden-<ts>.tar`
  - `docker compose run --rm --no-deps -T web restore [--replace] < rulewarden-<ts>.tar`
  - `docker compose run --rm --no-deps -T executor restore [--replace] < rulewarden-<ts>.tar`
- Kernel-touching steps run only on a GitHub-hosted runner behind the existing guard
  (`CI=true`, `RW_E2E_HOST_OK=1`, `GITHUB_ACTIONS=true`, `RUNNER_ENVIRONMENT=github-hosted`).
  Nothing in this plan runs against the dev host's live ruleset.
- Actions pinned by commit SHA: reuse exactly the pins already in `ci.yml`'s `e2e` job
  (`actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1`,
  `actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0`,
  `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2`). No new actions.
- Go runs only through `scripts/dev.sh` (e.g. `scripts/dev.sh make lint test`). Node runs only in
  `node:26-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818`.
  actionlint via
  `rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667`.
- Coverage: add `internal/archive` and `internal/backup` to `GATED` in the `Makefile` (≥80%).
  New code is test-first.
- Commits: Conventional Commits, author `sil3ntcor3 <11862945+sil3ntcor3@users.noreply.github.com>`,
  ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Add files by explicit
  path; never commit `.superpowers/`.
- Draft PR #12 (`ci/release-hardening`) also edits `ci.yml`. If it merges first, rebase and keep
  both; this plan's job does not depend on the `images` job.

### Plan rulings (refinements of the spec; the docs task writes them back into the spec)

1. **The executor's `restore` always refuses while `pending.json` or `repair.json` exists, even
   with `--replace`,** and says to run `docker compose run --rm executor rollback-pending` first.
   The spec said `--replace` removes the journal; deleting a journal would leave an unconfirmed
   apply live with nothing to roll it back, which breaks invariant 3.
2. **Only `serve` takes the state-directory lock.** `rollback-pending` keeps today's behaviour
   (runbook §1.2 runs it with `docker compose run`); changing it is out of scope.
3. **`outcomes.json` is not filtered on restore.** `auditRestores` only audits executor-actor
   outcomes newer than the `persist.restores_seen` setting, which travels in the same database;
   `Reconcile` acts only on a pending apply, and an archive never has one. Task 7 proves it.

## Review Focus

1. **A truncated or partly written archive** (a backup that failed halfway, a copy cut short):
   both restores refuse with a "corrupt" error and leave the target directory exactly as it was.
   Pinned by `TestExtractTruncatedAtEveryBoundary` (Task 1) and
   `TestRestoreWebFailureLeavesExistingDB` (Task 6).
2. **A large database** (a long audit log, hundreds of MB): backup and restore stream through temp
   files and never hold the database in memory. Pinned by `TestWriteExtractLargeMemberStreams`
   (Task 1).
3. **A fresh install with nothing confirmed yet:** the archive has no
   `executor/last-confirmed.rules`; restore works, and the executor's `restore --replace` removes
   an existing `last-confirmed.rules` instead of keeping a stale one. Pinned by
   `TestCreateWithoutConfirmedState` (Task 5) and `TestRestoreStateReplaceRemovesStaleConfirmed`
   (Task 4).
4. **Upgrading web before the executor** (an executor without `export-state`): `backup` exits 1
   with the "older than this web service" message and writes zero bytes. Pinned by
   `TestCreateOldExecutor` (Task 5) and `TestClientExportStateUnknownOp` (Task 3).
5. **Restore run with the stack up** (someone forgot `docker compose stop` or `--no-deps`): both
   restores refuse, write nothing. Pinned by `TestRestoreStateRefusesWhileLocked` (Task 4) and
   `TestRestoreWebRefusesWhileExecutorAnswers` (Task 6).

---

### Task 1: Archive format (`internal/archive`)

**Files:**
- Create: `internal/archive/archive.go`
- Test: `internal/archive/archive_test.go`
- Modify: `Makefile` (add `internal/archive` to `GATED`)

**Interfaces:**
- Produces:
  ```go
  const FormatVersion = 1
  const ManifestName = "manifest.json"
  const (
      MemberDB            = "web/rulewarden.db"
      MemberLastConfirmed = "executor/last-confirmed.rules"
      MemberOutcomes      = "executor/outcomes.json"
  )
  const MaxManifestBytes = 1 << 20
  const MaxMemberBytes   = 16 << 30
  type Entry struct { Name string `json:"name"`; Size int64 `json:"size"`; SHA256 string `json:"sha256"` } // lowercase hex
  type Manifest struct {
      FormatVersion     int       `json:"format_version"`
      CreatedAt         time.Time `json:"created_at"`
      RulewardenVersion string    `json:"rulewarden_version"`
      SchemaVersion     int       `json:"schema_version"`
      Members           []Entry   `json:"members"`
  }
  type Member struct { Name string; Open func() (io.ReadCloser, error) }
  func Write(w io.Writer, m Manifest, members []Member) (*Manifest, error)
  type Extracted struct { Manifest Manifest; Files map[string]string } // member name -> temp file path
  func (x *Extracted) Remove()                                     // removes temp files still present; ignores missing ones
  func Extract(r io.Reader, dir string, keep ...string) (*Extracted, error)
  var ErrCorrupt = errors.New("archive: corrupt")                  // wrap with detail: fmt.Errorf("%w: …", ErrCorrupt)
  var ErrFormatTooNew = errors.New("archive: made by a newer rulewarden")
  ```
- `Write` fills `m.FormatVersion` and `m.Members` itself (caller sets the other fields). It reads
  each member twice: once to size and hash it, once to stream it after the manifest. If the second
  read differs in size or hash it returns `ErrCorrupt` ("member changed while writing"). Members
  are tar `TypeReg`, mode `0600`, uid/gid 0, `ModTime = m.CreatedAt`; PAX format.
- `Extract` requires `manifest.json` first (≤ `MaxManifestBytes`), rejects a newer
  `format_version` with `ErrFormatTooNew`, and then for every member: rejects non-regular entries,
  names not listed in the manifest, duplicates, absolute names or names containing `..`, and sizes
  over the manifest's or `MaxMemberBytes`. Members in `keep` are streamed to
  `os.CreateTemp(dir, ".restore-*")` (mode 0600) while hashing; others are hashed into
  `io.Discard`. Every member's size and sha256 must match; every manifest entry must be present.
  On any error it removes every temp file it created and returns a wrapped `ErrCorrupt` (or
  `ErrFormatTooNew`). Trailing data after the tar end is ignored.

- [ ] **Step 1: Write the failing tests** in `archive_test.go`:
  - `TestWriteExtractRoundTrip`: three members (one 0 bytes); `Extract(…, keep: MemberDB)` returns
    only `Files[MemberDB]`, its content equals the input, and `Manifest` equals what `Write`
    returned (FormatVersion 1, three entries in input order, correct sizes and hashes).
  - `TestManifestIsFirstMember`: the first tar header name is `manifest.json`.
  - `TestExtractRejects` (table): tampered member byte → `ErrCorrupt`; manifest lists a member
    the tar lacks → `ErrCorrupt`; tar has an unlisted member → `ErrCorrupt`; duplicate member;
    `../x` and `/x` names; a symlink entry; manifest not first; manifest over 1 MiB;
    `format_version: 2` → `ErrFormatTooNew`. Each case asserts `os.ReadDir(dir)` is empty after.
  - `TestExtractTruncatedAtEveryBoundary`: a valid archive cut at each 512-byte boundary and
    at len-1 → error, and `dir` is empty.
  - `TestWriteDetectsChangedMember`: an `Open` that returns different bytes on the second call →
    `ErrCorrupt`.
  - `TestWriteExtractLargeMemberStreams`: a 64 MiB member produced by a lazy reader
    (`io.LimitReader` over a repeating source) round-trips; extract output hash matches.
  - `TestRemoveIgnoresRenamed`: rename one extracted file away, `Remove()` does not fail and
    removes the rest.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/archive/` — Expected: FAIL (package has no
  non-test files / undefined: Write).
- [ ] **Step 3: Implement** `internal/archive/archive.go` per the Interfaces block.
- [ ] **Step 4: Run** `scripts/dev.sh go test -cover ./internal/archive/` — Expected: PASS, coverage ≥ 80%.
- [ ] **Step 5: Add** `internal/archive` to `GATED` in the `Makefile`; run `scripts/dev.sh make lint` — Expected: no findings.
- [ ] **Step 6: Commit** `feat(archive): backup archive format with a hashed manifest`.

### Task 2: Store support for backups (`internal/store`)

**Files:**
- Modify: `internal/store/backup.go`, `internal/store/migrate.go`
- Test: `internal/store/backup_test.go` (create)

**Interfaces:**
- Produces:
  ```go
  func (s *Store) Backup(ctx context.Context, destPath string) error  // unchanged signature; now also empties sessions in the copy
  func LatestSchemaVersion() (int, error)                            // highest embedded migration version
  func CheckBackupFile(ctx context.Context, path string) (int, error) // integrity_check, then MAX(schema_migrations.version); never migrates or writes
  ```
- `Backup`, after `VACUUM INTO`: open the copy on a single connection with
  `_pragma=secure_delete(1)&_pragma=journal_mode(DELETE)`, run `DELETE FROM sessions`, close, then
  chmod 0600. On any error remove `destPath`. Update the doc comment ("…with the sessions table
  emptied, so a restore never brings back live sessions").
- `CheckBackupFile` opens `file:<path>?mode=ro` (reject paths containing `?` or `#`, as `Open`
  does), requires `PRAGMA integrity_check` to return exactly `ok`, and returns the schema version.
  It returns `ErrInvalid`-wrapped errors.

- [ ] **Step 1: Write the failing tests**:
  - `TestBackupEmptiesSessions`: a store with user `alice`, one session and one draft → `Backup`
    → `CheckBackupFile` returns the live `SchemaVersion`; opening the copy with `Open` shows 0
    sessions, user `alice` present, the draft present; the source still has its session; the
    copy's mode is `0600`; no `-wal`/`-journal` file next to the copy.
  - `TestBackupRefusesExistingDestination`: an existing `destPath` → error, file unchanged.
  - `TestLatestSchemaVersion`: equals the version an `Open`ed fresh store reports.
  - `TestCheckBackupFileRejects`: a non-SQLite file → error; a path with `?` → error; a valid copy
    with its last page overwritten with zeros → error (integrity check).
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/store/ -run 'Backup|LatestSchema|CheckBackup'` — Expected: FAIL.
- [ ] **Step 3: Implement** the three functions.
- [ ] **Step 4: Run** `scripts/dev.sh go test ./internal/store/` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(store): backups drop sessions; check a backup's schema and integrity`.

### Task 3: The `export-state` socket operation (`internal/executor`)

**Files:**
- Modify: `internal/executor/proto.go`, `internal/executor/server.go`, `internal/executor/client.go`
- Create: `internal/executor/export.go`
- Test: `internal/executor/export_test.go`

**Interfaces:**
- Produces:
  ```go
  const OpExportState = "export-state"
  type ExportState struct {
      LastConfirmed string `json:"last_confirmed"`           // last-confirmed.rules, "" when nothing was confirmed
      HasConfirmed  bool   `json:"has_confirmed"`
      OutcomesJSON  string `json:"outcomes_json"`            // json.Marshal of the engine's recent outcomes; "[]" when none
      Pending       bool   `json:"pending"`                  // an apply awaits confirmation or repair.json exists
      PendingWhat   string `json:"pending_what,omitempty"`   // "apply <id> by <actor>" or "hook repair"
      StateHash     string `json:"state_hash"`               // hex sha256(LastConfirmed + "\x00" + OutcomesJSON)
      LatestOutcome string `json:"latest_outcome,omitempty"` // ApplyID of the newest outcome
  }
  // Response gains: Export *ExportState `json:"export,omitempty"`
  func (e *Engine) ExportState(ctx context.Context) (*ExportState, error) // holds e.mu; reads files only; never calls the Runner
  func (c Client) ExportState(ctx context.Context) (*ExportState, error)
  func IsUnknownOp(err error) bool // true for an *Error with CodeBadRequest whose message starts with "unknown op"
  ```
- `ExportState` works in read-only mode too. `Request` is unchanged.
- Add the row to `docs/architecture.md`'s op table in Task 9, not here.

- [ ] **Step 1: Write the failing tests** in `export_test.go` (use the package's existing fake
  runner from `engine_test.go`):
  - `TestExportStateEmpty`: new engine, empty state dir → `HasConfirmed=false`,
    `LastConfirmed=""`, `OutcomesJSON="[]"`, `Pending=false`, `LatestOutcome=""`, and
    `StateHash` = sha256 of `"\x00[]"`.
  - `TestExportStateAfterConfirm`: apply + confirm through the engine → `LastConfirmed` equals the
    file's bytes, `LatestOutcome` = the confirm's `ApplyID`, `OutcomesJSON` unmarshals to the
    engine's recent outcomes; the fake runner records no `Save`/`Restore` call during
    `ExportState`.
  - `TestExportStatePending`: an apply not yet confirmed → `Pending=true`, `PendingWhat` contains
    the apply ID.
  - `TestExportStateRepairRecord`: a `repair.json` written with `Journal.WriteRepair` →
    `Pending=true`, `PendingWhat == "hook repair"`.
  - `TestExportStateHashChanges`: hash differs after one more outcome is recorded.
  - `TestServerExportState`: `Server.dispatch` with `Op: OpExportState` → `OK` and `Export` set.
  - `TestClientExportStateUnknownOp`: a Unix-socket test server that answers
    `{"ok":false,"error":{"code":"bad_request","message":"unknown op \"export-state\""}}` →
    `Client.ExportState` errors and `IsUnknownOp(err)` is true; `IsUnknownOp` is false for a
    `CodePending` error and for `nil`.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/executor/ -run ExportState` — Expected: FAIL (undefined).
- [ ] **Step 3: Implement** the op, the engine method, dispatch case, client method and `IsUnknownOp`.
- [ ] **Step 4: Run** `scripts/dev.sh go test ./internal/executor/` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(executor): read-only export-state operation for backups`.

### Task 4: Executor state lock and `restore` (`internal/executor`, `cmd/rulewarden-executor`)

**Files:**
- Create: `internal/executor/restore.go`, `cmd/rulewarden-executor/restore.go`
- Modify: `cmd/rulewarden-executor/main.go` (dispatch `restore` before backend detection; `serve`
  takes the lock; usage strings)
- Test: `internal/executor/restore_test.go`, `cmd/rulewarden-executor/restore_test.go`

**Interfaces:**
- Consumes: `archive.Extract`, `archive.MemberLastConfirmed`, `archive.MemberOutcomes` (Task 1).
- Produces:
  ```go
  var ErrStateDirLocked = errors.New("the executor is running: stop the stack first (docker compose stop)")
  var ErrStateNotEmpty  = errors.New("the executor's state directory already holds data: pass --replace to overwrite it")
  var ErrJournalPresent = errors.New("an unconfirmed apply or hook repair is journalled in the state directory: run `docker compose run --rm executor rollback-pending` first")
  func LockStateDir(dir string) (release func(), err error) // flock(LOCK_EX|LOCK_NB) on dir/.lock (0600); ErrStateDirLocked when held
  func RestoreState(stateDir string, r io.Reader, replace bool) (*archive.Manifest, error)
  ```
  In `cmd/rulewarden-executor/restore.go`: `func restoreCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int`
  (flags: `--replace`; reads `RULEWARDEN_STATE_DIR`, default `/var/lib/rulewarden-executor`).
- `RestoreState` order: take the lock (non-blocking); refuse `ErrJournalPresent` if
  `pending.json` or `repair.json` exists (even with `replace`); refuse `ErrStateNotEmpty` if
  `last-confirmed.rules` or `outcomes.json` exists and `!replace` (`.lock` does not count);
  `archive.Extract(r, stateDir, MemberLastConfirmed, MemberOutcomes)`; validate (outcomes parse as
  `[]Outcome`, ≤ 64 MiB; last-confirmed parses with `rules.ParseLive`); move each into place with
  `writeFileAtomic(…, 0o600)`; if the archive has no last-confirmed and `replace`, remove the
  existing one; release the lock. Any failure before the first write leaves the directory
  unchanged. It takes no `Runner`.
- `restoreCmd` prints `restored the executor state from an archive made <created_at> by rulewarden <version>`
  on success; on error prints the error to stderr and returns 1; bad flags return 2.
- `run()` in `main.go`: after `MkdirAll(stateDir)`, `serve` calls `LockStateDir` and returns
  `fmt.Errorf("state directory %s: %w", stateDir, err)` on failure; `rollback-pending` does not
  lock (plan ruling 2). Usage line: `serve, rollback-pending, restore, status or version`.

- [ ] **Step 1: Write the failing tests**:
  - `TestRestoreStateIntoEmptyDir`: archive (built with `archive.Write`) with both members →
    files exist, mode 0600, contents equal; no `.restore-*` left in the dir.
  - `TestRestoreStateRefusesNonEmpty`: existing `outcomes.json` → `ErrStateNotEmpty`, file unchanged.
  - `TestRestoreStateReplace`: same with `replace=true` → new contents.
  - `TestRestoreStateReplaceRemovesStaleConfirmed`: existing `last-confirmed.rules`, archive
    without it, `replace=true` → the file is gone.
  - `TestRestoreStateRefusesJournal` (table: `pending.json`, `repair.json`) with `replace=true` →
    `ErrJournalPresent`, nothing changed.
  - `TestRestoreStateRefusesWhileLocked`: `LockStateDir` held by the test → `ErrStateDirLocked`.
  - `TestRestoreStateTamperedWritesNothing`: one byte changed in `outcomes.json` →
    `errors.Is(err, archive.ErrCorrupt)`, directory listing identical to before.
  - `TestRestoreStateRejectsBadContent`: valid hashes but `outcomes.json` = `{` → error, nothing written.
  - `TestLockStateDirReleases`: lock, release, lock again succeeds.
  - `TestRestoreCmd` (cmd package): `--replace` parsed; unknown flag → 2; tampered stdin → 1 with
    "corrupt" on stderr; success → 0 and the message above. Point `RULEWARDEN_STATE_DIR` at
    `t.TempDir()` with `t.Setenv`.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/executor/ ./cmd/rulewarden-executor/ -run 'Restore|Lock'` — Expected: FAIL.
- [ ] **Step 3: Implement** `restore.go` (both), the `main.go` dispatch (handle `restore` next to
  `version`, before the socket and backend code) and the `serve` lock.
- [ ] **Step 4: Run** `scripts/dev.sh make test` — Expected: PASS.
- [ ] **Step 5: Run** `scripts/integration.sh` (throwaway netns) only if `sudo -n true` succeeds;
  never enter or ask for a password. Expected: PASS and the `internal/executor` gate ≥ 80%. If
  sudo would prompt, skip it, say so in the report, and rely on CI's `integration` job.
- [ ] **Step 6: Commit** `feat(executor): offline restore of the executor state; serve locks its state directory`.

### Task 5: Web `backup` (`internal/backup`, `cmd/rulewarden`)

**Files:**
- Create: `internal/backup/backup.go`, `cmd/rulewarden/backup.go`
- Modify: `cmd/rulewarden/main.go` (dispatch, usage comment and unknown-command message), `Makefile`
  (add `internal/backup` to `GATED`)
- Test: `internal/backup/backup_test.go`, `cmd/rulewarden/backup_test.go`

**Interfaces:**
- Consumes: `archive.Write` (Task 1), `Store.Backup`, `Store.SchemaVersion`, `Store.PendingApply`
  (Task 2 / existing), `executor.ExportState`, `executor.IsUnknownOp` (Task 3).
- Produces:
  ```go
  type Exporter interface { ExportState(ctx context.Context) (*executor.ExportState, error) }
  type Deps struct {
      Store   *store.Store
      Exec    Exporter
      Version string
      TempDir string           // where the database copy goes; the CLI passes cfg.DataDir
      Now     func() time.Time // default time.Now
  }
  var ErrPending      = errors.New("an apply or hook repair is in progress")
  var ErrChanged      = errors.New("state changed during backup, run it again")
  var ErrOldExecutor  = errors.New("the executor does not support backups (it is older than this web service): upgrade it first")
  func Create(ctx context.Context, d Deps, w io.Writer) (*archive.Manifest, error)
  ```
  In `cmd/rulewarden/backup.go`: `func backupCmd(args []string, stdout io.Writer, stderr io.Writer, stdoutIsTerminal bool) int`;
  `main` passes `isTerminal(os.Stdout)` (`Stat().Mode()&os.ModeCharDevice != 0`).
- `Create` order: (1) `ExportState` — `IsUnknownOp` → `ErrOldExecutor`; `Pending` → `ErrPending`
  with `PendingWhat` and "confirm it or roll it back, then run the backup again"; (2)
  `Store.PendingApply` found → `ErrPending` likewise; (3) `Store.Backup` to
  `<TempDir>/.backup-<16 random hex>.db`, removed by `defer` on every path; (4) `ExportState`
  again — pending, or a different `StateHash` or `LatestOutcome` → `ErrChanged`; (5)
  `archive.Write` with members DB (from the temp file), last-confirmed (only if `HasConfirmed`)
  and outcomes, manifest `CreatedAt = Now().UTC()`, `RulewardenVersion = Version`,
  `SchemaVersion = Store.SchemaVersion`. Nothing is written to `w` before step 5.
- `backupCmd`: any argument → usage, 2; `stdoutIsTerminal` → stderr
  `refusing to write the backup to a terminal: redirect it to a file, for example > rulewarden-backup.tar`, 1;
  otherwise opens config, store and `executor.Client{Path: cfg.Socket}` like `recoverCmd`, runs
  `Create`, prints `backup written: <n> members, schema <v>` to **stderr** on success.

- [ ] **Step 1: Write the failing tests** (`internal/backup/backup_test.go`, real store in
  `t.TempDir()`, a fake `Exporter` returning scripted `ExportState`s per call):
  - `TestCreate`: user `alice` with a session; fake export with a confirmed ruleset (RFC 5737
    rule) and two outcomes → `archive.Extract` of the output has all three members; the DB member
    passes `store.CheckBackupFile` and has 0 sessions; manifest `SchemaVersion` matches; the
    executor members equal the export's strings; no `.backup-*` file left in `TempDir`.
  - `TestCreateWithoutConfirmedState`: `HasConfirmed=false` → no `executor/last-confirmed.rules`
    member; outcomes member present.
  - `TestCreateRefusesExecutorPending`: first export `Pending` → `ErrPending`, `w` empty, no temp file.
  - `TestCreateRefusesStorePending`: store has a pending apply → `ErrPending`, `w` empty.
  - `TestCreateDetectsChange` (table: second export has another hash; another `LatestOutcome`;
    `Pending`) → `ErrChanged`, `w` empty, no temp file.
  - `TestCreateOldExecutor`: exporter returns `&executor.Error{Code: CodeBadRequest, Message: "unknown op \"export-state\""}`
    → `ErrOldExecutor`, `w` empty.
  - `TestBackupCmdRefusesTerminal` and `TestBackupCmdUsage` (cmd package): exit 1 with "terminal"
    on stderr and nothing on stdout; any extra arg → 2.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/backup/ ./cmd/rulewarden/ -run 'Create|BackupCmd'` — Expected: FAIL.
- [ ] **Step 3: Implement** `Create`, `backupCmd` and the dispatch.
- [ ] **Step 4: Run** `scripts/dev.sh go test -cover ./internal/backup/ ./cmd/rulewarden/` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(web): rulewarden backup writes one archive of web and executor state`.

### Task 6: Web `restore` (`internal/backup`, `cmd/rulewarden`)

**Files:**
- Create: `internal/backup/restore.go`, `cmd/rulewarden/restore.go`
- Modify: `cmd/rulewarden/main.go` (dispatch, usage)
- Test: `internal/backup/restore_test.go`, `cmd/rulewarden/restore_test.go`

**Interfaces:**
- Consumes: `archive.Extract`, `archive.ErrCorrupt` (Task 1); `store.LatestSchemaVersion`,
  `store.CheckBackupFile` (Task 2); `Create` (Task 5, tests only).
- Produces:
  ```go
  type Peer interface { Status(ctx context.Context) (*executor.Status, error) }
  var ErrPeerRunning = errors.New("the executor is running: stop the stack first (docker compose stop)")
  var ErrNotEmpty    = errors.New("the data directory already holds a database: pass --replace to overwrite it")
  var ErrTooNew      = errors.New("the archive was made by a newer rulewarden: install that version or newer to restore it")
  func RestoreWeb(ctx context.Context, r io.Reader, dataDir string, replace bool, peer Peer) (*archive.Manifest, error)
  ```
  In `cmd/rulewarden/restore.go`: `func restoreCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int`
  (flag `--replace`; peer is `executor.Client{Path: cfg.Socket, Timeout: 2 * time.Second}`).
- `RestoreWeb` order: `peer.Status` succeeds → `ErrPeerRunning`; `rulewarden.db` (or its `-wal`)
  exists and `!replace` → `ErrNotEmpty`; `Extract(r, dataDir, MemberDB)`; manifest
  `SchemaVersion > LatestSchemaVersion()` → `ErrTooNew`; `CheckBackupFile(temp)` must equal the
  manifest's `SchemaVersion` (else `ErrCorrupt`); with `replace`, remove `rulewarden.db`,
  `rulewarden.db-wal`, `rulewarden.db-shm`; rename the temp file to `rulewarden.db`, chmod 0600,
  fsync `dataDir`. It never touches `dataDir/tls`. On error, temp files are removed and the
  existing database is untouched (removal happens only after every check passed).
- `restoreCmd` prints `restored the web database from an archive made <created_at> by rulewarden <version>; start the stack with docker compose up -d`.

- [ ] **Step 1: Write the failing tests**:
  - `TestRestoreWebRoundTrip`: `Create` from a store with `alice`, a confirmed version and a
    draft → `RestoreWeb` into an empty dir → `store.Open` works, `alice` and the version and draft
    exist, no sessions, file mode 0600, `tls/` untouched (pre-create `tls/cert.pem`).
  - `TestRestoreWebRefusesNonEmpty` and `TestRestoreWebReplace` (replace also removes stale
    `-wal`/`-shm` files created by the test).
  - `TestRestoreWebRefusesWhileExecutorAnswers`: peer returns a status → `ErrPeerRunning`, dir unchanged.
  - `TestRestoreWebRefusesNewerSchema`: archive whose manifest says `LatestSchemaVersion()+1`
    (build with `archive.Write`) → `ErrTooNew`.
  - `TestRestoreWebSchemaMismatch`: manifest says 1, DB is at the latest → `ErrCorrupt`.
  - `TestRestoreWebFailureLeavesExistingDB`: existing DB, `replace=true`, tampered archive →
    `ErrCorrupt`, existing DB bytes identical, no `.restore-*` left.
  - `TestRestoreCmd` (cmd package): `RULEWARDEN_DATA_DIR` and `RULEWARDEN_SOCKET` (a path nothing
    listens on) via `t.Setenv`; success → 0; second run without `--replace` → 1 with "--replace".
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/backup/ ./cmd/rulewarden/ -run Restore` — Expected: FAIL.
- [ ] **Step 3: Implement** `RestoreWeb`, `restoreCmd` and the dispatch.
- [ ] **Step 4: Run** `scripts/dev.sh make lint cover` — Expected: PASS; gate shows `internal/archive` and `internal/backup` ≥ 80%.
- [ ] **Step 5: Commit** `feat(web): offline restore of the web database`.

### Task 7: Restore causes no spurious reconcile or audit events (`internal/web`)

**Files:**
- Test: `internal/web/restore_reconcile_test.go` (create; test-only, plan ruling 3)

**Interfaces:**
- Consumes: `Store.Backup` (Task 2), `Server.Reconcile`, `Server.ScanDrift`, `fakeExec`
  (`handlers_test.go`).

- [ ] **Step 1: Write the test** `TestRestoredStateReconcilesQuietly`: with the existing test
  server helpers, apply and confirm one rule as `alice` (fakeExec), let `Reconcile` run once, and
  give `fakeExec.recent` a confirmed outcome by `alice` plus a `restored` outcome by `executor`
  that is already audited (run `Reconcile` so `persist.restores_seen` covers it). Back the store up
  with `Store.Backup`, open the copy with `store.Open` (as a restored host would), build a new
  server on the copy with a fakeExec holding the same `recent` and live text, then call
  `Reconcile` and `ScanDrift`. Assert: the audit row count, the applies rows and the open drift
  events are identical before and after.
- [ ] **Step 2: Run** `scripts/dev.sh go test ./internal/web/ -run RestoredState` — Expected: PASS.
  This test pins existing behaviour; to prove it can fail, temporarily delete the
  `persist.restores_seen` row in the copy and confirm the test fails with an extra
  `persist.restored` audit row, then restore the test.
- [ ] **Step 3: Commit** `test(web): a restored host reconciles without new audit events`.

### Task 8: Playwright upgrade-and-restore project (`e2e/`)

**Files:**
- Create: `e2e/lib/install.ts`, `e2e/lib/compose.ts`, `e2e/lib/compose.test.ts`,
  `e2e/playwright.upgrade.config.ts`, `e2e/upgrade/u1-install.spec.ts`,
  `e2e/upgrade/u2-verify.spec.ts`, `e2e/upgrade/u3-pending-backup.spec.ts`,
  `e2e/upgrade/u4-cleanup.spec.ts`
- Modify: `e2e/specs/01-install.spec.ts` (use `installAdmin`), `e2e/README.md`

**Interfaces:**
- Consumes: `login`, `loadCreds`, `saveCreds` (`lib/session.ts`); `ensureRwInput`, `addRule`,
  `applyDraft`, `confirmApply`, `rollbackIfPending`, `cleanupAfterEach`, `revertToBootstrap`,
  `rwInputLeftover`, `removeRwInputViaUi`, `liveChainOrEmpty`, `gotoSettled` (`lib/draft.ts`);
  `assertRunnerHost` (`lib/host.ts`).
- Produces:
  ```ts
  // lib/install.ts — moved unchanged from 01-install: webLogRecords, logValue, randomPassword
  export async function installAdmin(page: Page): Promise<Creds>; // setup token + fingerprint check + TOTP enrol + sign out + login; saves creds
  // lib/compose.ts
  export interface ComposeResult { status: number | null; stdout: Buffer; stderr: string }
  export function compose(args: string[], run?: SpawnLike): ComposeResult; // assertRunnerHost(); spawnSync('docker', ['compose', ...args], { cwd: repoRoot }); fixed argv, no shell
  // .auth/upgrade.json (written by u1, read by u2): { versionId: number; applyEvents: number }
  ```
- `playwright.upgrade.config.ts`: same as `playwright.config.ts` but `testDir: 'upgrade'`. The
  default config's `testDir: 'specs'` keeps these out of the `e2e` job.
- Rule used throughout: `{ src: '192.0.2.10/32', target: 'ACCEPT' }` in `RW-INPUT`; live line
  `-A RW-INPUT -s 192.0.2.10/32 -j ACCEPT`.
- Specs (each starts with `assertRunnerHost()` through the helpers it calls):
  - **u1-install**: `installAdmin`; `ensureRwInput`; `addRule`; `applyDraft({comment: 'upgrade test rule', timer: 60})`;
    `confirmApply` → `versionId`; count `/audit?q=apply.` rows → `applyEvents`; write `.auth/upgrade.json` (0600).
  - **u2-verify** (run several times; env `RW_EXPECT_RESTORED` = `'0'` or `'1'`): `login`;
    `/history/<versionId>` heading `Version v<versionId>` and the rule in the diff; live chain
    contains the rule line; `/audit` shows `Chain verified`; `/audit?q=apply.` row count equals
    `applyEvents`; `/audit?q=persist.restored` row count equals `RW_EXPECT_RESTORED`; after a drift
    scan has run since start-up (read `Server.Start`/`driftInterval` and use the `/drift` page's
    manual check if there is one), no text matching `/differ from the last confirmed version/`.
  - **u3-pending-backup**: `test.afterEach(cleanupAfterEach)`; `login`; `addRule` with
    `192.0.2.11/32`; `applyDraft({timer: 120})`; `compose(['exec', '-T', 'web', 'rulewarden', 'backup'])`
    → status 1, `stdout.length === 0`, stderr matches `/in progress/`; then `rollbackIfPending`.
  - **u4-cleanup**: as `specs/05-revert.spec.ts`: `revertToBootstrap`, remove leftovers through
    the UI, `expect(rwInputLeftover()).toBe(false)`.

- [ ] **Step 1: Write the failing unit test** `lib/compose.test.ts` (node:test): with runner env
  unset, `compose(['ps'], fake)` throws `refusing to touch the host firewall` and `fake` is not
  called; with the four env vars set, `fake` receives `('docker', ['compose', 'ps'], {cwd: <repo root>})`.
- [ ] **Step 2: Run** in the Node container: `docker run --rm -v "$PWD/e2e:/e2e" -w /e2e node:26-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818 npm run unit` — Expected: FAIL (cannot find `compose.ts`).
- [ ] **Step 3: Implement** `install.ts` (move the helpers, `01-install.spec.ts` becomes a thin
  call that keeps its assertions), `compose.ts`, the config and the four specs.
- [ ] **Step 4: Run** `npm run unit` and `npx tsc --noEmit -p .` (or the project's type-check
  route if `tsconfig.json` exists) in the Node container — Expected: PASS, no type errors.
  `npx playwright test --list -c playwright.upgrade.config.ts` lists the four upgrade specs and
  `npx playwright test --list` lists only `specs/`. Do **not** run the specs locally.
- [ ] **Step 5: Document** in `e2e/README.md`: the upgrade project, that it runs only in the
  `upgrade-restore` job, and the order the job runs the specs.
- [ ] **Step 6: Commit** `test(e2e): Playwright project for the upgrade and restore job`.

### Task 9: CI job `upgrade-restore` (`.github/workflows/ci.yml`)

**Files:**
- Modify: `.github/workflows/ci.yml` (new job after `e2e`)

**Interfaces:**
- Consumes: Task 8's config and specs; `scripts/e2e-ruleset.sh`, `scripts/e2e-inspect.sh`;
  the CLI commands from Global Constraints.

Job settings: `runs-on: ubuntu-latest`, `timeout-minutes: 30`, `permissions: contents: read`,
same triggers as `e2e`. A job-level `env` sets `CI: "true"`, `RW_E2E_HOST_OK: "1"`,
`RW_BASE_URL: https://127.0.0.1:9473`. Every `run` uses `set -eu`. Steps, in order (names are
the decisions; the builder writes the YAML):

1. **Checkout** (pinned SHA).
2. **Refuse off a hosted runner:** fail unless `GITHUB_ACTIONS=true` and
   `RUNNER_ENVIRONMENT=github-hosted`.
3. **Find the edge commit:** `docker pull` both `edge` images; read
   `org.opencontainers.image.revision` from each with `docker inspect`; fail unless both are the
   same 40-hex SHA; `git fetch --no-tags --depth=1 origin <sha>`;
   `git show <sha>:docker-compose.yml > "$RUNNER_TEMP/edge/docker-compose.yml"`. Docker Hub
   unreachable fails the job.
4. **Build the PR images** as `:dev` (same commands as `e2e`).
5. **Configure** `.env` as `e2e` does, but `RULEWARDEN_VERSION=edge`.
6. **Save the baseline ruleset** (`scripts/e2e-ruleset.sh save "$RUNNER_TEMP/baseline.rules"`; step id `baseline`).
7. **Start edge:** `docker compose --project-directory "$GITHUB_WORKSPACE" -f "$RUNNER_TEMP/edge/docker-compose.yml" up -d --wait`.
8. **Node setup and e2e dependencies** (as `e2e`, including `npm run unit`).
9. **Install on edge:** `npx playwright test -c playwright.upgrade.config.ts upgrade/u1-install.spec.ts`.
10. **Upgrade:** set `RULEWARDEN_VERSION=dev` in `.env`; `docker compose up -d --wait`; then
    `sh scripts/e2e-inspect.sh` and assert `docker compose exec -T web rulewarden version` prints
    the same as `docker run --rm sil3ntcor3/rulewarden:dev version` (proves the upgrade took).
11. **Verify after upgrade:** u2 with `RW_EXPECT_RESTORED=0`.
12. **Back up and check the archive:** `docker compose exec -T web rulewarden backup > "$RUNNER_TEMP/rw.tar"`;
    `chmod 600`; `tar -tf` lists exactly the four members with `manifest.json` first;
    `tar -xOf … manifest.json | jq -e '.format_version == 1'`; extract the DB to a temp dir and
    `python3 -I -c` (sqlite3, path as `argv[1]`) asserts `SELECT COUNT(*) FROM sessions` is 0 and
    `users` is ≥ 1.
13. **Make a tampered copy:** extract to `$RUNNER_TEMP/tamper/`, append one byte to
    `executor/outcomes.json`, re-tar with `manifest.json` first into `$RUNNER_TEMP/rw-tampered.tar`.
14. **Save the pre-wipe ruleset** (`e2e-ruleset.sh save "$RUNNER_TEMP/before-wipe.rules"`).
15. **Wipe:** `docker compose down -v`.
16. **Negative restores:** both `restore`s from the tampered copy must exit 1 (use `if … ; then exit 1; fi`).
17. **Same-host restore:** `docker compose run --rm --no-deps -T web restore < rw.tar` and the
    same for `executor`; then both again **without** `--replace` must exit 1; then both with
    `--replace` succeed.
18. **Start and compare:** `docker compose up -d --wait`;
    `sudo iptables-save | sh scripts/e2e-ruleset.sh compare "$RUNNER_TEMP/before-wipe.rules"`.
19. **Verify after same-host restore:** u2 with `RW_EXPECT_RESTORED=0`.
20. **Wipe again:** `docker compose down -v`.
21. **Simulate a rebuilt host (runner only):** repeat the step-2 guard inline, then exactly
    `sudo iptables -D INPUT -j RW-INPUT`, `sudo iptables -F RW-INPUT`, `sudo iptables -X RW-INPUT`;
    then fail if `sudo iptables -S` still shows any `-N RW-` chain or `-j RW-` rule. No helper
    script: the step lives only in this job.
22. **Rebuilt-host restore:** both restores (no `--replace`; the volumes are new), `up -d --wait`,
    then compare with `before-wipe.rules` (the start-up restore must have put the chain and hook
    back exactly).
23. **Verify after rebuilt-host restore:** u2 with `RW_EXPECT_RESTORED=1`.
24. **Backup refused while pending:** u3.
25. **Clean up:** u4.
26. **Compare with the baseline** (`if: always() && steps.baseline.conclusion == 'success'`).
27. **On failure:** `docker compose logs --no-color > compose.log`; upload `e2e/test-results/`
    and `compose.log` as `upgrade-restore-failure`, 7 days (pinned SHA).

- [ ] **Step 1: Write the job.**
- [ ] **Step 2: Run** actionlint in its container against `.github/workflows/ci.yml` — Expected: no findings.
- [ ] **Step 3: Commit** `ci: upgrade-restore job proves upgrade, backup and restore on a runner`.
- [ ] **Step 4:** The job runs for the first time when the controller pushes the branch (with the
  maintainer's OK). If step 22's compare fails only on rule order, read ADR-0004 and
  `persist.RestoreChangeSet` before changing either side, and record a ruling.

### Task 10: Runbook §4–7 and the other docs

**Files:**
- Modify: `docs/operations-runbook.md` (replace the four placeholder headings at §4–§7),
  `docs/architecture.md` (op table), `README.md` (Quick start: one line pointing to runbook §5 and
  §6), `CHANGELOG.md` (Unreleased → Added), `docs/superpowers/specs/2026-12-11-ops-and-security-review-design.md`
  (§4.2 commands and the three plan rulings)

Content, written from the code as built (headings drop "(Phase 3)"):

- **§4 Install:** Docker Hub and from source, matching the README (same `.env` steps,
  `RULEWARDEN_VERSION`); first login with the setup token from `docker compose logs web` and the
  fingerprint check; TLS (`RULEWARDEN_TLS_CERT`/`KEY`, mounted read-only); `RULEWARDEN_FOREIGN_EDITS`;
  `RULEWARDEN_PERSIST` and the `iptables-persistent` package; ufw/firewalld → §1.6; the legacy
  backend overlay; then §7's checks.
- **§5 Upgrade:** the five steps of spec §4.4; refresh `docker-compose.yml` from the release being
  installed when it changed (the README's fetch command, pinned to the tag); why no apply may be
  pending (SIGTERM rolls it back, ADR-0003); rolling back an upgrade = restore the step-2 backup
  with the old `RULEWARDEN_VERSION` (no downgrade path; a newer schema is refused).
- **§6 Backup and restore:** the backup command; what is in the archive and what is not (`.env`,
  the self-signed TLS certificate: a restored host makes a new one, so the fingerprint changes;
  live sessions); sensitivity per spec §4.3 (0600, apart from `.env`, both needed); the refusals
  (pending, state changed, terminal, older executor); a host cron line that writes a dated file
  with `umask 077`; restore (stack stopped, `--no-deps`, both commands, `--replace`, the journal
  refusal and `rollback-pending`); what happens next on a rebuilt host (start-up restore,
  ADR-0004), on the same host (drift if the live rules differ), and the boot file being rewritten
  at the next confirm or adopt.
- **§7 Health checks and logs:** `docker compose ps` (health), `/healthz`,
  `docker compose exec executor rulewarden-executor status`, the JSON log fields worth watching
  (`component`, `level`, `msg`, `apply_id`; take the list from the code's log calls), the drift and
  boot-file warnings in the UI, where the audit log goes (§3).
- **architecture.md:** add `| export-state | — | last confirmed state, outcomes, pending flag, state hash, latest outcome ID (read-only; used by backup) |`.
- **CHANGELOG:** one Added entry for backup/restore and one for the `upgrade-restore` job.
- **Spec:** correct the three commands in §4.2 to the Global Constraints forms and add a
  "Plan rulings" note with rulings 1–3.

- [ ] **Step 1: Write the docs.**
- [ ] **Step 2: Check** every command in §4–§7 against the code (`main.go` dispatch of both
  binaries, `docker-compose.yml`, `.env.example`) and that §1.2 and §6 agree on `rollback-pending`.
- [ ] **Step 3: Commit** `docs: runbook install, upgrade, backup and restore, health checks`.
