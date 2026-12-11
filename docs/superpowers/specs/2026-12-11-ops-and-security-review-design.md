# Design: operations runbook, backup and restore, and the security review (Phase 3, item 7)

Status: draft for the maintainer's approval. Date: 2026-12-11.

## 1. Intent

This is the last Phase 3 item before v1.0.0. When it is done, an operator can do the following
from the docs alone, and CI proves the procedures still work on every PR:

- install rulewarden;
- upgrade it;
- back it up and restore it;
- check its health.

The project's security claims are then checked one by one against the code. The checklist in
`docs/threat-model.md` §5 is ticked with evidence that keeps running, and the result is
written down.

## 2. Decisions taken with the maintainer

- **Upgrade and backup/restore are proven on a GitHub runner, automatically, on every PR.**
  They are never proven on a real host. This is the same rule as the E2E suite.
- **Backups are on demand only.** No built-in schedule. The operator runs the command, or puts
  it in host cron; the runbook gives the line.
- **Two PRs, operations first.** PR 1 is backup and restore, the CI job, and runbook §4–7.
  PR 2 is the security review. It runs after PR 1, so it covers the backup code and the
  finished tree.
- **Security review handling in a public repo:**
  - Serious findings are fixed before anything about them is written down.
  - `docs/security-review.md` records what was checked, the evidence, what was fixed, and the
    accepted risks with their reasons.
  - Anything not fixed goes into an unpublished draft GitHub security advisory. Publishing it is
    the maintainer's call.
- **No web scanner (OWASP ZAP).** A route-walking header test covers what it would mostly find.

## 3. Goals, non-goals, anti-goals

**Goals**

- A `backup` and a `restore` that keep everything needed to bring a host's rulewarden back:
  users, 2FA enrolments, versions, audit log, settings and the executor's confirmed state.
- Runbook §4 install, §5 upgrade, §6 backup and restore, §7 health checks and logs. Each is
  written from what the code does.
- A CI job that does a real upgrade from the last published `edge` and a real backup, wipe and
  restore, then checks that nothing was lost.
- Every threat in the threat model is mapped to a test or a configuration check.
- §5 is ticked, each box backed by a check that keeps running where that is cheap.

**Non-goals**

- Scheduled backups, retention or off-host copies. Host tools do that; the runbook shows cron.
- Encrypting the archive. See §4.3 for why it is still safe to keep.
- Restoring onto a different architecture's data format. The archive is portable; SQLite is
  architecture-independent.
- Point-in-time restore of the kernel ruleset. Restore puts data back; the existing start-up
  rules decide what the kernel does.
- A downgrade path. Restore refuses an archive from a newer schema.

**Anti-goals** (failures even if the code "works")

- **Restore changes the firewall on its own on a host that has rules.** Only confirmed state is
  ever applied, and only through the paths ADR-0004 allows.
- **A backup that captures a half-applied state.** A pending apply must not end up in an
  archive.
- **The web service gains any capability or any way to write the executor's state.**
- **The review publishes the details of an unfixed weakness.**

## 4. PR 1: backup, restore, upgrade, runbook

### 4.1 Where the state lives today (facts)

- **Web, volume `web-data` at `/data`:** one SQLite database. Tables: users, sessions,
  recovery_codes, drafts, versions, applies, audit, settings and others. TOTP secrets are
  AES-GCM sealed with `RULEWARDEN_SECRET_KEY` from `.env`. Passwords are Argon2id hashes.
  `internal/store/backup.go` already has `Store.Backup(ctx, destPath)`, which writes a
  consistent, compacted copy, but nothing calls it.
- **Executor, volume `executor-state` at `/var/lib/rulewarden-executor`:**
  - `last-confirmed.rules`: the full confirmed snapshot (ADR-0004).
  - `outcomes.json`: apply outcomes the web service reconciles.
  - The journal: `pending.json` while an apply is pending.
- **Host:** `/etc/iptables/rules.v4`, the boot file, written by the executor after a confirm or
  adopt.
- **Both containers** have a read-only root filesystem and a `/tmp` tmpfs. Web runs as
  65532:65532 with no capabilities. The executor has `NET_ADMIN` and host networking.

### 4.2 Commands

The archive is one tar stream on stdout, assembled by the web service.

- **`docker compose exec -T web rulewarden backup > rulewarden-<ts>.tar`**
  - Web asks the executor for its state over the socket. This is a new **read-only** socket
    operation, e.g. `export-state`.
  - It returns `last-confirmed.rules` and `outcomes.json`, plus whether an apply is pending.
  - **If an apply is pending, the backup is refused** with a clear message: confirm or roll
    back first. Web also refuses if its own store shows a pending apply.
  - Web writes the database copy to a temporary file with `Store.Backup`, under `/tmp` or `/data`
    (the builder's call, but not on the read-only root), then streams the tar:
    - `manifest.json`: format version, created at, rulewarden version, DB schema version, and
      the sha256 and size of each member.
    - `web/rulewarden.db`.
    - `executor/last-confirmed.rules` (absent if none yet).
    - `executor/outcomes.json`.
  - The temporary file is removed on every path.
  - Before streaming, the **sessions table is emptied in the copy**: a restore must not bring
    back live session tokens. Drafts are kept.
- **Pending covers repairs too.** A `RepairRecord` in the state directory (hook repair in
  flight, ADR-0005 §5) counts as pending for this check, just like `pending.json`.
- **The two reads must agree.** `export-state` returns a hash of the confirmed state and the ID
  of the latest outcome. Backup proceeds in this order:
  1. read the executor's state;
  2. copy the database;
  3. call `export-state` again.

  If anything is pending, or the hash or outcome ID changed between the two calls, the backup
  fails with "state changed during backup, run it again" and writes nothing. *(Designer's call:
  this is cheaper than a lock across both services.)*
- **Restore is offline**, with the stack stopped, and is two commands reading the same archive.
  Each side takes only its own members and checks the manifest's hashes first:
  - `docker compose run --rm --no-deps -T web restore [--replace] < rulewarden-<ts>.tar`
  - `docker compose run --rm --no-deps -T executor restore [--replace] < rulewarden-<ts>.tar`
  - The images' `ENTRYPOINT` is the binary, so `docker compose run` takes the subcommand only,
    while `exec` takes the binary name.
  - `--no-deps` is required. `web` depends on a healthy `executor`, so without it Compose would
    start the executor, which could run its start-up restore mid-restore. The runbook and the CI
    job always pass `--no-deps`.
  - Each command also **refuses to run while its peer is live**. *(Designer's call:
    defence in depth for when someone forgets `--no-deps`.)*
    - The executor's `serve` holds an exclusive lock on its state directory, and `restore`
      refuses if it can't take that lock.
    - Web's `restore` refuses if the executor socket answers.
  - Each **refuses when its volume already holds data**, unless `--replace` is given.
  - Each **refuses an archive whose format or schema version is newer** than the binary
    understands. An older schema is fine: migrations run when web starts.
  - The executor restore writes `last-confirmed.rules` and `outcomes.json` atomically
    (temp file, fsync, rename, mode 0600), **never writes a journal**, and **refuses while
    `pending.json` or `repair.json` exists, even with `--replace`** (run
    `docker compose run --rm executor rollback-pending` first; plan ruling 1).
  - **Neither command touches the kernel or the boot file.**
  - **A restore must not make web reconcile stale outcomes.** Read the reconcile code and decide
    whether `outcomes.json` needs filtering against the restored database. Whatever you decide,
    a test must show that a restore followed by a start writes no spurious apply or audit
    events.
- **What happens after restore** is decided by the code that already exists (ADR-0004):
  - On a rebuilt host with no `RW-*` chains, the executor's start-up restore re-applies the
    last confirmed ruleset.
  - On a host whose live rules differ, drift shows and the operator adopts or discards.
  - The boot file is rewritten at the next confirm or adopt. The runbook says so.
- `.env` is **not** in the archive. It holds `RULEWARDEN_SECRET_KEY`, without which restored
  TOTP enrolments can't be unsealed. The runbook says to keep `.env` safe separately and that
  both are needed.

**Plan rulings.** Three refinements made while planning and building, which override the text
above where they differ:

1. **The executor's `restore` always refuses while `pending.json` or `repair.json` exists, even
   with `--replace`,** and says to run `docker compose run --rm executor rollback-pending`
   first. Deleting a journal would leave an unconfirmed apply live with nothing to roll it back,
   which breaks invariant 3. (This replaces "removes any existing journal only with
   `--replace`".)
2. **Only `serve` takes the state-directory lock.** `rollback-pending` keeps its behaviour,
   because runbook §1.2 runs it with `docker compose run`.
3. **`outcomes.json` is not filtered on restore.** `auditRestores` audits only executor-actor
   outcomes newer than the `persist.restores_seen` setting, which travels in the same database,
   and `Reconcile` acts only on a pending apply, which an archive never has.

### 4.3 Archive sensitivity (builder: implement exactly this)

The archive holds Argon2id password hashes, sealed TOTP secrets, recovery-code hashes, the audit
log and every ruleset version. It is not encrypted. The secrets in it are either hashed or sealed
with a key that isn't in it. The runbook says to treat it as sensitive, store it `0600`, and keep
it apart from `.env`. `backup` refuses to write to a terminal, so the stream is never dumped to a
screen.

### 4.4 Upgrade

No new code beyond what PR 1 needs. Runbook §5:

1. Check that no apply is pending.
2. Take a backup.
3. Change `RULEWARDEN_VERSION` in `.env` and pull.
4. Run `docker compose up -d`.
5. Check health.

Schema migrations run when web starts. A pending apply is rolled back when the executor stops
(SIGTERM, ADR-0003), and the runbook says that is why step 1 comes first. Rolling back an
upgrade means restoring the backup taken in step 2 with the old version set, since there is no
downgrade path.

### 4.5 The CI job: `upgrade-restore`

- A new job in `ci.yml` beside `e2e`, under the same runner-only guard:
  - It runs only on a GitHub-hosted runner, and its helpers refuse otherwise.
  - It saves a ruleset baseline and compares at the end, as `e2e` does.
- **Compose files and image tags** *(designer's call)*:
  - The job starts from the `docker-compose.yml` of the commit `edge` was built from. That commit
    is read from the image's `org.opencontainers.image.revision` label.
  - It upgrades with the PR's `docker-compose.yml`, so a compose or volume change between
    releases is exercised.
  - The PR's images are built locally as `:dev`, as in `e2e`. `edge` is pulled by tag.
- Steps:
  1. Start the stack from the **last published `edge`** images on Docker Hub.
  2. Install through the UI (setup token, admin, TOTP), then apply and confirm one RFC 5737
     rule. Reuse the Playwright helpers. A spec in a separate project or folder is the
     builder's choice, but it must not run as part of the `e2e` job's suite.
  3. Upgrade to the PR's freshly built images, as in runbook §5.
  4. Check that the user can log in, the version history and the rule are there, and the audit
     chain verifies.
  5. Run `backup`, then check the manifest and that the archive has no session rows.
  6. `docker compose down -v`, so the volumes are wiped. The kernel still has the rule, since
     stopping the stack doesn't touch it.
  7. **Same-host restore.** Run `restore` for both sides, then `up -d`. Check the same things as
     in step 4. Also check that the live ruleset is byte-identical to the one before step 6 and
     that the UI shows no drift. This proves that restore left the kernel alone.
  8. **Rebuilt-host restore.** Stop the stack and wipe the volumes again. Remove the INPUT hook
     and every `RW-*` chain from the runner's kernel. This simulates a fresh host. Use a
     runner-only script step behind the same guard, and never a helper that could run
     elsewhere. Then restore and start. Check that the executor's start-up restore puts the
     rule and hook back (ADR-0004), and that the step 4 checks pass again.
  9. Negative checks, in the spirit of the job:
     - `backup` with an apply pending is refused;
     - `restore` onto a non-empty volume without `--replace` is refused;
     - an archive with a tampered member is refused by its hash.
  10. Clean up through the UI or by a revert, then run the ruleset compare. It must equal the
      baseline.
- The job needs `edge` to exist. Since PR #10 it does. If Docker Hub is unreachable, the job
  fails; it is not skipped.
- The job becomes a required check after merge. That is a maintainer step.
- **Note:** on the first run, the `edge` web has no `backup` command, so the backup happens after
  the upgrade. That is the order above. Once `edge` includes PR 1, the job can also back up
  before upgrading. That is a later improvement, not part of this design.

### 4.6 Runbook §4–7 (`docs/operations-runbook.md`, replacing the placeholder sections)

The upgrade section also says to refresh `docker-compose.yml` from the release being installed
when it has changed. Docker Hub users fetch it the same way the README's quick start does.

- **§4 Install:** from Docker Hub and from source, matching the README:
  - first login with the setup token;
  - TLS options;
  - `RULEWARDEN_FOREIGN_EDITS`, `RULEWARDEN_PERSIST` and the netfilter-persistent package;
  - the ufw/firewalld notes (pointing at §1.6);
  - what to check afterwards (§7).
- **§5 Upgrade:** as in §4.4.
- **§6 Backup and restore:** as in §4.2 and §4.3, including restoring onto a rebuilt host and
  restoring onto the same host after a bad upgrade. Also the cron line, and that `.env` is
  needed.
- **§7 Health checks and logs:**
  - `docker compose ps`, which shows the healthcheck;
  - `/healthz`;
  - `rulewarden-executor status`;
  - the JSON log fields worth watching;
  - the drift and boot-file warnings in the UI;
  - where the audit log goes (§3).

## 5. PR 2: security review

- **Threat by threat.** For each threat in `docs/threat-model.md` §3, find the mitigation in the
  code and the test that proves it, or add the test. Record each in `docs/security-review.md`
  with file:line evidence. Where the threat model is wrong about the code, fix the threat model.
  The T1 comment allowlist is the known case.
- **§5 checklist, as lasting checks:**
  - **Response headers (T6/T7) on every route, errors included:** a Go test that walks the
    router's registered routes, including 404, 405 and error paths, and asserts the headers. A
    new route can't skip it.
  - **A role test for every route:** a Go test that walks the routes and fails on any route
    without an expected-role entry. That makes "every route has a role test" true by
    construction.
  - **Container hardening:** already asserted by `scripts/e2e-inspect.sh` in the `e2e` job; link
    it.
  - **Nightly fuzz of at least 10 minutes:** already `fuzz-nightly.yml`; link it.
  - **No secrets in image layers:** add the secret scanner to the Trivy scans that already run,
    in whichever workflow layout is on main when PR 2 starts:
    - if draft PR #12 has merged, its no-secret `images.yml`;
    - otherwise the release scan and the CI `images` job.
- **Threat-model corrections:** T1's comment allowlist is the known error (code allows `( )`).
  Expect others; the review corrects the threat model wherever it disagrees with the code.
- **Two deliberate attack passes:**
  - **Web→executor socket:** malformed, oversized and out-of-order requests; the owner
    acknowledgement; `RULEWARDEN_FOREIGN_EDITS`; and the new `export-state` operation from
    PR 1. Add fuzz or table tests where a gap shows.
  - **Release and CI workflows:** script injection, `pull_request_target` (none should exist),
    secret reach, tag and environment rules, and pinning. This is checked against the live
    repository settings, read-only.
- **Tools:** the ones CI already runs (golangci-lint with gosec, govulncheck, CodeQL, Trivy),
  plus the new tests.
- **Output:**
  - `docs/security-review.md`;
  - §5 ticked, with links;
  - fixes as separate commits;
  - any unfixed finding as a draft advisory for the maintainer.

## 6. Constraints (binding)

- All CLAUDE.md invariants. In particular:
  - no shell or string-built commands;
  - web holds no capabilities;
  - only confirmed state is persisted;
  - RFC 5737 data only, and nothing private in the repo.
- Kernel-touching tests run only in a netns or on a GitHub runner. Nothing in this item runs
  on the dev host.
- Pin new actions by SHA and new images by digest. Verify current versions first.
- Coverage of at least 80% for the gated packages. New code is test-first.
- The executor/web socket protocol stays compatible: an old web and a new executor work, and so
  do a new web and an old executor. A new web talking to an executor without `export-state`
  makes `backup` fail with a clear message, never with partial output.

## 7. Approaches considered

- **Packaging:** two PRs with operations first (chosen); one PR (rejected: mixed and too large to
  review); security review first (rejected: it would miss the backup code).
- **Assembling the archive:**
  - **Web assembles one archive, using a new read-only `export-state` socket operation
    (chosen):** one file for the operator, and no new write path into the executor while it
    runs.
  - **Each container writes its own file (rejected):** two files to keep together.
  - **A host-side script (rejected):** Docker Hub users don't have the repo's scripts.
- **Restore:**
  - **Offline, per container, from the same archive (chosen):** the executor writes its own
    volume, and the web service never can.
  - **Online through the socket (rejected):** a new privileged write path.
- **Proving procedures:** on the runner (chosen, maintainer); live on the host once; docs only.
- **Backup scheduling:** on demand (chosen, maintainer); built-in schedule.

## 8. Left to the builder

- Exact flag names and error wording, the socket operation's name and payload shape, and where
  the temporary database copy goes (not on the read-only root).
- How the CI job structures its Playwright part (a separate config or project).
- The route-walking test's mechanics, e.g. exposing the mux's patterns or keeping a route table
  that both the router and the test use.
