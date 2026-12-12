# Security Review Implementation Plan (Phase 3 item 7, PR 2)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Check every claim in `docs/threat-model.md` against the code, back each with a check that
keeps running, fix what the review finds, and record the result in `docs/security-review.md`.

**Architecture:**
- **Web:** the router's routes move into one table. `routes()` mounts it, and two tests walk it: a
  headers test (every route plus the error paths) and a role test (every route needs an
  expected-role entry).
- **Executor:** the socket's request decoding moves into one function. That function gets table
  tests, a fuzz target and tests over a real Unix socket.
- **CI:** gains a workflow policy script plus actionlint, Trivy secret scans of every image, and
  the coverage gate for the two PR 1 packages.
- **Review document:** the review itself is written last, and links all of the above.

**Tech Stack:** Go 1.26 (`net/http`, `testing` fuzzing), POSIX sh, GitHub Actions, Trivy, actionlint.

**Spec:** `docs/superpowers/specs/2026-12-11-ops-and-security-review-design.md` (§2 decisions, §5 PR 2,
§6 constraints).

## Global Constraints

- All CLAUDE.md invariants: no shell or string-built commands; web holds no capabilities; only confirmed
  state is persisted; RFC 5737 data only and nothing private in the repo.
- Kernel-touching tests run only in a netns or on a GitHub runner. Nothing in this item runs on the dev
  host.
- Pin new actions by SHA and new images by digest. Verify current versions first.
- Coverage of at least 80% for the gated packages. New code is test-first.
- The executor/web socket protocol stays compatible: an old web and a new executor work, and so do a new
  web and an old executor.
- "Serious findings are fixed before anything about them is written down." Commit subjects for such
  fixes describe the change, not the attack (for example `fix(executor): bound rollback_seconds before
  converting`).
- "Anything not fixed goes into an unpublished draft GitHub security advisory. Publishing it is the
  maintainer's call." Creating that draft needs the maintainer's OK at the time. Its text is prepared in
  the gitignored `.superpowers/` workspace, never in the repo.
- "No web scanner (OWASP ZAP)."
- Live repository settings are read only (`gh api` GETs). Never change a setting in this plan.
- Draft PR #12 has not merged, so the secret scans go into the release scan and the CI `images` job
  (spec §5).
- Go runs only via `scripts/dev.sh`; actionlint runs only in
  `rhysd/actionlint:1.7.12@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667`,
  or a newer verified release pinned by digest.
- Expected header values (threat model T6/T7, `internal/web/middleware.go`), on every response:
  - `Content-Security-Policy`: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`
  - `Strict-Transport-Security`: `max-age=63072000`
  - `X-Content-Type-Options`: `nosniff`
  - `X-Frame-Options`: `DENY`
  - `Referrer-Policy`: `no-referrer`
  - `Cross-Origin-Opener-Policy`: `same-origin`
  - `Cross-Origin-Resource-Policy`: `same-origin`
  - `Permissions-Policy`: `camera=(), microphone=(), geolocation=(), payment=(), usb=()`
  - a non-empty `X-Request-Id`
  - `Cache-Control: no-store`, except under `/static/`, which has `public, max-age=3600`

## Review Focus

1. **A route added later without a decision about who may use it:** the role test fails and names it.
   Pinned by `TestEveryRouteHasExpectedAccess` (Task 2).
2. **Error responses** (404, 405, an oversized body, a CSRF block, a handler panic) carry every security
   header. Pinned by `TestSecurityHeadersOnErrorPaths` (Task 1).
3. **Two JSON values, or trailing bytes, in one socket request:** refused, never half-read. Pinned by
   `TestDecodeRequest` (Task 3).
4. **A `rollback_seconds` so large that converting it to a duration overflows:** refused as out of range
   and never wrapped into range. Pinned by `TestDispatchRejectsHostileRequests` (Task 3).
5. **A workflow that later uses a tag or branch instead of a SHA, or adds `pull_request_target`:** CI
   fails. Pinned by `scripts/workflow-policy_test.sh` (Task 4).

---

### Task 1: Route table and the headers walk

**Files:**
- Modify: `internal/web/server.go`. `routes()` and `Handler()` are at about :120-:263.
- Create: `internal/web/routes_test.go`

**Interfaces:**
- Produces, in `internal/web`:
  - `type route struct { pattern string; access string; h http.Handler }`. `access` is `"public"`
    (no session needed), `"session"` (the handler checks the session itself), or `"viewer"`,
    `"operator"` or `"admin"` (mounted through `minRole`).
  - `func (s *Server) routeTable() []route`, listing every route currently in `routes()` with its
    current role. `routes(mux)` becomes a loop over it. Behaviour must not change.
  - `func (s *Server) chain(h http.Handler) http.Handler`, the middleware chain now inline in
    `Handler()`. `Handler()` becomes `s.chain(mux)`.
  - `func samplePath(pattern string) (method, path string)`, in the test file. It fills `{table}` →
    `filter`, `{chain}` → `INPUT`, `{n}` → `1`, `{id}` → `1`, `{name}` → the first built-in wizard's
    name, `{action}` → `unlock`, and turns `{$}` into an empty string.
- Consumes: the `harness` in `handlers_test.go` (`newHarness`, `h.setup()`, `newClient`).

- [ ] **Step 1: Write the failing tests** in `routes_test.go`:
  - `TestSecurityHeadersOnEveryRoute`: for every entry in `h.srv.routeTable()`, send the sample request
    twice, once anonymously and once as the admin from `h.setup()`. Assert every header from Global
    Constraints on both responses, whatever the status. POST requests send
    `Sec-Fetch-Site: same-origin` and an empty form.
  - `TestSecurityHeadersOnErrorPaths`: assert the same headers on each of these:
    - `GET /no-such-page` (404);
    - `DELETE /login` (405);
    - a cross-site `POST /draft/discard` (403);
    - a `POST /login` with a 2 MiB body;
    - `GET /static/no-such-file` (404, which still has `Cache-Control: public, max-age=3600`);
    - a handler that panics, wrapped with `h.srv.chain(...)` (500, and the body holds only
      `Internal error. Reference:` plus the id).
- [ ] **Step 2: Run them; they fail to compile** (`routeTable` and `chain` are undefined):
  `scripts/dev.sh go test ./internal/web -run 'TestSecurityHeaders'`
- [ ] **Step 3: Implement `routeTable`, `chain` and the loop in `routes`.** `/static/` keeps its file
  server and its `Cache-Control` wrapper as the route's `h`.
- [ ] **Step 4: Run the package.**
  `scripts/dev.sh go test ./internal/web`. Expected: PASS, including every existing test, with no
  behaviour change.
- [ ] **Step 5: Commit** `test(web): route table, every route and error path carries the security headers`

### Task 2: A role test for every route

**Files:**
- Modify: `internal/web/routes_test.go`

**Interfaces:**
- Consumes: `routeTable`, `samplePath` and `route.access` (Task 1).
- Produces: `var expectedAccess = map[string]string{...}`, keyed by the exact pattern. It is the
  reviewed, second copy of who may use each route. A new route fails the test until someone adds it
  here.

- [ ] **Step 1: Write the failing tests.**
  - `TestEveryRouteHasExpectedAccess`:
    - every pattern in `routeTable()` has an `expectedAccess` entry equal to its `access`;
    - every `expectedAccess` key exists in the table, so no stale entries are left;
    - fail with the pattern's name.
  - `TestRolesDeniedBelowMinimum`. Use accounts `alice` (admin, from `h.setup()`), `bob` (operator)
    and `carol` (viewer). Create them through `/admin/users`, then sign in and change the temporary
    password, as `TestRolesAndCSRF` does. For every role-guarded route:
    - an anonymous GET gets `303` to `/login`, and an anonymous POST gets `401`;
    - each signed-in role below the minimum gets `403` with a body containing `cannot do this`;
    - assert only the deny paths, which change nothing.
  - For `"session"` routes, an anonymous request must not get `200`. Record the status each one
    actually returns in a comment next to its map entry.
- [ ] **Step 2: Run them; they fail** because `expectedAccess` is empty or missing.
  `scripts/dev.sh go test ./internal/web -run 'TestEveryRoute|TestRolesDenied'`
- [ ] **Step 3: Fill `expectedAccess`** from the threat model's roles (E1) and the spec UI. Where the
  current code and the intent disagree, stop. Report it to the controller as a finding; do not edit the
  route.
- [ ] **Step 4: Run the package.** `scripts/dev.sh go test ./internal/web`. Expected: PASS.
- [ ] **Step 5: Commit** `test(web): every route has an expected role and a deny test`

### Task 3: Executor socket attack pass

**Files:**
- Modify: `internal/executor/server.go`. `handle` and `dispatch` are at about :129-:222.
- Create: `internal/executor/server_test.go`
- Modify: `.github/workflows/ci.yml` (the `fuzz` job) and `.github/workflows/fuzz-nightly.yml` (its
  matrix)

**Interfaces:**
- Produces: `func decodeRequest(body []byte) (Request, *Error)`. It returns a `CodeBadRequest` error:
  - when `len(body) > MaxRequestBytes`;
  - for invalid JSON;
  - for unknown fields (`DisallowUnknownFields`, as now);
  - for any non-whitespace bytes after the first JSON value. This last case is new; use
    `dec.More()` or a second `Decode` that must return `io.EOF`.
  
  `handle` calls it and keeps its read limit of `MaxRequestBytes+1`.
- Produces: `func (s *Server) serveConn(ctx context.Context, c net.Conn, uid int, uidErr error)`,
  which is the body of `handle` after `peerUID`. Tests can drive it without `SO_PEERCRED`. `handle`
  becomes `peerUID` plus `serveConn`.
- Produces: `FuzzDecodeRequest`. For any body it never panics. When it accepts a body,
  `len(body) <= MaxRequestBytes`, and re-encoding the `Request` and decoding it again gives an equal
  `Request`.

- [ ] **Step 1: Write the failing tests** in `server_test.go`.
  - `TestDecodeRequest`, table-driven:
    - an empty body;
    - `{`;
    - an unknown field;
    - `{"v":1,"op":"status"}{"v":1,"op":"apply"}`, refused with a message containing `trailing`;
    - `{"v":1,"op":"status"} x`, refused;
    - `{"v":1,"op":"status"}\n`, accepted;
    - `MaxRequestBytes+1` bytes, refused with `too large`.
  - `TestDispatchRejectsHostileRequests`. Use the engine set-up that `TestDispatch` in
    `engine_test.go` uses. Each case gets the error code shown:
    | Request | Error code |
    |---|---|
    | `v` 0 | `bad_request` |
    | `v` 2 | `bad_request` |
    | unknown op | `bad_request` |
    | `apply` without `change_set` | `bad_request` |
    | `apply` with `rollback_seconds` 14 | `bad_request` |
    | `apply` with `rollback_seconds` 601 | `bad_request` |
    | `apply` with `rollback_seconds` -1 | `bad_request` |
    | `apply` with `rollback_seconds` 9223372037 (multiplied by `time.Second`, this overflows `int64`) | `bad_request` |
    | `confirm` with an unknown apply id | `not_pending` |
    | `rollback` with an unknown apply id | `not_pending` |
    | a second `apply` while one is pending | `apply_pending` |
    | `apply` touching a `DOCKER` chain without an owner acknowledgement | `forbidden_owner` |
    | `apply` with the acknowledgement while `ForeignEdits` is false | `forbidden_owner`, message mentioning `RULEWARDEN_FOREIGN_EDITS=deny` |
    
    Skip any case `TestApplyRequestChecks` already covers, and name that test in a comment.
  - `TestExportStateIgnoresRequestFields`:
    - `export-state` with `apply_id` `../../etc/shadow`, a `reason` and `hooks` returns the same
      `Export` as a plain request;
    - the state dir's file list and modification times are unchanged afterwards.
  - `TestServeConnOverUnixSocket`. Listen on a Unix socket in `t.TempDir()`, set
    `PeerUID = os.Getuid()`, and call the real `handle`. Then check each case:
    - a valid `status` gets `OK`;
    - an oversized body gets `too large`;
    - two JSON values get `trailing`;
    - with `PeerUID = os.Getuid()+1`, the reply is `peer not allowed`. Skip this case when
      `os.Getuid()==0`, because root is always allowed.
- [ ] **Step 2: Run them; they fail.** `decodeRequest` and `serveConn` are undefined, and if the code
  lets it through, the overflowing `rollback_seconds` passes.
  `scripts/dev.sh go test ./internal/executor -run 'TestDecodeRequest|TestDispatchRejects|TestExportStateIgnores|TestServeConn'`
- [ ] **Step 3: Implement `decodeRequest` and `serveConn`.** In `dispatch`, for `OpApply`, refuse
  `RollbackSeconds` outside `[MinTimer, MaxTimer]` in whole seconds before converting it. Take the
  bounds from the engine config; do not hard-code them. Commit this fix on its own, as
  `fix(executor): bound rollback_seconds before converting it`, with no attack description.
- [ ] **Step 4: Add `FuzzDecodeRequest`.** Seed it with every `TestDecodeRequest` body. Add a 60 s step
  to the CI `fuzz` job (`./internal/executor`) and a 10 m matrix entry to `fuzz-nightly.yml`, then raise
  the `fuzz` job's `timeout-minutes` comment and value to cover five targets. Run:
  `scripts/dev.sh go test -run '^$' -fuzz '^FuzzDecodeRequest$' -fuzztime 60s ./internal/executor`.
  Expected: no failures.
- [ ] **Step 5: Run the package and the executor integration tests.**
  - `scripts/dev.sh go test ./internal/executor`. Expected: PASS.
  - `scripts/integration.sh`, only if `sudo -n true` succeeds. Expected: PASS and the executor gate
    still at least 80%.
- [ ] **Step 6: Commit** `test(executor): socket request decoding, hostile dispatch and export-state
  table tests, fuzz target`

### Task 4: CI and release workflow checks

**Files:**
- Create: `scripts/workflow-policy.sh`, `scripts/workflow-policy_test.sh` and
  `scripts/testdata/workflow-policy/{good,tag,branch,prt,docker-tag,no-perms}.yml`
- Modify: `.github/workflows/ci.yml` (the `lint`, `test` and `images` jobs) and
  `.github/workflows/release.yml` (its Trivy steps at about :217-:244)

**Interfaces:**
- Produces: `sh scripts/workflow-policy.sh [DIR]`. `DIR` defaults to `.github/workflows`. It exits 0
  when every `*.yml` in `DIR` passes, and otherwise prints `file:line: reason` for each failure and
  exits 1. The rules:
  1. No `pull_request_target` anywhere.
  2. Every `uses:` value is either a local `./…` path or `owner/repo[/path]@` followed by exactly 40
     lowercase hex characters.
  3. Every `docker://` reference, and every `docker run` or `image:` reference to a registry image,
     carries `@sha256:` followed by 64 hex characters.
  4. Each workflow has a top-level `permissions:` key.

- [ ] **Step 1: Write the failing fixture test.** `scripts/workflow-policy_test.sh` runs the script on
  each fixture directory:
  - `good.yml` passes;
  - `tag.yml` (`@v4`), `branch.yml` (`@main`), `prt.yml` (`pull_request_target`), `docker-tag.yml` (an
    image with a tag but no digest) and `no-perms.yml` each fail, with the expected reason on stdout.
  
  It uses the same structure as `scripts/e2e-inspect_test.sh`.
- [ ] **Step 2: Run it; it fails** because the script is missing. Run: `sh scripts/workflow-policy_test.sh`
- [ ] **Step 3: Implement the script** in POSIX sh with `grep` and `awk` only, and no `eval`.
- [ ] **Step 4: Run the fixture test, then the script on the real workflows.** Both must pass. A
  real workflow that fails is a finding: fix it in this task and name it in the report.
- [ ] **Step 5: Wire everything into CI.**
  - In the `lint` job, add a step that runs the fixture test and then the script. Add a step that runs
    the pinned actionlint image over `.github/workflows`. Verify actionlint's latest release first, and
    pin that release by digest.
  - In the `test` job's coverage gate, add `internal/archive internal/backup`. PR 1 gated them in the
    Makefile but not in CI.
  - Make the image scans explicit:
    - Every existing Trivy image step gets `scanners: vuln`.
    - Add `Trivy secrets (web)` and `Trivy secrets (executor)` in the CI `images` job, and one secret
      step per platform image in `release.yml`, before any push.
    - Each secret step sets `scanners: secret`, `severity: UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL`,
      `exit-code: "1"`, and reuses the pinned `aquasecurity/trivy-action` SHA already in the file.
- [ ] **Step 6: Run actionlint** in its pinned container over `.github/workflows`, then run
  `sh scripts/workflow-policy.sh`. Expected: no findings and exit 0.
- [ ] **Step 7: Commit** `ci: workflow policy and actionlint checks, Trivy secret scans, gate archive
  and backup coverage`

### Task 5: The review and its record

**Files:**
- Create: `docs/security-review.md`
- Modify: `docs/threat-model.md` (§3 corrections, §5 ticked with links), `docs/README.md` (one index
  line), `CHANGELOG.md` (Unreleased → Added and Fixed)
- Modify, only for findings the maintainer would expect fixed: the code they point to. Each fix gets its
  own `fix(...)` commit and a test that fails first.

**Interfaces:**
- Consumes the tests and scripts from Tasks 1–4, by name, as evidence.

- [ ] **Step 1: Go threat by threat** through S1–S6, T1–T8 (including T2b, T3b and T3c), R1–R2, I1–I5,
  D1–D8 (including D3b) and E1–E4 (including E2b). For each threat:
  - find the mitigation's code (file:line) and the test that proves it (test name);
  - where no test exists and one is cheap, add it test-first in the owning package;
  - where the threat model says something the code does not do, correct the threat model. T1's comment
    allowlist is the known case: the code also allows `(` and `)`. Get the exact set from
    `internal/rules`.
- [ ] **Step 2: Check the live repository settings, read-only.** Use `gh api` GETs and record each
  value with today's date:
  - the rulesets (`Branch integrity` with 12 required checks; `Release tags`);
  - the `dockerhub` environment's branch and tag policies, and that no repository-level `DOCKERHUB_*`
    secrets exist;
  - the default `GITHUB_TOKEN` permissions;
  - approval of workflow runs from forks;
  - secret scanning and push protection;
  - Dependabot alerts;
  - open code-scanning alerts.
  
  Read `release.yml` for secret reach: only the `publish` job sees the environment.
- [ ] **Step 3: Triage every finding** as Critical, High, Medium, Low or Accepted.
  - **Critical or High:** stop and report it to the controller (status NEEDS_CONTEXT) before writing
    anything about it. Do not put it in a commit message or a doc. The controller decides whether it is
    fixed here or goes to a draft advisory.
  - **Medium and Low:** fix them test-first, or record them as accepted with the reason.
- [ ] **Step 4: Write `docs/security-review.md`.** Sections:
  1. Scope and method: the commit reviewed, the tools, and the date.
  2. Threat by threat: a table of ID, mitigation (file:line), evidence (test, script or setting) and
     verdict.
  3. Socket attack pass: link Task 3.
  4. Workflow and settings pass: Task 4, plus Step 2.
  5. Fixed in this review: one line each, describing the change.
  6. Accepted risks, with reasons. Carry over I4, E2, T3b, T4, D3b and S6 from the threat model, plus
     new ones such as "the TLS server's own plain-HTTP rejection is not covered by the headers test".
  7. How to re-run.
  
  RFC 5737 addresses only, and no hostnames.
- [ ] **Step 5: Tick threat-model §5.** Each box links its lasting check:
  - "every threat has a test or a configuration check" → `docs/security-review.md` §2;
  - `docker inspect` → `scripts/e2e-inspect.sh` in the `e2e` job;
  - headers → `TestSecurityHeadersOnEveryRoute` and `TestSecurityHeadersOnErrorPaths`;
  - fuzzing → `fuzz-nightly.yml`;
  - role tests → `TestEveryRouteHasExpectedAccess` and `TestRolesDeniedBelowMinimum`;
  - secrets in image layers → the `Trivy secrets` steps.
  
  Update the threat model's Status line to say it was reviewed against the code, and give the commit.
- [ ] **Step 6: Verify.** Run `scripts/dev.sh make lint cover`. Expected: exit 0 and every gate at least
  80%. Then check every file:line in `security-review.md` resolves at HEAD, with a short script over
  the doc's `path:line` references that runs `sed -n` and checks the line is not empty.
- [ ] **Step 7: Commit** `docs: security review against the threat model`, with the fix commits ahead
  of it.
