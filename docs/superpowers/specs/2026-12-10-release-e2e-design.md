# CI/CD release and Playwright (Phase 3, item 6): design

## Intent

rulewarden is heading for v1.0.0. Before that tag, two things have to be true:

- **What users pull comes from a commit CI passed.** A version tag and every merge to `main`
  produce multi-arch images on Docker Hub, built by the same Dockerfile from a commit whose CI
  succeeded, and nothing reaches Docker Hub before its vulnerability scan passes. (The images
  are rebuilt for publishing, so their bytes are not the ones E2E ran; see §2.)
- **The product works end to end in a browser, not only in Go tests.** The flows that protect
  a host (apply, confirm, timeout rollback, lockout warning, revert) are exercised through the
  real UI against the real executor and a real kernel, on every PR.

Scope rows (`docs/scope-and-test-plan.md`): Hardening ("Full CI/CD (lint, tests, integration,
CodeQL, dependency review, Trivy gate, SBOM, multi-arch release to Docker Hub, `edge` from
main), Dependabot, SHA-pinned Actions") and test plan §2.1 rows "End to end (UI)", "Image" and
"Fuzz", plus §2.4 "README-only fresh install" and "CI green, Trivy gate, multi-arch release".

## What exists today

- `ci.yml` (PRs and pushes to `main`): `lint` (golangci-lint, govulncheck), `test` (unit,
  coverage gate, 20 s of `FuzzParse` and `FuzzMergeRollback`), `integration` (network
  namespace), `images` (build both targets, Trivy on both images and on the repository).
- `codeql.yml` (Go, JS, Actions). `docker-hooks.yml` (weekly, non-blocking).
- `release.yml` (tag `vX.Y.Z`): multi-arch build and **push**, provenance, BuildKit SBOM,
  **then** Trivy on the pushed digest, SPDX SBOM to the GitHub release. Never run.
- Dependabot for Go modules, Actions and Docker base images.
- The repository ruleset "Branch integrity" blocks deletion and force pushes only. No status
  check is required to merge.
- No Docker Hub secrets are set. There is no Node or `package.json` in the repository.

## Goals

1. **Playwright E2E against the real stack** on every PR and push to `main` (maintainer's
   choice, 2026-12-10). It also covers the README fresh install and the `docker inspect`
   assertions.
2. **Release:** a tag publishes `X.Y.Z`, `X.Y`, `X` and `latest`; every green `main` commit
   publishes `edge` and `sha-<short>`. Both platforms (amd64, arm64) are scanned **before**
   any push.
3. **CI gates:** dependency review on PRs; fuzzing at the planned lengths.
4. **Required checks:** once this work is merged, merging into `main` requires the CI checks
   (maintainer's choice, 2026-12-10).

## Non-goals

- Image signing beyond the existing provenance attestations (not in scope; the attestations
  stay).
- Publishing anywhere but Docker Hub (no GHCR mirror).
- Running E2E on the dev host or any machine but a disposable GitHub-hosted runner.
- Visual regression screenshots, cross-browser runs (Chromium only), or load testing.
- Tagging v1.0.0. That needs the maintainer's separate approval.

## Anti-goals (a failure even if it works)

- An image on Docker Hub that never passed Trivy, or `edge` built from a commit whose CI failed.
- Docker Hub credentials reachable from a pull request's workflow run.
- Node, Playwright or test helpers inside a shipped image.
- An E2E test that applies a rule cutting the runner's own outbound network or that is left
  applied when the job ends.
- Flaky E2E that people learn to re-run: a required check that fails at random is worse than
  none.

## Constraints

- CLAUDE.md: Actions pinned by commit SHA, base images by digest, current versions verified
  before adding; RFC 5737 addresses, `example.com`, users `alice`/`bob` in tests; no private
  data in the repository.
- Invariant 5: never `--privileged`. The E2E stack runs the shipped `docker-compose.yml`
  unchanged (an override file may only set environment values the README tells users to set).
- Docker Hub namespace `sil3ntcor3`, images `sil3ntcor3/rulewarden` and
  `sil3ntcor3/rulewarden-executor`. The maintainer sets the secrets; Claude never
  handles them.
- Rollback timer range is 15–600 s (executor `MinTimer` 15 s).

## Approaches considered (E2E target)

| Approach | Trade-off |
|---|---|
| **Real compose stack on the runner** (chosen) | Tests the real executor, kernel, rollback timer and lockout analysis, and the README install, in one job. Slower (about 5 min) and needs care to stay deterministic. The runner is a disposable VM, so changing its iptables is safe. |
| Web only, fake executor | Fast and steady, but applies and rollbacks are only simulated; the real timer path stays covered only by the Go integration tests. |
| Real stack inside a network namespace on the runner | Isolates the kernel state but needs a custom compose setup, so it no longer tests the shipped `docker-compose.yml`. |

## Design

### 1. E2E job (`e2e` in `ci.yml`)

- **Stack.** Build both images (tag `dev`, as the README does), write `.env` the way the README
  says (generated `RULEWARDEN_SECRET_KEY`, `RULEWARDEN_LISTEN=127.0.0.1:9473`), and run
  `RULEWARDEN_VERSION=dev docker compose up -d`. Wait for both health checks.
  `RULEWARDEN_PERSIST` is left unset, so the executor's own detection finds no
  netfilter-persistent plugin on the runner (`internal/executor/persist.go`); the package is
  not installed. *(Builder check: `none` is a different code path and is not used.)*
- **Baseline.** Before the browser tests, save `iptables-save` (counters stripped). After the
  tests, the live ruleset must equal it, except Docker's own churn. A difference fails the
  job and prints the diff.
- **`docker inspect` assertions** (shell, before the browser tests): neither container is
  privileged; web has no added capabilities and runs as 65532; executor adds only
  `NET_ADMIN`; both are read-only, `no-new-privileges`, and use host networking as compose
  declares.
- **Playwright** lives in `e2e/` with its own `package.json` and lock file, Chromium only,
  `ignoreHTTPSErrors` for the self-signed certificate. TOTP codes are computed with Node's
  built-in `crypto` (RFC 6238), not an extra library. On failure, the job uploads the
  Playwright trace and `docker compose logs`.
- **Tests (one spec file per flow, run serially, one shared admin):**
  1. *Fresh install:* read `setup_token` from `docker compose logs web`, check the setup page
     shows the same certificate fingerprint as the log, create admin `alice`, enrol TOTP, log
     out, log in with password and TOTP.
  2. *Edit, diff, apply, confirm:* add an ACCEPT rule for `198.51.100.7/32` to `RW-INPUT`
     (and the INPUT hook if absent), check the draft diff, apply with a 60 s timer, confirm,
     check the rule is live (`iptables -S` from the job), that the History version shows the
     user, time and diff, and that Audit has `apply.requested`, `apply.applied` and
     `apply.confirmed` by `alice` (the audit entries carry no diff, by design).
  3. *Timeout rollback:* apply a change with the 15 s timer, don't confirm, wait for the
     rollback message, check the live ruleset is back and History shows the version as rolled
     back. *(Builder check: History prints the raw status `rolled_back`
     (`history.html`), while UI spec §3.7 says "rolled back ↩". Fix the display to match the
     spec in this item and assert the spec's text.)*
  4. *Lockout warning:* draft a rule dropping 22/tcp in INPUT, check the review shows the
     lockout panel and that Apply requires the typed phrase; discard without applying.
  5. *Revert:* from History, restore the confirmed version **before** test 2 (the bootstrap
     version), apply, confirm; the rule from test 2 is gone. *(Restoring a version returns the
     chains to that version's snapshot, and only confirmed versions can be restored.)*
  6. *Keyboard-only reorder:* with two rulewarden rules, use only the keyboard (Tab/Enter on
     **Move up**) to swap them, check the draft shows `↕ moved`; discard.
  7. *Accessibility:* axe (WCAG 2.1 AA tags) on the key screens in light and dark themes
     (theme set through `localStorage` `rw-theme`): login, dashboard, ruleset browser, chain
     view, rule editor, draft review with lockout panel, pending apply, history, drift,
     coexistence, audit, settings. Any violation fails the test. *(Builder: if existing pages
     have violations, fix them in this item; if a fix is a design change, list it for the
     maintainer instead of suppressing.)*
- **Clean-up order** matters: every test that applies leaves the ruleset as it found it
  (confirm-then-revert or rollback), so the final baseline check is meaningful.

### 2. Release (`release.yml`)

- **Triggers.** A `vX.Y.Z` tag, and `workflow_run` of the `CI` workflow completing
  **successfully** on a push to `main` (so `edge` is only built from a commit whose CI passed).
  CodeQL is a separate workflow and gates merging (§4), not publishing. *(My call.)* To make
  every `main` commit eligible, `ci.yml` cancels in-progress runs only for pull requests, not
  for pushes to `main`. The tag path also checks,
  through the GitHub API, that CI succeeded for the tagged commit and that the commit is on
  `main`; otherwise it fails before building.
- **A tag rebuilds; it does not promote `edge`** (maintainer's choice, 2026-12-10). The tag
  path builds fresh images from the tagged commit with `VERSION` set to the tag (`vX.Y.Z`, as
  `release.yml` does today), so the binaries report the release version. The main path sets
  `VERSION` to `edge-<7-char sha>`. The tagged images therefore differ from that commit's
  `edge` images only in the embedded version string. Neither path publishes the bytes E2E ran
  (E2E builds its own amd64 images inside the CI job).
- **Scan before push.** Build each target for both platforms, scan each platform's image with
  Trivy (CRITICAL and HIGH, `ignore-unfixed`, as today), and push only when all four scans
  pass *(builder: e.g. export per-platform OCI archives and scan with `--input`, then push
  from the build cache)*. Drop the post-push Trivy step.
- **Tags.** Tag path: `X.Y.Z`, `X.Y`, `X`, `latest`. Main path: `edge`, `sha-<7-char>`. Both
  keep `provenance: mode=max` and the BuildKit SBOM.
- **Release assets.** Tag path only: SPDX SBOM per image attached to the GitHub release with
  generated notes (as today).
- **arm64 smoke check** *(my call)*: before pushing, run each arm64 image under QEMU far
  enough to print its version and exit, so an arm64 image that can't start is never published.
- **Secrets.** `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` live in a GitHub **environment**
  `dockerhub` whose deployment rule allows only `main` and `v*` tags, so no PR run can read
  them. Creating the environment is a repository setting: done only with the maintainer's OK
  at that step. The maintainer sets the secrets with
  `gh secret set DOCKERHUB_USERNAME --env dockerhub --repo sil3ntcor3/rulewarden` and
  `gh secret set DOCKERHUB_TOKEN --env dockerhub --repo sil3ntcor3/rulewarden` (each prompts
  for the value).
- **Verification** after the first `edge` run: `docker manifest inspect
  sil3ntcor3/rulewarden:edge` lists amd64 and arm64.

### 3. Other CI gates

- **Dependency review** (`dependency-review` job, PRs only): fail on HIGH or CRITICAL
  advisories in added dependencies, Go and npm.
- **Fuzz on PRs:** a `fuzz` job runs each of the four targets (`FuzzParse`,
  `FuzzRenderRoundTrip`, `FuzzRenderSafety`, `FuzzMergeRollback`) for 60 s; the 20 s runs leave
  the `test` job.
- **Nightly fuzz:** new scheduled workflow, each target 10 min (matrix), failing inputs
  uploaded as an artifact. Not a merge gate.
- **Dependabot:** add the `npm` ecosystem for `e2e/`.

### 4. Required checks (after merge)

Once this item is merged and each check name has run at least once, add a
`required_status_checks` rule to the "Branch integrity" ruleset: `lint`, `test`, `fuzz`,
`integration`, `images`, `e2e`, `dependency-review`, and the CodeQL analyses. No bypass
actors. This is a repository setting change, done with the maintainer's go-ahead at that step
(approved in principle 2026-12-10).

### 5. Docs

README (Docker Hub images and `edge`), `docs/scope-and-test-plan.md` (what is now enforced),
runbook (how a release is cut, and what to do when a required check is stuck), CHANGELOG.

Builder check: the repository is public, so dependency review, environment deployment rules
and rulesets are all available on the current plan.

## Left to the builder

Versions (Node LTS, Playwright, `@axe-core/playwright`, new Actions), verified current and
pinned at build time; Playwright config details; selectors (prefer roles and labels, which
also keeps the accessibility work honest); how per-platform scanning is wired; wait helpers
for the drift interval and the 15 s timer.
