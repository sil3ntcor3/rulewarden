# End-to-end tests

Playwright tests that drive the real rulewarden stack in a browser. They run in the `e2e` job of
`.github/workflows/ci.yml`, on a GitHub-hosted runner, and nowhere else.

**Never run them on a real host.** The specs apply firewall rules to the machine they run on.
Playwright's global setup (`lib/global-setup.ts`) refuses to start the suite, before any spec or
browser runs, unless all four of these are set: `CI=true`, `RW_E2E_HOST_OK=1`,
`GITHUB_ACTIONS=true` and `RUNNER_ENVIRONMENT=github-hosted`. GitHub sets the last two on its
hosted runners, and the CI job's Playwright step sets the first two. The helpers that read the
live ruleset check the same four again. Do not set them on a workstation, a server or a
self-hosted runner. `npx playwright test --list` does not run the global setup, so it works
anywhere.

## What the job does

1. Runs the script fixture tests (`scripts/e2e-ruleset_test.sh`, `scripts/e2e-inspect_test.sh`).
2. Builds both images, writes `.env` and starts the stack with the same commands as the README
   (`docker compose up -d --wait`, listening on `127.0.0.1:9473`).
3. Runs `scripts/e2e-inspect.sh`: `docker inspect` assertions that neither container is
   privileged, both have a read-only root filesystem, host networking, `no-new-privileges` and
   `cap_drop: ALL`, that web runs as 65532:65532 with no added capability, and that the executor
   adds only `NET_ADMIN`.
4. Saves the runner's ruleset as a baseline (`scripts/e2e-ruleset.sh save`; counters and
   comments are ignored).
5. Runs the specs.
6. Compares the ruleset with the baseline. The job fails if they differ, so a spec that leaves a
   rule behind is a failure even when every test passed.

## Specs

They run serially (one worker, no retries) in file order against one stack, and later specs
rely on earlier ones. The per-test timeout is 120 s.

| Spec | Covers |
|---|---|
| `01-install` | Setup page with the certificate fingerprint and token from the log; first admin `alice`; TOTP enrolment; logout and login with a code. Saves the credentials for the later specs. |
| `02-apply-confirm` | A rule in `RW-INPUT` goes through draft, diff, apply and confirm; the version and the audit log show it. |
| `03-timeout-rollback` | An apply with a 15 s timer that is not confirmed is rolled back, the UI says so and History shows it. |
| `04-lockout-warning` | A draft that drops 22/tcp shows the lockout analysis and keeps Apply disabled until the typed phrase is entered. It never applies. |
| `05-revert` | Revert to the bootstrap version through the normal flow, leaving the ruleset as it was before the specs. |
| `06-keyboard-reorder` | Move rules with the keyboard only; the diff shows the move. |
| `07-accessibility` | An axe scan of the login page, dashboard, ruleset index (`/ruleset`, where it redirects), ruleset browser, history, drift, coexistence, audit, settings and rule editor, in both themes. Read-only. |

Addresses are RFC 5737 documentation addresses and the user is `alice`.

## Upgrade and restore project

`playwright.upgrade.config.ts` (`testDir: 'upgrade'`) is a second Playwright project with the same
settings as the default one. The default config only picks up `specs/`, so these specs never run
in the `e2e` job. They run only in the `upgrade-restore` job, on a GitHub-hosted runner, with
shell steps in between; the same host guard applies. Each spec is its own invocation
(`npx playwright test -c playwright.upgrade.config.ts upgrade/<file>`), so state travels through
`e2e/.auth/alice.json` (credentials) and `e2e/.auth/upgrade.json` (`versionId`, `applyEvents`).

Order the job runs them in:

1. `u1-install`: fresh install on the published `edge` images, one confirmed rule
   (`192.0.2.10/32` in `RW-INPUT`), records the version and the number of `apply.*` audit events.
2. Upgrade to the images built from the branch.
3. `u2-verify` with `RW_EXPECT_RESTORED=0`: the version, the live rule, `Chain verified`, the
   same `apply.*` count, no `persist.restored` event and no drift banner after a drift scan.
4. Backup, wipe, restore on the same host, then `u2-verify` with `RW_EXPECT_RESTORED=0`.
5. Wipe, restore onto a rebuilt host, then `u2-verify` with `RW_EXPECT_RESTORED=1`.
6. `u3-pending-backup`: with an apply pending, `rulewarden backup` exits 1, prints nothing on
   stdout and says an apply is in progress on stderr.
7. `u4-cleanup`: revert to the bootstrap version so the ruleset matches the baseline.

`npx playwright test --list -c playwright.upgrade.config.ts` lists them and runs nothing.

## Reading a failure

A failed job uploads the artifact `e2e-failure`, kept for 7 days:

- `e2e/test-results/`: for each failed test, a Playwright trace (`trace.zip`) and the output
  Playwright keeps with it.
- `compose.log`: `docker compose logs` of the web and executor containers.

The credentials file (`e2e/.auth/alice.json`) is not uploaded, but the traces and `compose.log`
still contain the throwaway stack's admin password, TOTP secret and setup token. The stack is
discarded with the runner, so they open nothing, but treat the artifact as sensitive and don't
paste it into issues. Download and unzip the artifact, then open a trace:

```bash
cd e2e && npx playwright show-trace path/to/trace.zip
```

The trace shows each step with a DOM snapshot, the network calls and the console. A ruleset
mismatch is not in a trace: it is the unified diff in the log of the "Compare the ruleset with
the baseline" step.
