# Operations runbook

> **Status:** outline written during design. The lockout recovery procedure below is part of
> the design and is tested in Phase 2. The other sections are completed in Phase 3.

## 1. Recovering from a firewall lockout without the UI

You have console access (physical, IPMI, or your hypervisor's console) or a still-open SSH session.

**First, wait.** If the lockout was caused by an apply that wasn't confirmed, the executor rolls
it back automatically when the timer expires (60 seconds by default).

**If you are still locked out**, use the steps below, in order from least to most invasive.

### 1.1 Disable all of rulewarden's rules immediately (the "unhook")

rulewarden's rules hang off one jump rule per built-in chain. Removing the jump disables them
without touching Docker or anything else:

```bash
sudo iptables -D INPUT -j RW-INPUT          # repeat with -t nat / -t mangle / -t raw as needed
sudo iptables -D DOCKER-USER -j RW-FORWARD  # or: sudo iptables -D FORWARD -j RW-FORWARD
sudo iptables -S INPUT | head -3            # check the policy
sudo iptables -P INPUT ACCEPT               # only if rulewarden had set a DROP policy
```

The unhook holds: drift scans put back a hook that was moved or copied, but never one that is
gone from every chain. The Drift page lists the deleted hook with a note and a **Repair now**
button. Pressing Repair now, or discarding that drift, brings it back, so leave it until the
rules in the `RW-*` chain are fixed. Don't adopt that drift unless you mean to keep the hook
off: adopting records the unhooked state as confirmed and rewrites the boot file, so the `RW-*`
rules stay bypassed after a restart too.

### 1.2 Roll back a pending apply from the CLI

```bash
docker compose run --rm executor rollback-pending
```

### 1.3 Keep a bad confirmed state from coming back

A **confirmed** state comes back in two ways:

- **At boot**, from `/etc/iptables/rules.v4` (netfilter-persistent). Move the file aside so the
  next boot starts without it:

  ```bash
  sudo mv /etc/iptables/rules.v4 /etc/iptables/rules.v4.disabled
  ```

- **When the executor starts**, but only if rulewarden's `RW-*` chains are **entirely
  missing** (for example after a reboot without the boot file). Any other difference is
  shown as drift and never re-applied automatically. The unhook in 1.1 leaves the chains in
  place, so it survives an executor restart and drift scans (they don't re-insert a hook that
  is gone from every chain). If you flushed everything instead, stop the
  executor before it can restore:

  ```bash
  docker compose stop executor
  ```

Once you can reach the UI again, fix the rules there, or adopt the current state on the Drift
page. Either way the boot file is rewritten from the new confirmed state.

### 1.4 Never do this on a Docker host

- `iptables -F` (flushes Docker's rules too; recover with `sudo systemctl restart docker`)
- `netfilter-persistent save` (writes Docker's rules into the boot file; the UI flags it and
  an admin can rewrite the file in Settings → Persistence)
- `netfilter-persistent reload` (flushes whole tables, including Docker's)

### 1.5 A hook repair is paused

A drift item reads "rulewarden repaired this hook 3 times in 10 minutes; something keeps moving
it (often Docker restarting containers). Repair is paused for this hook." The hook is
rulewarden's jump into an `RW-*` chain. Until it is first in its parent chain, traffic can
bypass the rules in that chain, so look at it soon.

Facts: rulewarden counts its repairs (and failed repairs) of each hook in memory. Three within
10 minutes pause automatic repair for that hook only. A web restart clears the count. Nothing
else changes while it is paused: the hook stays where it is.

To find what keeps moving it:

- Audit log, filter `hook.repaired` (Audit → search `hook.repaired`, or the link on the Drift
  page): each repair shows the hook, its parent, what was wrong and the time. Repairs that
  line up with container starts and stops point at Docker.
- `docker events --filter type=container` on the host, compared with those times.
- The executor's log shows each repair and each failed one with its reason.

Then fix the cause (for example, a script that restarts containers in a loop), or press
**Repair now** on the drift item (operator or admin). That clears the hook's count, repairs it
once and uses no rollback timer. While the hook is paused, its drift item keeps the note of the
last failed repair, if the last one failed. A repair the kernel took but rulewarden could not
check afterwards (or one cut short by an executor restart) is still audited as
`hook.repaired`, with `"verified": false` and the reason. If you'd rather repair by hand, put the hook back with
`iptables -I <parent> 1 -j <RW chain>` after deleting any extra copy, then adopt or discard the
drift item. Turning off Settings → Drift → "Repair rulewarden's hooks automatically" shows moved
hooks as drift only.

### 1.6 ufw or firewalld is active

rulewarden shows a red banner on every page and refuses to apply while ufw or firewalld is
active and unacknowledged. ufw counts as active when a `ufw-*` or `ufw6-*` chain exists, firewalld
when the native table `inet firewalld` exists or a chain has its legacy name. An admin
acknowledges the tool on the Coexistence page (step-up), which is audited as `settings.changed`
with target `coexistence.ack`. The banner then turns amber and applies work again. Both tools
rewrite their own chains on reload, enable and disable, so pick one tool for INPUT rules.

The acknowledgement is dropped after the tool has been absent for 3 consecutive drift scans, so
a reload doesn't lose it but disabling and later re-enabling asks again. That drop is audited
as `settings.changed` by `drift-scan` (new value `dropped`). Applies are refused with "An admin
must acknowledge this on the Coexistence page before changes can be applied." The gate is
web's. The executor doesn't enforce it.

## 2. Locked out of the UI (accounts)

Use this when an admin cannot sign in (a temporary lockout, a lost authenticator, a forgotten
password) and no other admin can help. If another admin can sign in, use Users in the UI
instead: Unlock needs no step-up. `recover` runs on the host, next to the web container
(the image is distroless, so there is no shell to open):

```bash
docker compose exec web rulewarden recover list-admins           # read-only: state of each admin
docker compose exec web rulewarden recover unlock alice          # lift a temporary lockout
docker compose exec web rulewarden recover reset-2fa alice       # remove 2FA, end alice's sessions
docker compose exec web rulewarden recover reset-password alice  # temporary password, printed once
docker compose exec web rulewarden recover security-defaults     # reset the Security settings
```

- `reset-password` prints the temporary password on stdout only. alice must change it at the
  next sign-in, and her sessions are ended. Pass it on over a safe channel.
- `recover` never creates users or changes roles. It restores access, it does not grant it.
- Each change is recorded in the audit log with actor `recover` (actor id 0) and
  `"via":"recover"`. If a change applied but its audit entry could not be written, the command
  says so; check the log.
- Anyone who can run `docker compose exec` on the host can do this, so keep that group small.

## 3. Syslog: a copy of the audit log off this host

An admin sets this up in Settings → Syslog (this needs a recent password confirmation, the same
10-minute step-up window as other sensitive changes).

1. Enter the collector, for example `logs.example.com`. Choose **tls** (port 6514 by default,
   TLS 1.2 or later, verified against the system roots and an optional PEM CA you paste in,
   at most 64 KiB), **tcp** (514) or **udp** (514). Prefer tls: udp can lose events without
   anyone knowing and skips events over 60 KiB.
2. Click **Test connection**. Fix what it reports before saving.
3. Save. Forwarding starts with the event that turns it on; export older history as NDJSON if
   you need it on the collector.

What the collector receives: RFC 5424 messages, facility 13 (log audit), the event type as the
message ID, and as the message body the event's NDJSON export line, byte for byte. Severity is
4 (warning) for `auth.login_failed`, `auth.locked`, `apply.failed`, `apply.rolled_back` and
`drift.detected`, and 5 (notice) for everything else. tcp and tls use octet-counting framing;
udp sends one datagram per event.

Delivery, and what to expect:

- Delivery is **at least once**. After an outage or a restart, some events can arrive twice.
  Duplicates are harmless and verify fine.
- tcp and tls have no application-level acknowledgement, so an event written just as the
  collector drops the connection can still be lost. A probe before each batch narrows this
  window but cannot close it. A lost event shows up when verifying as ids missing from the copy (exit 3, see 3.1).
- The Audit and Settings pages show the state ("up to date", or "N events behind; last error
  ..., retrying at ..."). Failures back off from 1 s to 60 s and never block an audited action.
  Delivery errors go to the web log, not the audit log.
- **Switching destination:** the settings change event is sent to the old destination first
  (up to 5 s), then the new one starts from that event. If the old one cannot take it, the page
  shows "missed events after #N". That notice is held in memory and clears when the service
  restarts. The `settings.changed` event in the audit log keeps recording the switch.
- The CA certificate is never stored in audit details, only its `sha256:<hex>`.

### 3.1 Verifying a remote copy

`rulewarden verify-audit` checks a copy of the log without any configuration, database or key,
so it runs wherever the binary or image does. Give it the collector's file, or pipe it in
(a dash also means stdin):

```bash
docker run --rm -i <image> verify-audit < /var/log/rulewarden-audit.log
rulewarden verify-audit /var/log/rulewarden-audit.log
```

Each line is read from its first `{` to the end, so raw RFC 5424 lines and files with the
collector's own prefix both work, and a plain NDJSON export works too. A line counts as an audit
event only if that text parses as JSON with a non-zero `id` and a non-empty `hash` and
`prev_hash`. Other lines are skipped, not treated as tampering. Events are checked in id order.
Duplicates with identical content count once; the same id with different content is a conflict.

| Exit | Output | Meaning |
|---|---|---|
| 0 | `Audit copy verified: N events (#A–#B).` | Every hash checks out and no id is missing between the lowest (A) and highest (B). A copy that starts after #1 is fine, because forwarding may have been enabled later. |
| 1 | `Audit copy broken at event #N.` | An event's hash or chain link does not match, or the same id appears twice with different content. |
| 3 | `Audit copy intact but incomplete: N events (#A–#B), missing #17, #40–#45.` | Every hash checks out, but ids are missing inside #A–#B (a lost event). Ranges are listed compactly: the first 20, then `… and K more`. |
| 2 | `No audit events found.` on stderr | Usage error, unreadable file, or no audit events in the input. |

When lines were skipped, a second line `Skipped K lines that are not audit events.` follows the
result on stdout. If nothing was found but lines were skipped, the error also says: `If your
collector wraps each line (for example in JSON), extract the message field first.` The verifier
reads each line as is, so a collector that wraps the syslog line in JSON (a `message` field)
needs its output unwrapped first.

Verifying proves that no event in the copy was altered and that none is missing between the
first and last event it holds. It cannot see events before the first or after the last one:
compare the newest id in the copy with the UI's chain status when that matters.

## 4. Install (Phase 3)

## 5. Upgrade (Phase 3)

## 6. Backup and restore (Phase 3)

## 7. Health checks and logs (Phase 3)

## 8. Cutting a release

This is for the maintainer. The Release workflow (`.github/workflows/release.yml`) publishes
`sil3ntcor3/rulewarden` and `sil3ntcor3/rulewarden-executor` to Docker Hub. The Docker Hub
credentials exist only in the GitHub environment `dockerhub`, which only the `push` job uses.

Two things start it:

- **`main`.** When CI succeeds on a push to `main`, the workflow publishes `edge` and
  `sha-<7 characters>` (the binaries report `edge-<7 characters>`). It does this only if that
  commit is still the tip of `main`. For a commit that has been superseded it skips with a
  notice, so an old commit never gets `edge`. While the tip of `main` is red, `edge` stays
  where it was.
- **A `vX.Y.Z` tag.** It publishes `X.Y.Z`, `X.Y`, `X` and `latest`; the binaries report
  `vX.Y.Z`. The tag must be strict semver without leading zeros (`v1.2.3`, not `v01.2.3`).

### 8.1 Steps

1. Make sure CI is green on the commit you want to release, and that the commit is on `main`.
2. Tag the commit and push the tag:

   ```bash
   git tag -s vX.Y.Z <sha>
   git push origin vX.Y.Z
   ```

3. The gate job then checks that a CI run on a push succeeded for that exact commit, and that
   the commit is the tip of `main` or one of its ancestors. If either check fails, nothing is
   built or pushed. If you pushed the tag before CI on that commit finished, the gate fails:
   wait until CI is green, then re-run the Release workflow run for the tag from the Actions
   page.
4. The `images` job (`.github/workflows/images.yml`, no secrets; it also runs on every pull
   request) builds both images for linux/amd64 and linux/arm64 into tarballs, scans all four
   with Trivy (CRITICAL and HIGH, unfixed ones ignored) and starts each once with `version`,
   which must print exactly the version.
5. Only if all of that passed does the `push` job log in. It pushes both images **by digest,
   without tags**. The push is a second build from the `images` job's layer cache, so the job
   then compares each platform's pushed layers (`rootfs.diff_ids`) with the scanned tarball's
   (`RootFS.Layers`) and fails on any difference. Only then does it tag both images, back to
   back, with `docker buildx imagetools create`, and check that every tag resolves to the
   checked digest. Pushes carry max-mode provenance and a BuildKit SBOM.
6. For a release, the read-only `sbom` job writes SPDX SBOMs of the pushed digests and
   `release-assets` attaches them to the GitHub release. They describe the amd64 image.
7. Check the result:

   ```bash
   docker manifest inspect sil3ntcor3/rulewarden:X.Y.Z            # lists linux/amd64 and linux/arm64
   docker manifest inspect sil3ntcor3/rulewarden-executor:X.Y.Z
   docker run --rm sil3ntcor3/rulewarden:X.Y.Z version            # prints vX.Y.Z
   ```

### 8.2 Things not to do

- **`push` failed.** Before the tag step, nothing anyone pulls has changed: the digests it
  pushed have no tags. A layer mismatch ("pushed layers differ from the scanned tarball's")
  means the second build missed the cache; re-run the whole workflow run, not only the failed
  job. If the tag step itself failed after tagging web, re-run the failed jobs; that re-tags
  both.
- **Never tag an older commit with a newer version than an existing release**, and never re-run
  an old tag's release. Either one moves `latest`, `X` and `X.Y` backwards.
- **Helper images are bumped by hand.** The helper images pinned by digest in `images.yml`
  and `release.yml` (the QEMU binfmt image, BuildKit and the BuildKit SBOM scanner) and the
  Dockerfile's `# syntax=` frontend are not covered by Dependabot. Look up a new digest with
  `docker buildx imagetools inspect <image>:<tag>`, and review the change like any other.
  BuildKit, the frontend and the SBOM scanner also run in the `push` job, which holds the
  Docker Hub credentials. Keep BuildKit's pin the same in both files, so the push build
  reuses the `images` job's cache.

## 9. A required check is stuck

- **A check failed or hung.** Re-run the failed job from the Actions page. If it fails again,
  read its log: a real failure needs a fix, not a bypass.
- **A check shows as skipped.** A job skipped on a push counts as passed. For example
  `dependency-review` runs only on pull requests.
- **Never** remove a required check from the branch protection settings, or bypass it, to get
  a change merged.
- **E2E failures.** The `e2e` job uploads an artifact named `e2e-failure` (Playwright traces
  and the compose logs; the test credentials file is not included). The traces and
  `compose.log` still contain the throwaway stack's admin password, TOTP secret and setup
  token. That stack is discarded with the runner, so they open nothing, but treat the artifact
  as sensitive and don't paste it into issues. Download it and open a trace with
  `npx playwright show-trace <trace.zip>`. The job also fails when the runner's
  ruleset differs from its baseline after the tests, and the log then shows the diff. See
  [`e2e/README.md`](../e2e/README.md).
