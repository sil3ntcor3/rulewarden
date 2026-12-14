# Operations runbook

> **Status:** §1–§9 are written. The lockout recovery procedure (§1) is tested in Phase 2; the
> install, upgrade, backup and restore sections (§4–§7) are exercised by CI's `upgrade-restore`
> job.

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
4 (warning) for `auth.login_failed`, `auth.login_throttled`, `auth.locked`, `apply.failed`,
`apply.rolled_back` and `drift.detected`, and 5 (notice) for everything else. tcp and tls use
octet-counting framing; udp sends one datagram per event.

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

## 4. Install

You need an Ubuntu or Debian host with Docker and Compose, and console access in case of a
lockout (§1). The commands are the README's Quick start. This section adds what the README
leaves out.

### 4.1 Get the images and start the stack

From Docker Hub, with no build step. Clone the release you will run, so the compose files match
its images (for `edge`, clone without `--branch`):

```bash
git clone --branch v0.9.1 https://github.com/sil3ntcor3/rulewarden.git && cd rulewarden
```

```bash
cp .env.example .env
```

Edit `.env`: set `RULEWARDEN_SECRET_KEY` (generate it with `openssl rand -base64 32`) and
`RULEWARDEN_LISTEN` (a management address such as `192.0.2.10:9473`; the default
`0.0.0.0:9473` listens on every network). Then pick the image tag:

```bash
sed -i 's/^RULEWARDEN_VERSION=.*/RULEWARDEN_VERSION=0.9.1/' .env
```

Pin the same release version as the clone, so an upgrade happens only when you change it (§5).
For `edge`, which follows `main` including changes not yet released, set `edge` instead. From
source, build the two images as in the README, set `RULEWARDEN_VERSION=dev`, and carry on below.
Every later `docker compose` command reads `RULEWARDEN_VERSION` from `.env`, so keep it set.
For IP sets, [choose a build with the feature and configure the host](../README.md#ip-sets)
before starting the stack. The 0.9.1 example predates IP sets.

```bash
docker compose up -d
```

Keep a copy of `.env` somewhere safe and separate from the host. A restore needs its
`RULEWARDEN_SECRET_KEY` (§6).

### 4.2 First login

The first start prints a setup token and the certificate fingerprint:

```bash
docker compose logs web | grep setup_token
```

```bash
docker compose logs web | grep sha256
```

Open `https://<RULEWARDEN_LISTEN>/setup`. Your browser warns about the self-signed certificate.
Compare the `sha256` value in the log with the fingerprint the browser shows before you accept
it. Enter the setup token and create the first admin. The token is single-use and expires. It is logged at each start
while no admin exists.

### 4.3 TLS

With both `RULEWARDEN_TLS_CERT` and `RULEWARDEN_TLS_KEY` empty, the web service makes a
self-signed certificate on first run and keeps it in its data volume. To use your own, set both
in `.env` to paths **inside the web container** and mount the files read-only. Put the mount in
a `docker-compose.override.yml` next to `docker-compose.yml`, which Compose reads on its own:

```yaml
services:
  web:
    volumes:
      - /etc/rulewarden/tls/ui.crt:/tls/ui.crt:ro
      - /etc/rulewarden/tls/ui.key:/tls/ui.key:ro
```

Then set `RULEWARDEN_TLS_CERT=/tls/ui.crt` and `RULEWARDEN_TLS_KEY=/tls/ui.key`. The web
container runs as user 65532, so the key must be readable by it. Setting only one of the two is
an error.

### 4.4 Host settings in `.env`

- `RULEWARDEN_FOREIGN_EDITS`: `allow` (default) lets an admin unlock a tool owner such as
  Docker in the UI. `deny` makes the executor refuse every edit to tool-owned chains, whatever
  the UI says.
- `RULEWARDEN_PERSIST`: `netfilter-persistent` (default) writes the boot file
  `/etc/iptables/rules.v4` after each confirm, once the `iptables-persistent` package is
  installed. Install it as the README's "Persistence across reboots" shows, preseeded so it
  does not save the current ruleset. `none` never writes the boot file.
- `RULEWARDEN_BACKEND`: `auto` (default), `nft` or `legacy`. On a host that uses the
  iptables-legacy backend, add the overlay to every `docker compose` command, and create the
  lock file it mounts first:

  ```bash
  sudo touch /run/xtables.lock
  ```

  ```bash
  docker compose -f docker-compose.yml -f docker-compose.legacy.yml up -d
  ```

- For ipset on nft hosts, include `docker-compose.ipset.yml` in `COMPOSE_FILE` in
  `.env`. The iptables set match needs `NET_RAW` even when the executor can already
  list sets. The legacy override includes it. When using netfilter-persistent, install
  `ipset` and the `12-rulewarden-ipset` plugin on the host, including on a replacement
  host during recovery. Follow the [IP set setup guide](../README.md#ip-sets).
  Keep the overlay and plugin in place while any managed sets remain.
- A bad value in `RULEWARDEN_FOREIGN_EDITS`, `RULEWARDEN_PERSIST`,
  `RULEWARDEN_EXTRA_TOOL_PREFIXES`, `RULEWARDEN_MIN_TIMER` or `RULEWARDEN_MAX_TIMER` stops
  the executor from serving, with a log line naming the variable. It still rolls back a
  pending apply first, and `rollback-pending` works whatever these say. With bad extra
  prefixes, neither restores missing `RW-*` chains at start-up: fix the value and start the
  executor again.
- If ufw or firewalld is active, rulewarden shows a red banner and refuses applies until an
  admin acknowledges it. See §1.6. On Ubuntu, installing `iptables-persistent` removes ufw.

### 4.5 Check the install

Run the checks in §7. At least confirm that both containers are `healthy` and that
`/healthz` answers `ok`.

### 4.6 Verify IP set persistence

Use these checks on a host that boots with `netfilter-persistent`. For
`RULEWARDEN_PERSIST=none`, use just the [runtime checks](../README.md#3-apply-the-configuration-and-verify).

**Check the host and the executor.** Run these commands from the deployment directory.

```bash
systemctl is-enabled netfilter-persistent
sudo test -x /usr/sbin/ipset && echo "Host ipset is executable"
sudo run-parts --test /usr/share/netfilter-persistent/plugins.d
sudo cmp scripts/12-rulewarden-ipset /usr/share/netfilter-persistent/plugins.d/12-rulewarden-ipset
docker compose exec -T executor test -x /host/usr/share/netfilter-persistent/plugins.d/12-rulewarden-ipset
docker compose exec -T executor rulewarden-executor status
```

Expect `enabled`. [`run-parts --test`](https://manpages.debian.org/trixie/debianutils/run-parts.8.en.html)
lists executable plugins without running them. Check that `12-rulewarden-ipset` comes before
`15-ip4tables`. Both `cmp` and the container's `test` should exit successfully without output.
Expect `persist_detected` to be true. If only the container check fails, check the
`/usr/share/netfilter-persistent:/host/usr/share/netfilter-persistent:ro` mount in
`docker-compose.yml` and recreate the executor after resolving any pending apply.

**Check a confirmed set.** Use an existing address set and one of its members in place of
`RWSET-laptop` and `192.0.2.10`. On a test host you can create `laptop` with just that
address and no firewall rule. Review the draft for unrelated edits, apply, test access
and confirm. A draft alone does not write the boot file.

```bash
sudo grep -F ' RWSET-laptop ' /etc/iptables/rules.v4
sudo ipset test RWSET-laptop 192.0.2.10
```

Look for both `# rulewarden-ipset create` and `# rulewarden-ipset add` records, a successful
membership test and an **intact** boot file in **Settings → Persistence**. If records are
missing, check the executor log and review any manual edits to the file before using
**Rewrite the boot file from the last confirmed state**. Never run
`netfilter-persistent save` or `reload` to test this on a Docker host.

**After the next planned reboot**, with console access available, check the current boot
and repeat the membership test.

```bash
sudo journalctl -b -u netfilter-persistent --no-pager
sudo ipset test RWSET-laptop 192.0.2.10
docker compose logs --timestamps executor | grep -E 'start-up restore|restored the last confirmed state'
docker compose exec -T executor rulewarden-executor status
```

Check that the boot service completed without errors, membership still matches,
`persist_file` is `intact` and **Drift** shows no unexpected changes. The log filter should
find no restore messages from this boot. If the executor recovered the last confirmed
state, investigate the boot service even if the set is present.
If you created a temporary set, remove it through **IP sets**, review, apply and confirm.

## 5. Upgrade

Upgrades go through five steps. Schema migrations run by themselves when the new web service
starts. There is no downgrade path: a database from a newer rulewarden is refused by an older
one.

1. **Check that no apply is pending.** Look at the dashboard, or run:

   ```bash
   docker compose exec executor rulewarden-executor status
   ```

   If it reports a pending apply, confirm it or roll it back in the UI first. Stopping the
   executor (step 4 recreates it) sends it SIGTERM, and SIGTERM rolls an unconfirmed apply
   back (ADR-0003). An upgrade should not decide that for you. A backup also refuses to run
   while an apply is pending (§6.4).

2. **Take a backup**, as in §6.1, and check that the file is not empty. This is also your way
   back. If the web service answers `unknown command "backup"`, this install is too old to
   have the command. It cannot take this backup, and so cannot be rolled back this way. For
   that first upgrade, stop the stack (`docker compose down`) and copy the
   `rulewarden_web-data` and `rulewarden_executor-state` volumes with your usual volume backup
   method.

3. **Change `RULEWARDEN_VERSION` in `.env`, refresh the compose files and pull.** The compose
   file can change between releases. When you run from Docker Hub images, take
   `docker-compose.yml` and `docker-compose.legacy.yml` from the release you are installing.
   The repository you cloned in §4.1 has them:

   ```bash
   git fetch --tags
   ```

   ```bash
   git checkout vX.Y.Z -- docker-compose.yml docker-compose.legacy.yml
   ```

   For IP sets, follow [§5.2](#52-enable-ip-sets-on-an-existing-installation) to refresh
   the override and the installed boot helper before starting the new images.
   For `edge`, run `git pull` instead. Check `git diff` for changes you need to repeat in your
   `docker-compose.override.yml`. Then:

   ```bash
   sed -i 's/^RULEWARDEN_VERSION=.*/RULEWARDEN_VERSION=X.Y.Z/' .env
   ```

   ```bash
   docker compose pull
   ```

   From source, rebuild both images as in the README instead of pulling.

4. **Start the new version.**

   ```bash
   docker compose up -d
   ```

   Upgrade both images together. A new web service against an older executor cannot back up:
   it refuses with "the executor does not support backups (it is older than this web
   service)".

5. **Check health** with §7. Then sign in, open the Drift page and confirm that nothing
   unexpected shows.

### 5.1 Rolling back an upgrade

There is no downgrade. To go back, restore the backup from step 2 with the old version set:

1. Stop the stack (`docker compose down`, which keeps the volumes).
2. Set `RULEWARDEN_VERSION` in `.env` to the old version, and restore the old compose files
   the same way as in step 3.
3. Run the restore of §6.6 with `--replace` for both services, then `docker compose up -d`.

The backup holds the database and the confirmed ruleset as they were before the upgrade.
Anything done in the UI after the backup is lost. If the old version refuses the archive as
"made by a newer rulewarden", you took the backup with the wrong version: use the one from
step 2.

If step 2 had to be a volume copy (the install had no `backup` command), roll back by stopping
the stack, putting the copied `rulewarden_web-data` and `rulewarden_executor-state` volumes
back, setting the old `RULEWARDEN_VERSION` and compose files as above, and running
`docker compose up -d`. There is no restore command in that case.

### 5.2 Enable IP sets on an existing installation

1. From your current Compose directory, run `docker compose exec executor rulewarden-executor status`.
   Note `backend`, `persist_mode` and `persist_detected`. Resolve any pending apply and
   [back up the installation](#6-backup-and-restore). Keep your existing `.env`, secret key,
   project name, volumes and custom overrides.
2. **If the IP sets page is already available** and both images match, keep your current
   version. Check for `docker-compose.ipset.yml` and `scripts/12-rulewarden-ipset` in that
   version's checkout. Copy any missing files from the same revision, preserving their paths.
3. **If upgrading from an older build**, select a [version with IP sets](../README.md#ip-sets).
   Before refreshing files, check `git status --short` and preserve local edits to the
   files below. For a tagged release, replace `vX.Y.Z` with the selected tag. For `edge`,
   use `origin/main` in place of `vX.Y.Z` after verifying the build has been published.

   ```bash
   git fetch --tags origin main
   git checkout vX.Y.Z -- docker-compose.yml docker-compose.legacy.yml \
     docker-compose.ipset.yml scripts/12-rulewarden-ipset
   ```

   Set `RULEWARDEN_VERSION` in your existing `.env` to the release number without `v`
   or to `edge`, then run `docker compose pull web executor`. For source builds, check
   out the full revision, run both [build commands](../README.md#from-source) and keep
   `RULEWARDEN_VERSION=dev` in your existing `.env`.
4. [Configure set matching](../README.md#1-enable-set-matching) for your backend and
   [install or update the boot plugin](../README.md#2-install-the-boot-plugin) on hosts
   using `netfilter-persistent`. Updating the checkout leaves the installed copy unchanged.
5. [Apply the configuration and check the executor](../README.md#3-apply-the-configuration-and-verify).
   Open **IP sets** to check for [remaining warnings](../README.md#troubleshoot-ip-set-warnings).
   On hosts with boot persistence, [verify the plugin and saved sets](#46-verify-ip-set-persistence).

## 6. Backup and restore

### 6.1 Take a backup

```bash
docker compose exec -T web rulewarden backup > rulewarden-20261211.tar
```

The command streams one tar archive to stdout, so redirect it to a file. It refuses to write
to a terminal. It prints `backup written: <n> members, schema <n>` on stderr when it is done.
Run it with the stack up. It needs both services, and it changes nothing in either.

Use `-T`: without it, `docker compose exec` allocates a terminal and the command refuses.

If the command fails halfway (disk full, a broken pipe), the redirect has already created the
file and it holds a partial archive. The exit status is 1. Delete the file. A restore refuses
a partial archive anyway.

### 6.2 What is in the archive, and what is not

In the archive (`manifest.json` comes first, and holds the format version, the rulewarden
version, the database schema version and a sha256 and size for each member):

- `web/rulewarden.db`: users, Argon2id password hashes, sealed TOTP secrets, recovery-code
  hashes, drafts, every ruleset version, the apply history, the audit log and settings. The
  `sessions` table is **empty** in the copy, so a restore never brings back a sign-in. Drafts
  are kept.
- `executor/last-confirmed.rules`: the last confirmed ruleset (ADR-0004). It is absent when
  nothing has been confirmed yet.
- `executor/outcomes.json`: the apply outcomes that web reconciles.

Not in the archive:

- **`.env`.** It holds `RULEWARDEN_SECRET_KEY`, which unseals the TOTP secrets. Without the
  same key, restored users cannot use their 2FA and must re-enrol it. **You need both the
  archive and `.env`.**
- **The self-signed TLS certificate.** It lives in the data volume but is not backed up. A
  restored host makes a new one on first start, so the fingerprint changes. Compare it with
  the log again (§4.2). A certificate you supplied yourself (§4.3) is yours to keep.
- **Live sessions.** Everyone signs in again after a restore.
- **The kernel's rules and the boot file.** The archive holds the confirmed ruleset, not the
  host's live state.

### 6.3 Handle the archive as sensitive

The archive is not encrypted. It holds password hashes, sealed TOTP secrets, recovery-code
hashes, the audit log and every ruleset version. The secrets are hashed, or sealed with a key
that is not in the archive, but treat it like a credential:

- Keep it mode `0600` (`umask 077` before you create it).
- Store it **apart from `.env`**. Together they open everything; either alone does not.
- Never print it to a terminal or paste it into a ticket.

### 6.4 When a backup is refused

All refusals exit with status 1 and write nothing to stdout, so the file you redirected to is
empty. Delete it.

- **"an apply or hook repair is in progress"**: an apply is pending (in web's store or the
  executor's journal), or a hook repair is in flight. Confirm or roll back, wait for the repair,
  then run the backup again. No archive ever holds a pending state.
- **"state changed during backup, run it again"**: a confirm, an adopt or a new outcome landed
  while the backup ran. Run it again.
- **"refusing to write the backup to a terminal"**: you forgot the redirect or `-T`.
- **"the executor does not support backups (it is older than this web service)"**: upgrade the
  executor image to the same version as web (§5).

### 6.5 A scheduled backup

rulewarden has no scheduler. Use cron on the host, not in a container. This line writes a dated
file at 03:00 with mode `0600` and removes it if the backup fails. In a crontab, `%` has to be
escaped:

```cron
0 3 * * * umask 077; ts=$(date +\%F); cd /opt/rulewarden && docker compose exec -T web rulewarden backup > "/var/backups/rulewarden/rulewarden-$ts.tar" || rm -f "/var/backups/rulewarden/rulewarden-$ts.tar"
```

The user whose crontab holds the line must be able to run `docker`. Create
`/var/backups/rulewarden` first, mode `0700`, and replace `/opt/rulewarden` with your checkout.
Prune old files yourself, and copy them off the host to somewhere that is not next to
`.env`. Cron sends mail on failure only if the host has a mailer; check the newest file's size
now and then.

### 6.6 Restore

A restore is offline and has two commands, one per volume, that read the same archive. The
archive must come from the same or an older rulewarden. A newer archive is refused ("made by a
newer rulewarden"); install that version or a newer one first.

1. Stop the stack. Keep the volumes:

   ```bash
   docker compose down
   ```

   On a new host there is nothing to stop. Do the install steps of §4.1 up to, but not
   including, `docker compose up -d`, and copy the old `.env` in (the same
   `RULEWARDEN_SECRET_KEY`).

2. Restore the web database:

   ```bash
   docker compose run --rm --no-deps -T web restore < rulewarden-20261211.tar
   ```

3. Restore the executor state:

   ```bash
   docker compose run --rm --no-deps -T executor restore < rulewarden-20261211.tar
   ```

4. Start the stack and run the checks in §7:

   ```bash
   docker compose up -d
   ```

`--no-deps` is required. Without it, Compose starts the executor because `web` depends on it,
and the executor could run its start-up restore (§6.7) in the middle of your restore. Pass `-T`
too, so stdin is the archive. Both commands take the subcommand only (`restore`), because the
images' entrypoint is the binary.

Each restore refuses when its volume already holds data. On a host that has been running, add
`--replace` to both commands. A restore on top of data **replaces** it. The web restore
replaces the old database in one rename just before it finishes, so keep the archive (and, if you
want a way back, a copy of the old volume) until the stack is up again.

The restores check the manifest's hashes first. A truncated, edited or damaged archive is
refused as "corrupt", and the target directory is left as it was. Each command exits 0 when it
is done, 1 when it refuses or fails, and 2 for a usage error.

Other refusals:

- **"the executor is running: stop the stack first"**: the executor's restore cannot take the
  state-directory lock, or web's restore could not confirm that the executor is stopped. Web's
  restore goes ahead only when the socket is missing or refuses connections; an answer, a
  permission error, a timeout or a garbled reply all refuse, and the message names the cause.
  Run `docker compose down` and use `--no-deps`. The web restore can tell that the executor is up, but not that the web
  container is, so make sure the whole stack is stopped.
- **"an unconfirmed apply or hook repair is journalled in the state directory"**: the executor
  restore refuses while `pending.json` or `repair.json` exists, **even with `--replace`**.
  Deleting the journal would leave an unconfirmed apply live with nothing to roll it back.
  Roll it back first, then run the restore again:

  ```bash
  docker compose run --rm executor rollback-pending
  ```

  This is the same command as in §1.2.

A restore that was killed midway can leave `.restore-*` temporary files in the volume. They do
no harm. Run the restore again with `--replace`.

Neither restore touches the kernel or the boot file, and neither writes a journal.

### 6.7 What happens next

- **A rebuilt host** (no `RW-*` chains in the kernel): at its next `serve`, the executor runs the
  start-up restore (ADR-0004), with no rollback timer. It applies the confirmed ruleset from the
  archive, then runs the drift and hook checks against it. Restoring onto a host therefore
  brings the confirmed ruleset back into the kernel when rulewarden's chains are missing. It
  happens when the executor starts, before the UI is up, so inspect the ruleset **before**
  step 4 of §6.6 (`docker compose up -d`):

  ```bash
  tar -xOf rulewarden-20261211.tar executor/last-confirmed.rules
  ```

  Check that it still allows SSH and the source address you administer from. If it does not,
  do not restore the executor state: run only the web restore. The web database keeps the
  history, and the executor starts with no confirmed ruleset and applies nothing. Keep console
  access either way.
- **The same host** (the `RW-*` chains are still live): the executor does not apply anything.
  If the live rules differ from the restored confirmed state, the Drift page shows the
  difference. Adopt it or discard it as usual (§1.1 explains the cautions about adopting).
- **The boot file** is not touched by the restore. It is rewritten at the next confirm or
  adopt, from the restored confirmed state. The file's confirmed-at time then shows the time of
  the restore, because restoring sets the modification time of `last-confirmed.rules`. That is
  cosmetic.
- **Audit and history** come back with the database. The restore does not add spurious apply or
  audit events: outcomes already seen are not audited twice.

## 7. Health checks and logs

### 7.1 Container health

```bash
docker compose ps
```

Both services should say `healthy`. The web container's check is `rulewarden healthcheck`,
which asks its own HTTPS listener. The executor's is `rulewarden-executor status`, which asks
the socket. A container is `starting` for up to 20 s (web) or 10 s (executor), and `unhealthy`
after three failed checks, 30 s apart. `web` waits for a healthy executor before it starts.

### 7.2 `/healthz`

```bash
curl -k https://192.0.2.10:9473/healthz
```

Use your `RULEWARDEN_LISTEN` address. `-k` is needed with the self-signed certificate. It needs
no sign-in.

- `ok`: the database is readable and the executor answers.
- `ok (executor unreachable)`: web is up but cannot reach the executor. No apply can run.
  Check the executor's log.
- `database unavailable` (HTTP 503): web cannot read its database.

#### `/readyz`

`/readyz` answers `ready` only while the database and the executor both answer. Otherwise it
returns 503 with `database unavailable` or `executor unreachable`. A pending apply or a read-only
executor is still ready. Use it for an external monitor or a reverse-proxy check. The container
`HEALTHCHECK` stays on `/healthz`, so web is not restarted while the executor is down.

### 7.3 The executor's status

```bash
docker compose exec executor rulewarden-executor status
```

It prints one line of JSON: the backend, the iptables version, the persistence mode and boot
file state, the pending apply (if any) and the executor version. It exits 1 if the executor does
not answer.

### 7.4 Logs

```bash
docker compose logs --no-log-prefix web
```

```bash
docker compose logs --no-log-prefix executor
```

Both services write one JSON object per line to stdout. These fields appear:

- `time`, `level` (`INFO`, `WARN` or `ERROR`) and `msg` on every line.
- `component`: `web` or `executor`, on every line.
- `apply_id`: on the executor's apply lines. Follow one apply from `applied; awaiting
  confirmation` to `apply confirmed` or `apply rolled back`.
- `actor`: who asked, on `executor request` and the apply lines. `op`: the operation.
- `err`: the cause, on errors and many warnings. `reason`: why an apply was rolled back, or why
  the executor is read-only.
- `request_id`, `method`, `path`, `status`, `ms`, `ip`: on web's `http` lines, one per
  request. `/healthz`, `/readyz` and `/static/` are not logged. A 500 page shows the same `request_id`.

Worth watching:

- `level` `ERROR`, from either component.
- `starting in READ-ONLY mode` (executor): the host has tables rulewarden cannot represent,
  and applies are off. The `reason` says which.
- `apply rolled back`, `post-apply verification failed; rolling back`, and `CRITICAL: plain
  rollback failed` (executor): an apply did not stick. See §1.
- `confirmed, but not persisted` (an error) and `boot file:` (warnings) from the executor: the
  confirm worked but the boot file did not.
- `hook repair failed` and `hook repair not done`: see §1.5.
- `rulewarden's chains were missing; restored the last confirmed state`: the start-up restore
  ran (§6.7).
- `pending apply found at start-up; rolling back`: the executor was stopped during an apply.
- `listening on all interfaces` (web): `RULEWARDEN_LISTEN` is `0.0.0.0`.
- `drift scan`, `drift: ...` and `syslog: ...` warnings (web).

The setup token is logged as `setup_token` at first run only. Log lines can carry client
addresses, so treat them as private.

### 7.5 Warnings in the UI

- **Drift** in the nav bar and a dashboard banner: the live ruleset differs from the last
  confirmed state. See §1.1 and §1.5.
- **Persistence** line on the dashboard: shows the boot file, or says that confirmed rules are
  lost at reboot (no `iptables-persistent`, or `RULEWARDEN_PERSIST=none`). A modified boot file
  is flagged, and an admin can rewrite it from Settings → Persistence.
- **Read-only mode** banner: the executor refuses applies. The banner gives the reason.
- **ufw or firewalld** banner: see §1.6.

The audit log has its own page and NDJSON export. To keep a copy off the host, see §3.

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

1. In a pull request, move the CHANGELOG's `[Unreleased]` entries under
   `## [X.Y.Z] - <date>`, add its link at the end of the file and point `[Unreleased]` at
   `vX.Y.Z...HEAD`. Change the pinned version in the README's quick start, in §4 and in
   `.env.example`, and the `--branch` of both clone commands, to `X.Y.Z`. Merge it; that merge
   commit is the one you tag.
2. Make sure CI is green on the commit you want to release, and that the commit is on `main`.
3. Tag the commit and push the tag:

   ```bash
   git tag -s vX.Y.Z <sha>
   git push origin vX.Y.Z
   ```

4. The gate job then checks that a CI run on a push succeeded for that exact commit, and that
   the commit is the tip of `main` or one of its ancestors. If either check fails, nothing is
   built or pushed. If you pushed the tag before CI on that commit finished, the gate fails:
   wait until CI is green, then re-run the Release workflow run for the tag from the Actions
   page.
5. The `images` job (`.github/workflows/images.yml`, no secrets; it also runs on every pull
   request) builds both images for linux/amd64 and linux/arm64 into tarballs, scans all four
   with Trivy (vulnerabilities: CRITICAL and HIGH, unfixed ones ignored; secrets: every
   severity) and starts each once with `version`, which must print exactly the version.
6. Only if all of that passed does the `push` job log in. It pushes both images **by digest,
   without tags**. The push is a second build from the `images` job's layer cache, so the job
   then compares each platform's pushed layers (`rootfs.diff_ids`) with the scanned tarball's
   (`RootFS.Layers`) and fails on any difference. Only then does it tag both images, back to
   back, with `docker buildx imagetools create`, and check that every tag resolves to the
   checked digest. Pushes carry max-mode provenance and a BuildKit SBOM.
7. For a release, the read-only `sbom` job writes SPDX SBOMs of the pushed digests and
   `release-assets` attaches them to the GitHub release. They describe the amd64 image.
8. Check the result:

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
