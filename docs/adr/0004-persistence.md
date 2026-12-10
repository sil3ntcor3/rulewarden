# ADR-0004: Persistence across reboots

- **Status:** Accepted (Checkpoint 2), amended 2026-12-05 in Phase 3 (see "Amendment")
- **Date:** 2026-12-04

## Context

Kernel rulesets are lost on reboot. Confirmed managed state must come back at boot, while:

- unconfirmed changes must **never** be persisted;
- Docker must recreate its own rules (persisting them is harmful, because container IPs change);
- there should be no window during boot where the host is unprotected, if avoidable.

On Ubuntu and Debian the standard mechanism is the `netfilter-persistent` package with its
`iptables-persistent` plugin. Early in boot (before `network-pre.target`) it runs
`iptables-restore < /etc/iptables/rules.v4`, a restore **without** `--noflush`.
`iptables-persistent` 1.0.24 is the version available on Ubuntu 26.04, and it declares no
package conflict with ufw.

## Options considered

1. **Integrate with netfilter-persistent.** rulewarden writes `/etc/iptables/rules.v4`
   containing **only the persistable state**: rulewarden-owned and unowned chains and rules,
   plus policies. Tool-owned rules are never included.
   - ✅ Loads early in boot, before the network and before Docker, so there is no exposure
     window.
   - ✅ Works even if Docker or rulewarden fails to start. Standard, familiar and documented.
   - ⚠️ Needs the package installed on the host (one `apt install`).
   - ⚠️ Footgun: `netfilter-persistent save` overwrites the file with the *full* ruleset,
     Docker's included. `netfilter-persistent reload` on a running host flushes the tables listed
     in the file, Docker's rules included.
2. **App-owned boot restore**: the executor re-applies the last confirmed state when its
   container starts.
   - ✅ Nothing to install on the host.
   - ❌ Only runs once Docker and the container have started, leaving a boot window with default
     ACCEPT policies (seconds to minutes, or forever if Docker fails). It depends entirely on the
     app being healthy.
3. **Custom host systemd unit** shipped by rulewarden that runs `iptables-restore --noflush`
   early.
   - ✅ Early boot, and avoids the reload footgun.
   - ❌ Needs installing a root-owned unit on the host outside Docker, which is non-standard,
     and it duplicates netfilter-persistent.

## Decision

**Option 1 as the primary mechanism, with option 2 as reconciliation.**

- When `RULEWARDEN_PERSIST=netfilter-persistent` (the default), the executor writes
  `/etc/iptables/rules.v4` atomically (temp file, `fsync`, `rename`, mode `0640`) **only after a
  confirm**. The file contains:
  - the built-in chain policies, the `RW-*` chains, user chains not owned by a tool, and the
    unowned rules in built-in chains, in their confirmed order;
  - **no tool-owned rules or chains.** Edits to Docker's or ufw's chains are **runtime-only**,
    because those tools rebuild their rules themselves (Docker on container or daemon start,
    ufw on reload or boot). Persisting them would restore stale container IPs or fight the tool.
    The UI labels every such edit "runtime only: not restored at boot" in the draft, the diff
    and the history;
  - the hooks. At boot, the FORWARD hook is written as `-I FORWARD 1 -j RW-FORWARD` because
    `DOCKER-USER` does not exist yet. When Docker starts and the executor reconciles, the hook is
    moved into `DOCKER-USER` (ADR-0005).
  - a header comment saying the file is managed by rulewarden, with the time the state was
    confirmed and a SHA-256 of the body.
- The executor detects whether the package is installed by checking for
  `/usr/share/netfilter-persistent/plugins.d/15-ip4tables` (read-only bind mount). If it is
  missing, the UI shows a persistent **"Changes will not survive a reboot"** warning with the
  install instructions.
- **Start-up reconciliation** (option 2) always runs. When the executor starts, if live managed
  state differs from `last-confirmed.rules` (for example after a reboot without
  netfilter-persistent, or after a `reload`), it applies the last confirmed **persistable** state
  through the normal atomic path, without a timer because it is restoring known-confirmed state,
  and audits it. Tool-owned chains are never reconciled.
- **Footgun detection:** every drift scan checks the hash of `rules.v4`. If someone ran
  `netfilter-persistent save`, the UI raises a high-severity notice and offers to rewrite the file
  from the last confirmed version.
- `RULEWARDEN_PERSIST=none` disables writing (for hosts managed by other tooling), and
  reconciliation still runs.

### Install note for the README

```bash
# Preseed so the installer does NOT save the current ruleset (which includes Docker's rules)
echo "iptables-persistent iptables-persistent/autosave_v4 boolean false" | sudo debconf-set-selections
echo "iptables-persistent iptables-persistent/autosave_v6 boolean false" | sudo debconf-set-selections
sudo apt-get install -y iptables-persistent
```

## Amendment (2026-12-05, Phase 3)

Implementing this alongside drift detection (§5.3 of the architecture) changed three details:

1. **Start-up restore only when rulewarden's state is entirely gone.** Restoring on *any*
   difference would silently undo hand edits made while the executor was stopped, which is
   what drift detection exists to show. The executor now restores the last confirmed state
   only if it had at least one `RW-*` chain and **none** exists live (a reboot without the
   boot file, `iptables -F -X`, `netfilter-persistent reload`). Every other difference waits
   on the Drift page for an operator to adopt or discard. Decided by the maintainer.
2. **The boot file is written only when the plugin is installed.** With
   `RULEWARDEN_PERSIST=netfilter-persistent` and no `15-ip4tables` plugin, nothing is written
   and the UI warns. This avoids leaving a file nobody loads.
3. **`last-confirmed.rules` holds the full confirmed snapshot**, not just the persistable
   part. The start-up restore uses it as the target of the same merge as a history revert, so
   tool-owned rules stay as they are live and only rulewarden-owned and unowned rules are
   written. If the tool chain that held a hook (`DOCKER-USER`) doesn't exist yet, the hook goes
   to the top of the built-in chain that jumps to it, as in the boot file.

Drift adopt now also goes through the executor (`persist` op, guarded by a hash of the state
the user reviewed), so the boot file always matches the last confirmed version. The header
records the confirmation time rather than the version id, because the executor never learns
version ids.

The question of whether Docker 29 keeps `DOCKER-USER` and the hook across a daemon restart
now has a check (2026-12-10): `.github/workflows/docker-hooks.yml` runs weekly and on demand on
a disposable GitHub runner. It installs Docker Engine 29.10.1 (the latest 29.x, verified
2026-12-10), then runs the `dockerhost` tests in `internal/executor`, which restart the daemon
and check the hook and hook repair against Docker's own chains. The job is informational and
not part of branch protection, because it restarts Docker and edits the firewall of its
runner. **Finding: pending first run.** It is recorded here after the workflow has run. Until
then the answer is unknown, and automatic hook repair (ADR-0005 §5) is what covers the case
where Docker does remove the hook.

## Consequences

- **Positive:** confirmed rules load before the network comes up, with no app dependency at boot.
  Recovery uses standard Debian tools: edit or remove `/etc/iptables/rules.v4`.
- **Negative:** one host package to install. Admins must not run `netfilter-persistent save` or
  `reload` on a Docker host. The runbook explains why, rulewarden detects it, and a Docker restart
  recovers Docker's rules.
- **To verify:** that Docker 29 preserves an existing `DOCKER-USER` chain and our hook inside
  it across daemon restarts. It can't be tested on a shared host, so the weekly CI job above
  does it on a throwaway runner (pending first run). If Docker does flush it, the hook is gone
  from every chain, so the drift scan lists it with **Repair now** rather than re-inserting it
  (ADR-0005 §5); while `DOCKER-USER` is absent, the repair puts it at FORWARD position 1.
