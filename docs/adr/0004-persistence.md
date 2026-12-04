# ADR-0004: Persistence across reboots

- **Status:** Proposed (Checkpoint 2)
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
  - a header comment saying the file is managed by rulewarden, with the version id and a
    SHA-256 of the body.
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

## Consequences

- **Positive:** confirmed rules load before the network comes up, with no app dependency at boot.
  Recovery uses standard Debian tools: edit or remove `/etc/iptables/rules.v4`.
- **Negative:** one host package to install. Admins must not run `netfilter-persistent save` or
  `reload` on a Docker host. The runbook explains why, rulewarden detects it, and a Docker restart
  recovers Docker's rules.
- **To verify in Phase 2:** that Docker 29 preserves an existing `DOCKER-USER` chain and our hook
  inside it across daemon restarts. This can't be done on a shared host. It will be tested in a
  disposable VM or a Docker-in-Docker integration job before relying on it. If Docker does flush
  it, the FORWARD hook falls back to FORWARD position 1 with automatic repositioning.
