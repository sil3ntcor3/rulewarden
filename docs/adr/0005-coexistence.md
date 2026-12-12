# ADR-0005: Coexistence with Docker, ufw, firewalld and native nftables

- **Status:** Accepted
- **Date:** 2026-12-04
- **Revision:** 2026-12-04, after Checkpoint 2 review. rulewarden must **allow modification of
  all chains**, including Docker's and ufw's. The first draft made them strictly read-only.
  They are now *locked by default, unlockable per owner*, with impact analysis and
  runtime-only semantics.
- **Revision:** 2026-12-10, when hook repair, the ufw and firewalld banners and the
  redesigned Coexistence page were built. §5 and §6 now describe what was built, and the
  status is Accepted.
- **Revision:** 2026-12-10, after the final review: automatic repair only moves a hook that
  still has a live copy; a hook deleted from every chain waits for Repair now (§5), so the
  runbook's emergency unhook holds.

## Context

On a real homelab host, rulewarden is rarely the only thing writing netfilter rules. The
reference development host (Ubuntu 26.04) has:

- **Docker 29** using its iptables backend. Docker owns chains in filter, nat and raw (`DOCKER`,
  `DOCKER-USER`, `DOCKER-FORWARD`, `DOCKER-CT`, `DOCKER-BRIDGE`, `DOCKER-INTERNAL`) **and**
  individual rules inside built-in chains: the FORWARD jumps, `nat PREROUTING/OUTPUT -j DOCKER`,
  the MASQUERADE rules in `POSTROUTING`, and direct-routing drops in `raw PREROUTING`.
- **ufw** installed, with its systemd unit "active" but ufw itself disabled (`ENABLED=no`, no
  chains). The systemd state alone is misleading, so rulewarden goes by the chains (§6).
- **A VPN client** that manages its own native nftables table (`table inet <vendor>`) with
  `policy drop` on the input and forward hooks. `iptables-save` does not show it, yet it is the
  host's effective input filter.

Docker has also announced that nftables will become its default backend in a future release.
Its rules would then move into native nftables tables, and `DOCKER-USER` would no longer exist.

Netfilter semantics that matter: with nf_tables, iptables chains and native nft base chains on
the same hook are **all** evaluated. An `ACCEPT` in one does not override a `DROP` in another,
so a packet must survive every base chain.

The product requirement is that operators can modify **any** iptables chain. The original brief
asks for other tools' chains to be "read-only by default" with an explanation. Both are
satisfied by a lock that is on by default and can be lifted deliberately.

## Decision

### 1. Classify every chain and rule by owner

| Owner | Detection | Default protection |
|---|---|---|
| rulewarden | `RW-*` chains and their hook rules | Editable |
| Unowned | Policies, plus anything not matched below | Editable (with lockout analysis) |
| Docker | Chain names `DOCKER`, `DOCKER-*`. Rules in built-in chains that jump to `DOCKER*`, `-j MASQUERADE` with `-s <docker bridge subnet>`, raw `PREROUTING -d <container ip> ! -i <bridge> -j DROP`. Bridge subnets and interfaces come from the snapshot itself (`docker0`, `br-*`). | **Locked** (unlockable) |
| ufw | Chains `ufw-*`, `ufw6-*`, plus rules jumping to them. **Active** only if those chains exist, not according to systemd. | **Locked** (unlockable) |
| firewalld | `systemctl` is not visible from the container, so: native table `inet firewalld`, or iptables chains matching firewalld's legacy naming (`*_direct`, `IN_*`, `FWD_*`) | **Locked** (unlockable) |
| fail2ban, Kubernetes, libvirt, CrowdSec, Tailscale, … | Prefix list (`f2b-`, `KUBE-`, `LIBVIRT_`, `CROWDSEC`, `ts-`), extended through the executor's host setting `RULEWARDEN_EXTRA_TOOL_PREFIXES`, which is checked first. The list is host configuration, not a UI setting, so a compromised web service cannot change how the executor classifies chains. | **Locked** (unlockable) |
| Native nft | Any table in `nft list tables` that is not one of iptables-nft's compatibility tables (`ip filter`, `ip nat`, `ip mangle`, `ip raw`, `ip security`) | **Read only.** Not iptables, so out of v1's scope. |

### 2. Unlocking tool-owned chains

- **UI gate:** Settings → Protection lists each detected owner with a toggle, *Allow editing
  Docker's rules* and so on. The default is off. Only admins can change it, the change needs
  step-up re-authentication, and it is audited. While unlocked, the owner's chains and rules
  show an "unlocked" badge, and a persistent notice lists the unlocked owners.
- **Host gate:** the executor setting `RULEWARDEN_FOREIGN_EDITS=allow|deny` (default `allow`).
  Setting it to `deny` disables tool-owned editing regardless of the UI. It's a hardening
  option for hosts where web compromise is the main concern.
- **Per-apply acknowledgement:** a draft that touches a tool-owned chain lists each affected
  owner. The apply dialog requires ticking "I understand Docker may overwrite these changes and
  that they are not restored at boot" (one tick per owner). The executor rejects the apply unless
  `owner_acks` covers every owner it detects in the touched chains.
- **Impact analysis:** Docker impact probes (published ports and container egress, see
  architecture §5.4) run whenever Docker-relevant chains are touched. Regressions escalate like
  lockout risks (typed confirmation, shorter suggested timer).
- **Runtime-only:** tool-owned edits are never persisted (ADR-0004) and never reconciled at
  start-up. Drift detection reports when the owning tool reverts them ("Docker overwrote your
  change from v43") and offers to re-apply or **Dismiss**. Re-apply only adds the merged chain
  to the user's draft and goes through the normal apply. Dismiss resolves the notice as `ignored`
  and is final; it is audited as `drift.dismissed`. A later confirmed change that removes, adds
  again or restores some of those rules takes them over from the older edit, which then watches
  only the rest (and is superseded when nothing is left); a change to other rules of the chain
  leaves it alone. Re-apply replays only what is left of the edit. After a reboot every watched
  edit shows as overwritten, since the start-up restore leaves tool-owned edits out.

### 3. How edits to other tools' chains are applied

They use the same mechanism as everything else (ADR-0003): per-chain atomic replacement, a
freshness check, and a three-way merge on rollback. Concretely:

- Untouched Docker and ufw chains are never in a payload, whether they are locked or not.
- rulewarden still never flushes a tool-owned chain **as a side effect**. A tool-owned chain is
  replaced only when the user edited that chain, and its full intended contents (including rules
  rulewarden can't model, carried byte-for-byte) are written back.
- Deleting a tool-owned chain, or the built-in rules that jump into it (for example
  `FORWARD -j DOCKER-FORWARD`), is allowed when unlocked. It is flagged by Docker impact analysis
  as "breaks forwarding for all containers", which requires the typed confirmation.

### 4. Where new rules go

New rules are created in rulewarden's own `RW-*` chains by default. Those chains are hooked at
position 1 of each built-in chain, or at position 1 of `DOCKER-USER` for FORWARD on Docker hosts.
Docker documents `DOCKER-USER` as "a placeholder for user-defined rules" that it evaluates before
its own forwarding rules. Users can also add rules directly to any editable chain at any position.
The default keeps the one-command off-switch, and keeps new rules out of chains a tool might
rebuild.

### 5. Hooks stay first

*As built (2026-12-10).* Docker may re-insert its own jumps on restart, which pushes a
rulewarden hook down or removes it. Every drift scan (web) asks the executor to repair broken
hooks, through the `repair-hooks` operation.

- **Automatic repair needs a live copy.** A scan asks only for hooks that still exist live
  somewhere: moved below other rules, duplicated, or left in the other FORWARD parent (the
  reboot case). A hook with no live copy at all is not sent: it is most often deleted on
  purpose, by the runbook's emergency unhook (`iptables -D INPUT -j RW-INPUT`), and putting it
  back within one scan interval would lock the admin out again. It stays hook drift with the
  note `# note: <hook>: hook is missing entirely; not re-inserted automatically (it may have
  been removed on purpose, e.g. the emergency unhook). Use Repair now to put it back.` and a
  **Repair now** button. The executor op itself still re-inserts a missing hook when asked;
  only Repair now asks for one.

- **The executor decides.** The request only names hooks. The executor checks each one itself,
  comparing its last confirmed state with its own live snapshot, and repairs a requested hook
  only when that check finds it broken. Every other requested hook gets a note. Only a hook
  that was at position 1 of its parent in the confirmed state is repaired.
- **Effective parent.** A hook's effective parent is its confirmed parent, with one exception:
  a hook confirmed in `DOCKER-USER` falls back to FORWARD while `DOCKER-USER` doesn't exist
  live (Docker not started yet, or on its nftables backend), and stray copies of it in FORWARD
  are removed once `DOCKER-USER` is back. A hook confirmed in FORWARD stays in FORWARD.
- **Payload.** One `iptables-restore --noflush` transaction holding only `-D` lines (extra
  copies and stray copies of the hook) and one `-I <parent> 1` line per hook. No other rule is
  written. It is syntax-checked with `--test`, journalled before the kernel is touched and
  verified by reading the ruleset back.
- **No rollback timer.** This is the second exception to the timer rule (invariant 3), after
  the start-up restore (ADR-0004): the repair only puts rulewarden's own rule back where the
  last confirmed version had it. `last-confirmed.rules` and the boot file are not touched.
  `RULEWARDEN_FOREIGN_EDITS` does not apply, because the hook is rulewarden's rule even
  inside `DOCKER-USER`. The executor refuses while it is read-only or an apply is pending.
- **Backoff (web).** A hook repaired, or failing to repair, 3 times within 10 minutes is paused
  until a person looks: its drift item shows the paused text, and operators get a **Repair
  now** button. Repair now clears that hook's count and repairs it once. Adopting or discarding
  the hook's drift, or switching the setting, also clears the counts. The counts are in
  memory, so a web restart clears them.
- **Audit and logs.** Each repair is audited as `hook.repaired` (actor `drift-scan` for scans,
  the username for Repair now). A failed repair is logged, counts toward the backoff and adds
  `# note: repair failed: <reason>` to the drift item; a paused hook keeps that note. A failed
  repair isn't audited as `hook.repaired` unless the kernel took it: when the payload was
  committed but the read-back check failed, the executor still reports the moves
  (`verified: false`) and web audits each as `hook.repaired` with `"verified": false` and the
  reason. A repair cut short by an executor restart is audited the same way, once, from the
  executor's recent outcomes. Other executor errors are only logged; after `apply_pending`
  the scan records no drift (the apply owns the kernel).
- **Setting.** Settings → Drift, "Repair rulewarden's hooks automatically" (default on, admin,
  step-up). Off, a moved hook is shown as drift only.

### 6. Warnings in the UI

| Situation | UI behaviour |
|---|---|
| A tool-owned chain is locked | 🔒 badge with the owner's name. Hovering or focusing shows why it is locked and how an admin can unlock it. |
| A tool-owned chain is unlocked | 🔓 amber badge. Every edit shows "runtime only, Docker may overwrite" inline. |
| ufw active (chains present) | Red banner on every page: "ufw is managing this firewall. Running `ufw reload`, `ufw enable` or `ufw disable` rewrites its chains and can conflict with rulewarden. Pick one tool for INPUT rules." Applies are refused until an admin acknowledges it on the Coexistence page (step-up, audited). The banner then turns amber and stays. The acknowledgement is dropped, and the drop audited, after the tool has been absent for 3 consecutive drift scans, so a `ufw reload` (which recreates its chains) doesn't lose it but a later re-enable asks again. The gate is web's alone: the executor doesn't enforce it. |
| firewalld active | Same banner and acknowledgement gate. The text warns that a firewalld reload can reset policy and flush iptables rules on some versions. |
| Native nft tables present | Amber panel: "These tables are managed by other software. Packets they drop are dropped even if an iptables rule accepts them." Includes a read-only `nft list table` view, and lockout analysis adds a note that it cannot see them. |
| Docker present | Info panel explaining Docker's chains, the lock, and that the recommended place for container port filtering is FORWARD rules in rulewarden's own chain (hooked from `DOCKER-USER`), matched on the original destination with `-m conntrack --ctorigdstport`. The port-forward wizard does this automatically. |
| Docker on the nftables backend (future) | Detected by the absence of `DOCKER*` iptables chains plus a native `docker` nft table. The FORWARD hook goes into FORWARD position 1. Info notes that Docker's nft rules are evaluated separately and can't be edited in v1. |

The first draft's "ufw installed but disabled" row was removed. Seeing it needs `/etc/ufw`
mounted into the executor, and a bind mount of a missing path makes Docker create that
directory on the host. ufw is therefore reported only as active (its chains exist) or not seen.

## Consequences

- **Positive:** operators can fix or adjust anything iptables can express, from one place. The
  defaults stay safe on busy Docker hosts, and every edit to another tool's rules is deliberate,
  acknowledged, impact-checked, timer-protected and audited.
- **Negative:** a wrong edit to Docker's chains can break every container. Mitigations: the lock
  (default on), the host-level `deny` option, Docker impact analysis, typed confirmation, and the
  rollback timer. Edits to tool-owned chains are inherently temporary, because the tool rebuilds
  them, and the UI is explicit about this.
- **Negative:** owner detection is heuristic for rules inside built-in chains. A misclassified
  Docker rule would appear as *unowned* and therefore editable without unlocking. Mitigations:
  Docker impact analysis runs on any touched chain whatever its owner, the classifier has
  extensive fixtures from real `iptables-save` dumps, and rules matching Docker's interfaces or
  subnets are classified as Docker-owned.
- **Follow-up:** whether Docker 29 keeps `DOCKER-USER` and the hook across a daemon restart is
  now checked weekly by CI (ADR-0004). Automatic repair is the fallback if it doesn't.
