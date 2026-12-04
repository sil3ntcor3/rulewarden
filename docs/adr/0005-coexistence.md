# ADR-0005: Coexistence with Docker, ufw, firewalld and native nftables

- **Status:** Proposed (Checkpoint 2)
- **Date:** 2026-12-04
- **Revision:** 2026-12-04, after Checkpoint 2 review. rulewarden must **allow modification of
  all chains**, including Docker's and ufw's. The first draft made them strictly read-only.
  They are now *locked by default, unlockable per owner*, with impact analysis and
  runtime-only semantics.

## Context

On a real homelab host, rulewarden is rarely the only thing writing netfilter rules. The
reference development host (Ubuntu 26.04) has:

- **Docker 29** using its iptables backend. Docker owns chains in filter, nat and raw (`DOCKER`,
  `DOCKER-USER`, `DOCKER-FORWARD`, `DOCKER-CT`, `DOCKER-BRIDGE`, `DOCKER-INTERNAL`) **and**
  individual rules inside built-in chains: the FORWARD jumps, `nat PREROUTING/OUTPUT -j DOCKER`,
  the MASQUERADE rules in `POSTROUTING`, and direct-routing drops in `raw PREROUTING`.
- **ufw** installed, with its systemd unit "active" but ufw itself disabled (`ENABLED=no`, no
  chains). The systemd state alone is misleading.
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
| fail2ban, Kubernetes, libvirt, CrowdSec, Tailscale, … | Prefix list (`f2b-`, `KUBE-`, `LIBVIRT_`, `CROWDSEC`, `ts-`), configurable in settings | **Locked** (unlockable) |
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
  change from v43") and offers to re-apply.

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

Docker may re-insert its own jumps on restart. Every drift scan verifies hook placement and
moves the hook back if needed (delete and re-insert our own rule only, in one atomic transaction,
audited). This can be turned off in settings.

### 6. Warnings in the UI

| Situation | UI behaviour |
|---|---|
| A tool-owned chain is locked | 🔒 badge with the owner's name. Hovering or focusing shows why it is locked and how an admin can unlock it. |
| A tool-owned chain is unlocked | 🔓 amber badge. Every edit shows "runtime only, Docker may overwrite" inline. |
| ufw active (chains present) | Red banner: "ufw is managing this firewall. Running `ufw reload`, `ufw enable` or `ufw disable` rewrites its chains and can conflict with rulewarden. Pick one tool for INPUT rules." Applies stay possible after an explicit acknowledgement in settings. |
| firewalld active | Red banner with similar wording. firewalld reloads can flush iptables-nft tables on some versions. |
| ufw installed but inactive | Info: "ufw is installed but disabled. Don't enable it while using rulewarden." |
| Native nft tables present | Amber panel: "These tables are managed by other software. Packets they drop are dropped even if an iptables rule accepts them." Includes a read-only `nft list table` view, and lockout analysis adds a note that it cannot see them. |
| Docker present | Info panel explaining Docker's chains, the lock, and that the recommended place for container port filtering is FORWARD rules in rulewarden's own chain (hooked from `DOCKER-USER`), matched on the original destination with `-m conntrack --ctorigdstport`. The port-forward wizard does this automatically. |
| Docker on the nftables backend (future) | Detected by the absence of `DOCKER*` iptables chains plus a native `docker` nft table. The FORWARD hook goes into FORWARD position 1. Info notes that Docker's nft rules are evaluated separately and can't be edited in v1. |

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
- **Follow-up:** verify Docker 29's handling of `DOCKER-USER` across restarts (see ADR-0004).
