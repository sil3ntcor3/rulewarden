# ADR-0005: Coexistence with Docker, ufw, firewalld and native nftables

- **Status:** Proposed (Checkpoint 2)
- **Date:** 2026-12-04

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

## Decision

### 1. Classify, then protect

Every chain and rule in a snapshot is classified as managed, policy, foreign, unmanaged or
native-nft (see [architecture §3](../architecture.md#3-the-ownership-model)). The classifier uses:

| Owner | Detection | Shown as |
|---|---|---|
| Docker | Chain names `DOCKER`, `DOCKER-*`. Rules in built-in chains that jump to `DOCKER*`, `-j MASQUERADE` with `-s <docker bridge subnet>`, raw `PREROUTING -d <container ip> ! -i <bridge> -j DROP`. Bridge subnets and interfaces come from the snapshot itself (`docker0`, `br-*`). | "Docker" badge, read only |
| ufw | Chains `ufw-*`, `ufw6-*`, plus rules jumping to them. **Active** only if those chains exist, not according to systemd. | "ufw" badge, read only |
| firewalld | `systemctl` is not visible from the container, so: native table `inet firewalld`, or iptables chains matching firewalld's legacy naming (`*_direct`, `IN_*`, `FWD_*`) | "firewalld" badge, read only |
| fail2ban, Kubernetes, libvirt, CrowdSec, Tailscale, … | Prefix list (`f2b-`, `KUBE-`, `LIBVIRT_`, `CROWDSEC`, `ts-`), configurable in settings | Owner badge, read only |
| Native nft | Any table in `nft list tables` that is not one of iptables-nft's compatibility tables (`ip filter`, `ip nat`, `ip mangle`, `ip raw`, `ip security`) | Read-only text view in the "Other firewalls" panel |
| Unmanaged | Everything else | "Unmanaged" badge, adoptable |

The executor enforces the same classification independently (ADR-0002). A request that would
modify a foreign rule or chain is rejected even if web is compromised.

### 2. Never flush, delete or reorder foreign chains

- rulewarden **never** writes to `DOCKER*`, `ufw*` or any other foreign chain, with one documented
  exception: the FORWARD hook rule `-I DOCKER-USER 1 -j RW-FORWARD` on Docker hosts. Docker
  documents `DOCKER-USER` as "a placeholder for user-defined rules" that it evaluates before its
  own forwarding rules. That makes it the only place where rulewarden's FORWARD rules reliably
  see container traffic. rulewarden adds exactly one rule there and never flushes, deletes or
  reorders anything else in the chain.
- Restore payloads never declare (and therefore never flush) a foreign chain.

### 3. Hooks stay first

Hooks sit at position 1 of each built-in chain (or of `DOCKER-USER` for FORWARD). Docker may
re-insert its own jumps on restart. Every drift scan verifies hook placement and moves the hook
back if needed (delete and re-insert our own rule only, in one atomic transaction, audited). This
can be turned off in settings.

### 4. Warnings in the UI

| Situation | UI behaviour |
|---|---|
| ufw active (chains present) | Red banner: "ufw is managing this firewall. Running `ufw reload`, `ufw enable` or `ufw disable` rewrites its chains and can conflict with rulewarden. Pick one tool for INPUT rules." Applies stay possible after an explicit acknowledgement in settings. |
| firewalld active | Red banner with similar wording. firewalld reloads can flush iptables-nft tables on some versions. |
| ufw installed but inactive | Info: "ufw is installed but disabled. Don't enable it while using rulewarden." |
| Native nft tables present | Amber panel: "These tables are managed by other software. Packets they drop are dropped even if rulewarden accepts them." Includes a read-only `nft list table` view, and lockout analysis adds a note that it cannot see them. |
| Docker present | Info panel explaining Docker's chains, why they're read-only, and that container port filtering belongs in FORWARD managed rules (hooked from `DOCKER-USER`), matched on the original destination with `-m conntrack --ctorigdstport`. The port-forward wizard does this automatically. |
| Docker on the nftables backend (future) | Detected by the absence of `DOCKER*` iptables chains plus a native `docker` nft table. The FORWARD hook goes into FORWARD position 1. Info notes that Docker's nft rules are evaluated separately. |

## Consequences

- **Positive:** rulewarden is safe to run on busy Docker hosts and degrades gracefully when other
  tools are present. Its own footprint is always identifiable (`RW-*`) and removable.
- **Negative:** classification is heuristic for rules inside built-in chains. A misclassified
  foreign rule would be shown as unmanaged and could be *adopted*, which is the only way
  rulewarden could ever move it. Mitigations: adoption of rules matching Docker's interface or
  subnet patterns is blocked, the classifier has extensive fixtures from real `iptables-save`
  dumps, and adoption shows a clear diff with an extra confirmation.
- **Follow-up:** verify Docker 29's handling of `DOCKER-USER` across restarts (see ADR-0004).
