# rulewarden

**A safe-by-default web UI for managing IPv4 iptables rules on a single Linux host.**

rulewarden is for homelab operators and small teams who want to view and change a host
firewall without SSH-ing in and typing `iptables` commands by hand. Every change goes through
a staged draft, a rule-level diff, validation, an atomic apply and an automatic rollback
timer, so a bad rule can't permanently lock you out.

> **Status: design phase.** Nothing here is usable yet. See [`docs/`](docs/) for the design,
> and the [CHANGELOG](CHANGELOG.md) for progress.

## Planned features

- Browse the filter, nat, mangle and raw tables, including chains, policies, counters and rule order.
- Create, edit, delete and reorder rules in a staged draft, and review a diff before applying.
- Apply atomically with `iptables-restore`. A **backend-owned rollback timer** restores the
  previous rules if you don't confirm, even if your browser or network connection is gone.
- Lockout protection for SSH, the UI's own port and your current source IP.
- Versioned change history with one-click revert, plus drift detection.
- Edit **any** iptables chain. Rules owned by Docker, ufw and other tools are locked by
  default. An admin can unlock them per owner, and edits to them come with impact analysis
  (for example "this breaks forwarding to your containers"). Native nftables tables from other
  software (VPN clients, firewalld) are shown read-only.
- Local users with Argon2id passwords, optional TOTP 2FA, admin, operator and viewer roles,
  and a tamper-evident audit log.

## Security warning

Managing the host firewall from a container requires host networking and `CAP_NET_ADMIN`.
**Anyone who can apply rules in rulewarden effectively controls the host's network stack.**
Expose the UI only to trusted networks, enable 2FA, and read [SECURITY.md](SECURITY.md) and
the threat model in [`docs/`](docs/) before deploying.

## Scope

- IPv4 iptables only, using either the `nf_tables` or the legacy backend, matched to the host.
- Ubuntu and Debian family hosts, deployed with Docker Compose.
- ip6tables and native nftables management are possible future work. The design keeps them in mind.

## License

[Apache License 2.0](LICENSE).

rulewarden is an independent project. It is not affiliated with or endorsed by the netfilter
project or netfilter.org.
