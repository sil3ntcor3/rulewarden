# Security policy

rulewarden controls a host's firewall, so we treat security reports as the highest priority.

## Supported versions

| Version | Supported |
|---|---|
| Latest minor release (`1.x`) | ✅ |
| `edge` (main branch builds) | Best effort |
| Older releases | ❌ Please upgrade |

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately through GitHub's
[private vulnerability reporting](https://github.com/sil3ntcor3/rulewarden/security/advisories/new)
(Security tab → "Report a vulnerability"). Please include:

- the affected version or image digest;
- steps to reproduce, or a proof of concept;
- the impact as you understand it, for example auth bypass, rule injection or a lockout the
  rollback doesn't catch.

What to expect:

- acknowledgement within **5 working days**;
- an assessment and planned fix timeline within **14 days**;
- a fix, a GitHub Security Advisory and a CVE where appropriate, with credit to you unless you
  prefer otherwise.

This is a volunteer-maintained project. Please allow reasonable time before public disclosure
(90 days by default, or sooner once a fix is released).

## Deployment hardening (summary)

- Expose the UI only to trusted networks. Prefer binding `RULEWARDEN_LISTEN` to a LAN address
  rather than `0.0.0.0`.
- Replace the self-signed certificate with one from your internal CA or ACME, or at least
  verify its fingerprint (printed in the container log) on first use.
- Enable TOTP for all users. Admins can enforce it.
- Keep `RULEWARDEN_SECRET_KEY` in a Docker secret and back it up separately from the database.
- Ship audit events off-host with syslog if you need tamper resistance against host compromise.

The threat model is in [`docs/threat-model.md`](docs/threat-model.md).
