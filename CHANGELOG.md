# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- MVP: the privileged executor (atomic per-chain apply with `iptables-restore`, journal,
  backend-owned rollback timer, three-way merge rollback, phase-2 chain deletion) and the
  unprivileged web service (staged drafts, rule-level diff, lockout analysis for SSH, the UI
  and Docker published ports, apply/confirm/rollback, history with revert, coexistence view,
  per-owner unlock for tool-owned chains).
- Local users with Argon2id, TOTP 2FA with recovery codes, admin/operator/viewer roles,
  first-run setup token, and a hash-chained audit log with NDJSON export.
- Self-signed TLS on first run, strict CSP, CSRF protection, security headers.
- Docker images (distroless web, Debian executor), Compose files, CI (lint, tests,
  network-namespace integration tests, CodeQL, Trivy) and a release workflow.
- Design documentation: architecture, ADRs 0001–0005, threat model, UI/UX specification with
  wireframes, MVP vs production scope, and test plan.
- Repository scaffold: license (Apache-2.0), security policy, contributing guide.
