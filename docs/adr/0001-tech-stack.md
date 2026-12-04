# ADR-0001: Technology stack

- **Status:** Proposed (Checkpoint 2)
- **Date:** 2026-12-04

## Context

rulewarden needs:

- an HTTPS web UI with authentication, sessions and a moderately interactive editor (drag and
  drop, diffs, countdowns);
- a small privileged component that drives `iptables-save` and `iptables-restore`;
- a ruleset parser, validator, diff engine and packet evaluator with high test coverage
  (at least 80%);
- small images with a small attack surface, published for amd64 and arm64.

Decision drivers, in order: security and attack surface, testability, operational simplicity
(single binaries, few moving parts), image size, and contributor familiarity.

## Options considered

| Option | Pros | Cons |
|---|---|---|
| **Go + server-rendered HTML + htmx** | Static binaries (`CGO_ENABLED=0`), distroless images of a few MB, strong standard library (`net/http`, `crypto`, `html/template` with contextual auto-escaping, `log/slog`), easy cross-compiling to arm64, built-in race detector, fuzzing and coverage. Very small dependency tree. Strict CSP is easy, with no inline scripts and no `eval`. | Rich client interactions take more care than in an SPA framework. |
| Go API + SPA (React/Svelte) | Richest UI ergonomics | Adds a Node toolchain and hundreds of transitive npm packages (supply-chain risk), a second test stack and API versioning work. CSP is still fine, but the bundle surface is larger. |
| Python (FastAPI) + SPA | Fast to build | Needs an interpreter in the image (bigger image, larger CVE surface), weaker typing for the parser and evaluator, and the privileged side would also carry an interpreter. |
| Rust (axum) + htmx | Excellent safety and small binaries | Slower iteration, smaller contributor pool for a homelab project. The memory-safety gain over Go is marginal for this workload. |

## Decision

- **Language:** Go 1.27 (current stable; Go 1.26 is the other supported release). One Go
  module produces two binaries: `rulewarden` (web) and `rulewarden-executor`. They share
  `internal/rules` (model, parser, renderer, validator), so the executor re-validates with
  exactly the same rules.
- **Web:** standard-library `net/http` with Go 1.22+ routing patterns,
  `http.CrossOriginProtection` (Go 1.25+) plus `SameSite=Strict` cookies for CSRF, and
  `html/template`.
- **Front end:** **htmx 2.0.x** and **SortableJS 1.15.x**, vendored into the binary with
  `go:embed`, served from `'self'`. No CDN and no build step. htmx runs with
  `allowEval=false`, `allowScriptTags=false` and `includeIndicatorStyles=false`, so the CSP
  needs no `unsafe-*`. Plain CSS with custom properties provides the light and dark themes. A
  small hand-written JS module handles the countdown, keyboard reordering and theme switching.
- **Storage:** SQLite through **`modernc.org/sqlite`** (pure Go, no cgo, so web stays a static
  binary). WAL mode, embedded SQL migrations run at start-up. Backups use `VACUUM INTO`.
- **Crypto and auth:** `golang.org/x/crypto/argon2` (Argon2id. Parameters and the reasons
  for not choosing bcrypt are in [threat-model.md](../threat-model.md#password-storage)), `github.com/pquerna/otp` (TOTP, RFC 6238), and `crypto/aes` GCM for TOTP
  secrets at rest.
- **Logging:** `log/slog` JSON to stdout. Optional RFC 5424 syslog for audit events.
- **Testing:** `go test` with the race detector, table-driven tests, native fuzzing for the
  parser and renderer, and integration tests that run the real `iptables` binaries inside a
  throwaway network namespace (`unshare --net`) in CI.
- **Images:**
  - web: `gcr.io/distroless/static-debian13:nonroot` (no shell, no package manager, uid 65532).
  - executor: `debian:trixie-slim` plus the `iptables` package (1.8.11, which ships both
    `xtables-nft-multi` and `xtables-legacy-multi`) plus `nftables` (for read-only
    `nft list` of native tables). Pinned by digest and updated by Dependabot.
  - Build: `golang:1.27-trixie`, multi-stage, `-trimpath`, reproducible flags.

Versions were checked on 2026-12-04: Go 1.27.4, `modernc.org/sqlite` v1.64.0,
`golang.org/x/crypto` v0.59.0, `pquerna/otp` v1.5.0, htmx 2.0.11, SortableJS 1.15.7,
Debian trixie iptables 1.8.11-2.

## Consequences

- **Positive:** a small, auditable dependency set (about six direct Go dependencies, two
  vendored JS files). The web image is a few MB with no shell. Both binaries cross-compile
  trivially for arm64. A single language serves both sides.
- **Negative:** interactive pieces (drag and drop, diff toggles) are hand-wired with htmx and a
  little JS rather than a component framework. This is acceptable for the size of the UI. If the
  UI outgrows it, the HTML endpoints can be complemented by a JSON API without changing the core.
- **Risk:** the iptables version inside the executor image differs from the host's. Mitigation:
  backend detection plus an "incompatible table" check at start-up (see ADR-0003). Debian
  trixie's 1.8.11 is at least as new as the iptables in supported Ubuntu and Debian releases.
