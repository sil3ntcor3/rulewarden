# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

**Primary — the homelab operator.** One technical person running their own single Linux
host (Ubuntu/Debian, Docker Compose) who manages the host firewall. Today they would SSH in
and type `iptables` by hand; they want to view and change rules from a browser without that
risk. Their job: see the firewall's true state, make a change safely, and **never
permanently lock themselves — or SSH — out.** Self-reliance and console-level recovery are
assumed.

**Secondary (close) — small teams of 2–10** sharing one host, where admin / operator /
viewer roles, per-user drafts, and a shared, tamper-evident audit trail matter. Design serves
the solo operator first, but must not break the small-team case.

## Product Purpose

rulewarden is a **safe-by-default web UI for managing IPv4 iptables on a single Linux host.**
It exists because editing a live host firewall by hand is high-stakes: one bad rule can cut
off SSH or break every container, with no undo. rulewarden routes every change through a
staged draft → rule-level diff → validation → atomic apply → automatic rollback, so a mistake
self-heals instead of locking you out.

Success: the operator can answer **"is my firewall in the state I think it is?"** in five
seconds, and can make changes confidently — without fear of being locked out or of silently
breaking Docker or other tools on the host.

## Positioning

**Lead promise (hero): you can't permanently lock yourself out.** Every apply is staged,
diffed, validated, applied atomically, and armed with a **rollback timer owned by the
privileged backend, not the browser** (15–600 s). If you don't confirm — because the new
rules cut you off, or your browser or network died — the previous rules are restored
automatically, on the host. Confirming is proof you can still reach rulewarden through the
new rules.

Two supporting promises a neighbouring product could not truthfully copy without the same
architecture:

- **Edit any chain, coexist safely.** Every chain is editable, but each rule carries an
  *owner* and a *protection level*. Chains owned by Docker, ufw, firewalld, and others are
  locked by default; coexistence is explicit; new rules default to rulewarden's own `RW-*`
  chains, which hang off one hook per chain and have a one-command emergency off-switch.
- **Least privilege for a root-equivalent job.** An unprivileged web service plus a minimal
  `CAP_NET_ADMIN` executor that accepts only a narrow structured protocol, re-validates
  everything independently, and alone owns the rollback timer and protection enforcement.

## Operating Context

- **Deployment:** Docker Compose on Ubuntu/Debian; two containers (web + executor), host
  networking, self-signed TLS on first run, admin bootstrapped with a one-time setup token.
- **Where it's used:** a browser pointed at the host, ideally restricted to a LAN/trusted
  network (binding to `0.0.0.0` is warned about everywhere). The host must stay reachable
  from a console for recovery.
- **Lives alongside:** Docker (iptables or nftables backend), ufw, firewalld, fail2ban,
  CrowdSec, Kubernetes, libvirt, Tailscale, and native nftables tables from VPN clients and
  the like. rulewarden coexists with all of these and treats them as first-class context.
- **Persistence:** confirmed rules survive reboot via `netfilter-persistent`
  (`/etc/iptables/rules.v4`); other tools' rules are never written.
- **Console recovery tools:** `docker compose run --rm executor rollback-pending`,
  `rulewarden recover`, `rulewarden verify-audit`.
- **Core ritual:** draft → review diff + lockout/Docker impact → apply with timer → confirm
  or auto-rollback. Supporting rituals: drift review (adopt / discard / repair), audit review
  and export.

## Capabilities and Constraints

**Capabilities (shipped, 0.9.x — pre-release, not yet production-hardened):**

- Browse the filter / nat / mangle / raw tables — chains, policies, counters, evaluation
  order — plus a read-only view of native nftables tables.
- Create, edit, delete, and reorder rules in a staged **per-user draft**; rule-level diff;
  server-side validation (typed module/target schema, reference checks,
  `iptables-restore --test`); an expert raw-line editor.
- Atomic apply via `iptables-restore`; backend-owned rollback timer; confirm / roll back;
  versioned history with one-click revert.
- **Lockout analysis** (SSH, the UI's own port, established return traffic) and **Docker
  impact analysis** before every relevant apply, with escalation up to a typed confirmation
  phrase for risky applies.
- Wizards (allow a port/service, NAT/masquerade, port-forward/DNAT, block an address/range)
  and templates (five built-ins + user templates with typed `{{placeholders}}`).
- The ownership/protection model: per-owner unlock (admin, step-up), the
  `RULEWARDEN_FOREIGN_EDITS` host gate, impact analysis on tool-owned edits (runtime-only,
  never persisted).
- Drift detection: automatic hook repair with backoff and **Repair now**, adopt/discard,
  "a tool overwrote your edit" notices, and native-nft table change tracking; a Coexistence
  page; import/export of `iptables-save` files.
- Local users with Argon2id passwords and optional TOTP 2FA; admin / operator / viewer
  roles; a hash-chained audit log with chain verification and NDJSON export; optional syslog
  forwarding (udp / tcp / tls).

**Durable constraints (invariants — see `CLAUDE.md` and `docs/`):**

- No shell, no string-built commands: fixed argv, restore payloads rendered from the typed
  model and sent on stdin.
- An apply writes **only the chains the draft touched**, each replaced atomically after a
  freshness check; untouched chains are never in a payload.
- Tool-owned edits require UI unlock + an owner acknowledgement + `RULEWARDEN_FOREIGN_EDITS=allow`,
  enforced independently by the executor; they are runtime-only and never persisted.
- Every apply is atomic with a backend-owned rollback timer; the journal is written before
  the kernel is touched; only confirmed state is persisted.
- Web holds no capabilities; only the executor holds `CAP_NET_ADMIN`; never `--privileged`.
- No private data in the repo (RFC 5737 addresses, `example.com`, `alice`/`bob`).
- Server-rendered `html/template` + htmx 2 + SortableJS, all **vendored (no CDN)**; **no web
  fonts** and **no inline styles** (strict CSP, offline use); web ships as a static pure-Go
  binary.
- **Scope:** IPv4 iptables only, on the `nf_tables` or legacy backend matched to the host;
  Ubuntu/Debian; a single host.

**Terminology:** draft · apply · confirm · roll back · version · revert · owner · protection
level · lock/unlock · hook · `RW-*` chains · drift (adopt / discard / repair) · lockout
analysis · Docker impact analysis · coexistence · step-up · pending apply.

**Explicitly undecided / out of v1 scope:** ip6tables and native-nftables *management* are
future work (the model already carries a `family` field); expiry for "temporary" blocks
records intent only in v1; a shared team draft is deferred past v1.

## Brand Commitments

- **Name: rulewarden** (locked — Go module `github.com/sil3ntcor3/rulewarden`, Docker Hub
  `sil3ntcor3/rulewarden` + `sil3ntcor3/rulewarden-executor`, and all docs). An **independent
  project, not affiliated with or endorsed by the netfilter project / netfilter.org** — this
  must be stated where appropriate.
- **License:** Apache-2.0.
- **Confirmed voice** (from `docs/ui/ui-ux-spec.md` §9 and the embedded help texts): plain,
  direct, technical but teaching; never patronising; no jargon without a definition. Buttons
  are verbs ("Apply 3 changes", "Confirm — rules work", "Roll back now"). Always say *when*
  (absolute local time + UTC). Errors say what happened, why, and what to do next; raw
  kernel/iptables errors go in a disclosure, never alone. Only generic placeholders (RFC 5737,
  `eth0`, `alice`); the UI never shows secrets. Teach inline (tooltip → help panel: *what it
  is → why it matters here → what rulewarden does*), but never slow experts down — every rule
  shows its exact canonical `iptables` line.
- **Risk signalling is a product rule, not decoration:** risk is always colour **+** icon
  (⚠ ⛔ 🔒 🔓 ⏱) **+** words — never colour-only.
- **No visual brand assets exist yet** — no logo, wordmark, favicon, or illustration.
- **Visual identity: open to redesign.** The current functional, token-based UI is *evidence*
  of intent, not a binding visual constraint; a future redesign may establish a new identity.
  Any redesign must preserve: product truth, all behaviour and flows, native affordances,
  accessibility (below), the CSP / no-web-font / no-inline-style / vendored-JS constraints,
  and the confirmed voice above.

## Evidence on Hand

In-repo and real:

- Working software, end to end, released as **0.9.x** — pinned Docker Hub images (newest
  `v0.9.1`), plus `edge` and `latest`. Status: pre-release, not yet production-hardened.
- Full design record: `docs/architecture.md`, ADRs `docs/adr/0001`–`0005`,
  `docs/threat-model.md`, `docs/security-review.md`, `docs/scope-and-test-plan.md`,
  `docs/operations-runbook.md`.
- UI spec and low-fidelity wireframes: `docs/ui/ui-ux-spec.md`, `docs/ui/wireframes.html`.
- Shipped UI: 28 `html/template` files in `internal/web/templates/`, a token-based
  `internal/web/static/app.css` (light/dark, density toggle), vendored htmx + SortableJS.
- `CHANGELOG.md`; CI with SBOMs and an image secret-scan; a CI-only Playwright e2e suite.

Absences (do **not** fabricate): no logo or brand assets; no marketing or landing page; no
product screenshots in-repo (the host label is never auto-filled from the hostname); no
testimonials, pricing, user counts, benchmarks, or case studies.

## Product Principles

1. **The easy path is the safe path.** Edits go to a draft; every apply arms a rollback timer
   that can't be turned off; there is never a "skip review" shortcut.
2. **Say what happens to packets, not just to text.** Lead with plain-language impact and
   lockout/Docker analysis, then the line-level diff.
3. **Show the whole picture, edit anything, protect what others own.** Chains show every rule
   in evaluation order; other tools' rules are locked by default and labelled runtime-only.
4. **Teach inline without slowing experts down.** Every concept has a tooltip/help panel;
   every rule shows its exact canonical `iptables` line.
5. **Trust is earned by least privilege and a verifiable record.** Web has no capabilities;
   the executor re-validates independently; every consequential action is in a hash-chained
   audit log.

## Accessibility & Inclusion

- **Target: WCAG 2.1 AA** — body text ≥ 4.5:1, large text and UI components ≥ 3:1; verified
  in CI by an automated contrast test over the colour tokens.
- **Risk is never colour-only:** always colour + icon + words.
- **Keyboard-first:** every action reachable by keyboard; focus order follows visual order;
  drag-and-drop has keyboard equivalents; documented shortcuts; a skip link; managed focus and
  ARIA live regions for countdowns, outcomes, and validation.
- **Light / dark themes** (follows `prefers-color-scheme`, user override) and a
  comfortable/compact **density toggle**.
- **Responsive:** full editing ≥ 1280 px, tablet adaptation 768–1279 px, read-mostly < 768 px
  (confirm and roll back still work from a phone).
- **No web fonts** (offline use and CSP); system font stack.
