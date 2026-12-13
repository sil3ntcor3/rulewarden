---
name: rulewarden
description: Safe-by-default web UI for managing IPv4 iptables on a single Linux host
colors:
  warden-blue: "#1f5fbf"
  page-white: "#ffffff"
  surface-mist: "#f5f6f8"
  hairline: "#d0d5dd"
  ink: "#1a1d21"
  ink-muted: "#4f5662"
  accept-green: "#17703a"
  caution-amber: "#8a5a00"
  danger-red: "#b42318"
  pending-violet: "#6b3fa0"
  locked-bg: "#eef0f3"
  diff-add-wash: "#e6f4ea"
  diff-del-wash: "#fdecea"
typography:
  title:
    fontFamily: "system-ui, -apple-system, 'Segoe UI', Roboto, Ubuntu, sans-serif"
    fontSize: "1.5rem"
    fontWeight: 700
    lineHeight: 1.2
  heading:
    fontFamily: "system-ui, -apple-system, 'Segoe UI', Roboto, Ubuntu, sans-serif"
    fontSize: "1.2rem"
    fontWeight: 700
    lineHeight: 1.3
  subheading:
    fontFamily: "system-ui, -apple-system, 'Segoe UI', Roboto, Ubuntu, sans-serif"
    fontSize: "1.05rem"
    fontWeight: 700
    lineHeight: 1.3
  body:
    fontFamily: "system-ui, -apple-system, 'Segoe UI', Roboto, Ubuntu, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.45
  label:
    fontFamily: "system-ui, -apple-system, 'Segoe UI', Roboto, Ubuntu, sans-serif"
    fontSize: "0.85rem"
    fontWeight: 600
    lineHeight: 1.3
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
    fontSize: "0.9rem"
    fontWeight: 400
    lineHeight: 1.45
rounded:
  xs: "3px"
  sm: "4px"
  md: "6px"
  full: "999px"
spacing:
  xs: "0.25rem"
  sm: "0.5rem"
  md: "0.75rem"
  lg: "1rem"
  xl: "1.5rem"
components:
  button-default:
    backgroundColor: "{colors.surface-mist}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    padding: "0.4rem 0.9rem"
  button-primary:
    backgroundColor: "{colors.warden-blue}"
    textColor: "{colors.page-white}"
    rounded: "{rounded.md}"
    padding: "0.4rem 0.9rem"
  button-danger:
    backgroundColor: "{colors.danger-red}"
    textColor: "{colors.page-white}"
    rounded: "{rounded.md}"
    padding: "0.4rem 0.9rem"
  badge:
    textColor: "{colors.ink}"
    rounded: "{rounded.full}"
    padding: "0.05rem 0.5rem"
  verdict-pill:
    typography: "{typography.mono}"
    rounded: "{rounded.sm}"
    padding: "0 0.45rem"
  tag:
    backgroundColor: "{colors.surface-mist}"
    textColor: "{colors.ink}"
    rounded: "{rounded.xs}"
    padding: "0 0.35rem"
  card:
    backgroundColor: "{colors.page-white}"
    rounded: "{rounded.md}"
    padding: "1rem"
  input:
    backgroundColor: "{colors.page-white}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    padding: "0.4rem 0.55rem"
  notice:
    backgroundColor: "{colors.surface-mist}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    padding: "0.5rem 1rem"
---

# Design System: rulewarden

## Overview

**Creative North Star: "The Operator's Console"**

rulewarden looks like what it is: a control panel for a high-stakes job, built to be read
under pressure. There is no marketing surface here, no hero, no chrome for its own sake —
only the host's real firewall, shown plainly enough that an operator can trust it in five
seconds. The screen is mostly quiet greyscale; the moment something matters — a verdict, a
risk, a pending rollback — colour, a glyph, and words arrive together to say so. Monospace
carries the truth: every rule shows its exact `iptables` line, so the UI never asks you to
take its summary on faith.

The character is **flat and hairline-defined.** Depth is never faked with shadow. Structure
comes from three honest devices: a two-step tonal layer (a white page against a faint mist
surface), 1-pixel borders, and semantic bars at the leading edge of a row or banner. The
type is the operating system's own font; nothing is downloaded, so the panel renders the same
offline, behind a strict CSP, on any host. It is dense and tabular on purpose — long chains,
small rows, tabular numerals — and it scales down to a phone for the one thing you might need
to do from your pocket: confirm or roll back an apply.

This document records the system **as built**. Per `PRODUCT.md`, the visual identity is open
to a future redesign; treat what follows as a faithful baseline and an honest anti-reference,
not a ceiling. What must survive any redesign are the behaviours this look encodes — risk
stated in words, the canonical line always visible, nothing colour-only — not the plainness
itself.

**Key Characteristics:**
- Flat: zero elevation shadows; depth from borders, two tonal surfaces, and edge bars.
- Greyscale by default; five status hues that appear only to mean something.
- System fonts only; monospace for every rule, address, port, and diff.
- Dense, tabular, keyboard-first; comfortable/compact density is a user toggle.
- Risk is always colour **+** glyph **+** words — never one of the three alone.
- Native light and dark, switched by `prefers-color-scheme` with a manual override.

## Colors

The palette is semantic, not decorative: a near-neutral greyscale carries all structure, and
five status hues appear only to signal a state. Every value below is the light-theme canonical
(`:root`); each has a hand-tuned dark counterpart on `[data-theme=dark]`.

### Primary

- **Warden Blue** (#1f5fbf; dark #7aa7f0): the one brand accent — links, primary buttons, the
  current nav/tab marker, rulewarden-owned rules, and the focus ring. Tuned to ≥4.5:1 on the
  page for text.

### Neutral

- **Page White** (#ffffff; dark #111418): the base page and card fill.
- **Surface Mist** (#f5f6f8; dark #1a1e24): the raised tone — left nav, cards, banners,
  section heads, default buttons.
- **Hairline** (#d0d5dd; dark #353b45): every 1px border and table rule; held at ≥3:1 against
  the page so component edges stay visible.
- **Ink** (#1a1d21; dark #e6e8eb): body text (≥15:1).
- **Ink Muted** (#4f5662; dark #a3aab5): secondary text, table headers, counts (≥7:1).

### Status

- **Accept Green** (#17703a; dark #5cc98a): ACCEPT verdicts and confirmed state — always with ✓.
- **Caution Amber** (#8a5a00; dark #e3b341): caution, drift, tool-owned / runtime-only — with ⚠.
- **Danger Red** (#b42318; dark #f97066): DROP/REJECT, destructive actions, lockout — with ⛔.
- **Pending Violet** (#6b3fa0; dark #b692f6): an apply in flight — with ⏱; the only hue used as
  a solid fill (the sticky pending banner).
- **Locked BG** (#eef0f3; dark #20252c): the fill of tool-owned rows an admin hasn't unlocked.
- **Diff Add Wash / Diff Del Wash** (#e6f4ea / #fdecea; dark #16331f / #3d1714): the row tint
  behind added and removed lines, always paired with a `+` / `–` glyph.

### Named Rules

**The Never-Colour-Alone Rule.** No state is ever signalled by colour by itself. A verdict, a
risk, a diff, an owner — each pairs its hue with a glyph (✓ ⚠ ⛔ 🔒 🔓 ⏱ + – ~ ↕) and a word.
Audit test: desaturate the screen; every status must still be unambiguous.

**The Colour-Means-Something Rule.** Hue is spent only on status and the single brand accent.
Structure, chrome, and layout stay greyscale, so a healthy firewall is an almost entirely
neutral screen and the eye goes straight to anything coloured.

## Typography

**UI / Body font:** the platform system stack (`system-ui, -apple-system, "Segoe UI", Roboto,
Ubuntu, sans-serif`). No web fonts — the CSP forbids off-origin loads and the tool must work
offline. **Mono font:** `ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`, which
carries every rule line, address, port, diff, and counter. The root size is **15px**, body
line-height **1.45**.

### Hierarchy

- **Title** (h1 · 1.5rem · 700 · 1.2): the page/screen heading.
- **Heading** (h2 · 1.2rem · 700): section headings.
- **Subheading** (h3 · 1.05rem · 700): card and sub-section headings; a 0.8rem uppercase muted
  variant labels chain-list groups.
- **Body** (1rem/15px · 400 · 1.45): prose, help text, form values.
- **Label** (0.85rem · 600 · Ink Muted): table column headers and inline form labels (form
  labels are 600 on their own line; inline labels drop to 400).
- **Mono** (0.9rem · 400): rule lines, diffs, the expert view, and counters (right-aligned,
  `tabular-nums`). The rollback countdown is the one oversized numeral (2.2rem · 700 · tabular).

**The Canonical-Line Rule.** Every rule exposes its exact `iptables-save` line in Mono (in the
`⋯` row disclosure and the live editor preview). Summary columns are a convenience, never a
replacement for the truth.

## Layout

A classic left-nav app shell. A fixed **13rem** sidebar (Surface Mist) sits beside a fluid
`main`; working screens add a secondary **15rem** chain-list column (`.cols`) beside their
content. Dashboards use an auto-fit card grid (`repeat(auto-fit, minmax(17rem, 1fr))`). Form
inputs cap at **32rem** for readable line length; unauthenticated screens (login, setup) center
in a **28rem** box. Row height is a density token, **`--row` 40px** (comfortable) / **30px**
(compact), chosen by the user. Spacing is a rem rhythm in quarter-steps (0.25–1.5rem) rather
than a named scale in code. Corner radius is a single **6px** (`--radius`) token.

Breakpoints:
- **≥ 1280px (laptop):** left nav + chain list + content; the rule editor is a right panel.
- **768–1279px (tablet):** nav collapses to a 4.5rem icon rail; columns stack; interactive
  targets grow to ≥ 44px.
- **< 768px:** nav becomes a horizontal scroll strip and the UI is read-mostly — editing is
  hidden (`.edit-only`) behind a "use a larger screen" note, but browsing, history, and the
  pending **Confirm / Roll back** actions remain.

## Elevation & Depth

**No shadows.** The system is deliberately flat; it builds depth from three structural devices:

1. **Two tonal layers** — Page White for the base and card fills, Surface Mist one step up for
   nav, banners, section heads, and default buttons.
2. **Hairline borders** — a single 1px Hairline rule separates every surface, row, and field.
3. **Leading-edge bars** — a coloured bar at the start of an element carries meaning: a 4px
   Warden Blue bar marks the current nav item; a 4px inset bar (via `box-shadow: inset 4px 0`)
   colours a rule row by its draft state; a 6px left border colours banners and notices by
   severity; risk containers step up to a 2px full border (amber caution-box, red risk-box).

**Shadow Vocabulary:** the only `box-shadow` in the system is `inset 4px 0 <status>` — the
rule-row status bar. It reads as a structural edge, not a lift. There are no ambient or drop
shadows anywhere.

**The Edge-Bar Rule.** State lives at an element's leading edge — a coloured bar — not in its
elevation. If you reach for a shadow to show importance, use an edge bar or a border instead.

## Shapes

One gentle radius governs most of the UI: **6px** on cards, inputs, buttons, fieldsets,
notices, diff blocks, and the top corners of tabs. Smaller chips step down — **4px** verdict
pills, **3px** draft/state tags — and **badges are fully round** (999px). Borders are always
1px solid Hairline; there are no dashed, double, or heavy borders except the deliberate 2px
frame on risk/caution containers. Focus is a **3px Warden Blue outline at 2px offset** on every
interactive element. Shapes stay rectangular and quiet; nothing is clipped, skewed, or
decorated.

## Components

**Buttons** — the workhorses, in three weights. *Default* (Surface Mist fill, Hairline border)
for secondary actions; *Primary* (`.primary` — Warden Blue fill, white text) for the one main
action per view; *Danger* (`.danger` — Danger Red fill) for destructive actions, placed apart
and never given initial focus. A borderless *link button* (underlined Warden Blue) handles
inline actions like Sign out. All share 6px radius and `0.4rem 0.9rem` padding; disabled drops
to opacity .55; focus shows the 3px outline.

**Badges & owner chips** — fully-round, 1px-bordered, 0.8rem chips for host label, backend,
and role. The owner variant tints only the *text*: Warden Blue for rulewarden, Caution Amber
for a tool (Docker, ufw…), Ink Muted for unowned — the border stays Hairline.

**Verdict pills** — Mono, 4px, bordered in `currentColor`, coloured by meaning: Accept Green
(ACCEPT), Danger Red (DROP/REJECT), Caution Amber (UNKNOWN), Warden Blue (RETURN/LOG/jump).
Each is prefixed with its glyph (✓ / ⛔ / ?).

**Tags** — tiny 0.75rem, 3px labels on Surface Mist for draft state and rule facts (`+ added`,
`~ modified`, `↕ moved`, `– deleted`, `hook`, `raw`); the `runtime only` tag is re-bordered and
coloured Caution Amber.

**Cards** — Page White, 1px Hairline, 6px, 1rem padding; laid out in an auto-fit grid for the
dashboard's status and coexistence panels.

**Inputs & fieldsets** — full-width (max 32rem) Page White fields with Hairline borders and 6px
radius; textareas are Mono. Fieldsets group wizard and settings forms with a bold legend.

**Navigation** — the left sidebar lists destinations on Surface Mist; the current item is marked
by a **4px Warden Blue left bar plus bold weight**, never a filled pill. Table tabs sit on a
Hairline baseline and the active tab "notches" into the content below it (`margin-bottom: -1px`).

**Banners (global chrome)** — full-width strips stacked above the header: **Pending** (solid
Pending Violet, sticky, white text, ⏱ — the one solid-colour surface), **Drift / Warn** (Surface
Mist + 6px Caution Amber bar, ⚠), **Error** (Diff Del wash + 6px Danger Red bar, ⛔). Each
carries a one-line explanation and a link to act.

**Notices** — inline Surface Mist blocks with a 6px left bar recoloured by variant (accent /
warn / danger / ok); the everyday way a screen explains a locked chain, a consequence, or a tip.

**Rule row (signature component)** — the heart of the app. A 40px table row: a drag handle (⠿),
a tabular number, summary columns (Proto / Source / Destination / Match), the Target as a
verdict pill (or `→ hook`), Comment, an owner badge, and a `⋯` disclosure that reveals the exact
canonical line plus the row's actions. Draft state shows as an inset 4px edge bar + wash + a
tag: added (green), modified (amber), moved (blue), deleted (red + strikethrough). Tool-owned
rows an admin hasn't unlocked take the Locked BG fill and a 🔒 in place of the handle.

**Diff block** — Mono, 1px-bordered; added/removed/modified/moved lines on their washes, each
led by a `+ / – / ~ / ↕` glyph and a visually-hidden "added/removed" label for screen readers.

**Lockout / probe table** — three columns (Probe · Live · After apply) with verdicts as pills;
a regressed probe row goes bold on the Diff Del wash. It leads the draft review, before the
line-level diff.

States, system-wide: focus = 3px Warden Blue outline at 2px offset on everything interactive;
disabled = opacity .55 with `not-allowed`; destructive controls are Danger-styled, separated,
and open a confirm dialog that focuses Cancel.

## Do's and Don'ts

### Do:

- **Do** signal every state with colour **+** glyph **+** words (the Never-Colour-Alone Rule).
- **Do** keep structure and chrome greyscale; spend hue only on status and the single Warden
  Blue accent.
- **Do** show the exact canonical `iptables` line in Mono for every rule.
- **Do** build depth from Hairline borders, the two-tone surface, and leading-edge bars — and
  keep the system flat.
- **Do** mark the current nav item and active tab with a Warden Blue edge, plus weight — not a
  filled background.
- **Do** use only the system-font and ui-monospace stacks.
- **Do** give every interactive element the 3px Warden Blue focus outline at 2px offset, and
  ≥ 44px targets below 1280px.
- **Do** place destructive actions apart, style them in Danger Red, and never give them initial
  focus.

### Don't:

- **Don't** add ambient or drop shadows, gradients, or glows for elevation.
- **Don't** convey a verdict, risk, owner, or diff with colour alone.
- **Don't** introduce web fonts, icon packages, `<img>`/SVG icon sets, inline styles, or any
  external/CDN asset.
- **Don't** hide the canonical rule line behind summary columns only.
- **Don't** make a destructive action the default or primary button, or auto-focus it.
- **Don't** reach for a second accent hue; Warden Blue is the only brand colour.
