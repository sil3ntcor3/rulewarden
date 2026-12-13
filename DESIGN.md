---
name: rulewarden
description: Safe-by-default web UI for managing IPv4 iptables on a single Linux host
colors:
  guard-green: "#15795f"
  guard-green-wash: "#e3f1eb"
  guard-green-ink: "#0b4a39"
  page-mist: "#eef2f0"
  panel-white: "#ffffff"
  surface-haze: "#f6f8f7"
  hairline: "#e2e7e3"
  hairline-strong: "#d2dad4"
  ink: "#16201b"
  ink-muted: "#51605a"
  accept-green: "#167a48"
  accept-wash: "#def2e7"
  caution-amber: "#8a5a00"
  caution-wash: "#f7ecce"
  danger-red: "#b42318"
  danger-wash: "#fbe4e0"
  pending-violet: "#5a46b0"
  pending-wash: "#ebe7fa"
  tool-amber: "#8a5a00"
  tool-wash: "#f6ecd6"
  locked-bg: "#eef1ef"
  diff-add-wash: "#e3f3e9"
  diff-del-wash: "#fbe6e2"
typography:
  title:
    fontFamily: "system-ui, -apple-system, 'Segoe UI', Roboto, Ubuntu, sans-serif"
    fontSize: "1.5rem"
    fontWeight: 700
    lineHeight: 1.2
    letterSpacing: "-0.01em"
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
    fontSize: "0.93rem"
    fontWeight: 400
    lineHeight: 1.45
rounded:
  xs: "3px"
  sm: "4px"
  glyph: "12px"
  md: "8px"
  lg: "14px"
  full: "999px"
spacing:
  xs: "0.25rem"
  sm: "0.5rem"
  md: "0.75rem"
  lg: "1rem"
  xl: "1.25rem"
  xxl: "1.5rem"
components:
  button-default:
    backgroundColor: "{colors.surface-haze}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    padding: "0.4rem 0.9rem"
  button-primary:
    backgroundColor: "{colors.guard-green}"
    textColor: "{colors.panel-white}"
    rounded: "{rounded.md}"
    padding: "0.4rem 0.9rem"
  button-danger:
    backgroundColor: "{colors.danger-red}"
    textColor: "{colors.panel-white}"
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
    backgroundColor: "{colors.surface-haze}"
    textColor: "{colors.ink}"
    rounded: "{rounded.xs}"
    padding: "0 0.35rem"
  card:
    backgroundColor: "{colors.panel-white}"
    rounded: "{rounded.lg}"
    padding: "1rem 1.1rem"
  input:
    backgroundColor: "{colors.panel-white}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    padding: "0.4rem 0.55rem"
  notice:
    backgroundColor: "{colors.guard-green-wash}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    padding: "0.55rem 0.9rem"
  status-band:
    backgroundColor: "{colors.panel-white}"
    rounded: "{rounded.lg}"
    padding: "1.1rem 1.25rem"
  rollback-guard:
    backgroundColor: "{colors.surface-haze}"
    rounded: "{rounded.md}"
    padding: "0.6rem 0.8rem"
---

# Design System: rulewarden

## Overview

**Creative North Star: "The Clean Safety Panel"**

rulewarden is a calm, modern control surface with a visible safety conscience. Its one idea is
*safety made legible*: the firewall's true state and the backend's rollback guarantee are always
on screen, so an operator can answer "is my firewall in the state I think it is?" in about five
seconds and trust that any change is reversible. It refuses the two category ruts the direction
names — the dark "hacker terminal," and the undifferentiated SaaS admin that shows status with no
safety conscience at all.

The character is **quiet, light-first, and fully bordered.** Surfaces are clean neutrals in both
light and dark, lifted only by a one-step tonal change and a full 1px hairline — not by shadow.
A single calm green is the brand accent and the signal for *confirmed / safe* and the one primary
action per view; the other hues (ok, caution, danger, pending, tool) appear only inside small
pills, plates, and state surfaces, each paired with an authored icon and words. Corners are
gently soft (8px on controls, 14px on cards and the status band). Icons are authored inline SVG
drawn at a single 1.8 stroke weight — no emoji, no icon package, no `<img>`. Type is the operating
system's own stack with `ui-monospace` for every rule line, address, port, diff, and counter;
nothing is downloaded, so the panel renders the same offline, behind a strict CSP, on any host.

This document records the system **as built** from `internal/web/static/app.css` and the dashboard
surface. The world is adopted **on the dashboard first** (its status band, rollback-guard chip,
cards, feeds, and authored icons). The shared chrome — the layout's banner icon glyphs and the
topbar theme-toggle control — still carry emoji and are a pending port, noted below as a carried
defect, not a rule. Where the direction contract and the build diverge, the build is authoritative.

**Key Characteristics:**
- Light-first and fully bordered: depth from one tonal step and full 1px hairlines, never shadow.
- One calm green accent for *safe / confirmed* and the single primary action per view.
- Status hues (ok, caution, danger, pending, tool) appear only inside pills, plates, and state surfaces.
- Signature language: the Secured **status band**, the backend **rollback-guard chip**, and per-owner **lock pills**.
- Authored inline-SVG icons at one 1.8 stroke weight — no emoji, no icon packs, no external assets.
- System sans for UI, `ui-monospace` (tabular) for every rule, address, port, diff, and counter.
- Risk is always colour **+** icon **+** words; native light and dark; WCAG 2.1 AA.

## Colors

The palette is semantic, not decorative: clean neutrals carry all structure, one green is the
brand accent, and the remaining hues appear only to signal a state. Every value below is light
(`:root`) then its hand-tuned dark counterpart, which is identical under both the
`prefers-color-scheme: dark` media override and the manual `[data-theme=dark]` override.

### Primary

- **Guard Green** (`--accent` #15795f; dark #4cc79b): the one brand accent — links, primary
  buttons, the current nav marker's text, the rollback-guard icon, RETURN/LOG/jump verdicts, the
  rulewarden owner, and the focus ring. Its wash (`--accent-weak` #e3f1eb; dark #16352a) fills the
  current nav item, the Secured band glyph plate, and notices; its ink (`--accent-ink` #0b4a39;
  dark #bdecd9) is the current nav item's text on that wash.

### Neutral

- **Page Mist** (`--page` #eef2f0; dark #0d1310): the window backdrop behind all panels.
- **Panel White** (`--bg` #ffffff; dark #141b17): the base fill for cards, the status band, inputs, and the active tab.
- **Surface Haze** (`--surface` #f6f8f7; dark #19211c): the one-step-up tone — topbar, left nav, banners, guard chip, section heads, default buttons.
- **Hairline** (`--border` #e2e7e3; dark #2b342d): every 1px border and table rule.
- **Hairline Strong** (`--border-strong` #d2dad4; dark #3a453d): the slightly firmer border on default buttons.
- **Ink** (`--text` #16201b; dark #e6ece8): body text.
- **Ink Muted** (`--text-muted` #51605a; dark #98a69d): secondary text, table headers, counts, meta lines.

### Status

- **Accept Green** (`--ok` #167a48; dark #4cc79b; wash `--ok-weak` #def2e7 / dark #123528): ACCEPT verdicts, added rule rows, confirmed state.
- **Caution Amber** (`--warn` #8a5a00; dark #e0b24a; wash `--warn-weak` #f7ecce / dark #332810): caution, drift, UNKNOWN verdicts, modified rows.
- **Danger Red** (`--danger` #b42318; dark #f07a6d; wash `--danger-weak` #fbe4e0 / dark #3a1913): DROP/REJECT, destructive actions, errors, removed rows, executor-unreachable.
- **Pending Violet** (`--pending` #5a46b0; dark #b29bf0; wash `--pending-weak` #ebe7fa / dark #221b3c): an apply in flight — the sticky pending banner, the pending band, the armed rollback countdown.
- **Tool Amber** (`--tool` #8a5a00; dark #d7a94a; wash `--tool-weak` #f6ecd6 / dark #2f2512): tool-owned (Docker, ufw…) owners and the lock pill. Shares the light hex of Caution but carries its own dark value.
- **Locked BG** (`--readonly-bg` #eef1ef; dark #1c241e): the fill of tool-owned rows an admin hasn't unlocked.
- **Diff Add Wash / Diff Del Wash** (`--diff-add-bg` #e3f3e9 / `--diff-del-bg` #fbe6e2; dark #133527 / #3a1913): the row and line tint behind added and removed rules, always paired with an icon and label.

### Named Rules

**The Never-Colour-Alone Rule.** No state is signalled by colour by itself. Every verdict, risk,
diff, and owner pairs its hue with an authored icon and a word. Audit test: desaturate the screen;
every status must still be unambiguous.

**The One-Green Rule.** One green carries *safe*. Guard Green (`--accent`) and Accept Green
(`--ok`) are close by design and unify to one calm hue in dark mode (#4cc79b); reach for no other
brand colour. Caution, danger, and pending are spent only on their states, never on chrome.

## Typography

**UI / Body font:** the platform system stack (`system-ui, -apple-system, "Segoe UI", Roboto,
Ubuntu, sans-serif`). **Mono font:** `ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`,
which carries every rule line, address, port, diff, and counter. No web fonts — the CSP forbids
off-origin loads and the tool must run offline. The root size is **15px**, body line-height
**1.45**.

### Hierarchy

- **Title** (h1 · 1.5rem · 700 · -0.01em tracking): the page heading.
- **Heading** (h2 · 1.2rem · 700): section headings and the status band's headline (`.band-head`, with -0.01em tracking).
- **Subheading** (h3 · 1.05rem · 700): card headings; a 0.8rem uppercase muted variant labels chain-list and section groups.
- **Body** (1rem/15px · 400 · 1.45): prose, help text, feed items, form values.
- **Label** (0.85rem · 600 · Ink Muted): table column headers and form labels; the guard chip's key line drops to 0.7rem uppercase with 0.06em tracking.
- **Mono** (0.93rem · 400): rule lines, diffs, pills, and the expert view, right-aligned with `tabular-nums` for counters. The rollback countdown is the one oversized numeral (2.2rem · 700 · tabular).

**The Canonical-Line Rule.** Every rule exposes its exact `iptables-save` line in Mono. Summary
columns are a convenience, never a replacement for the truth.

## Layout

A classic left-nav app shell. A fixed **13rem** sidebar (Surface Haze) sits beside a fluid `main`
(padding `1rem 1.5rem 3rem`); working screens add a secondary **15rem** chain-list column
(`.cols`). The dashboard leads with the full-width Secured **status band**, then an auto-fit card
grid (`repeat(auto-fit, minmax(17rem, 1fr))`, 1rem gap). Form inputs cap at **32rem** for readable
line length; unauthenticated screens centre in a **28rem** box. Row height is a density token,
**`--row` 40px** (comfortable) / **30px** (compact). Spacing is a rem rhythm in quarter-steps
(0.25–1.5rem). Corners use two tokens: **8px** (`--radius`) on controls and **14px**
(`--radius-lg`) on cards and the status band.

Breakpoints:
- **≥ 1280px (laptop):** left nav + chain list + content.
- **768–1279px (tablet):** nav collapses to a 4.5rem rail; columns stack; interactive targets grow to ≥ 44px.
- **< 768px:** nav becomes a horizontal scroll strip, the status band drops to two columns with the guard chip spanning full width, and the UI is read-mostly — editing (`.edit-only`) is hidden behind a "use a larger screen" note, while browsing, history, and the pending **Confirm / Roll back** actions remain.

## Elevation & Depth

**No elevation shadows.** The system is deliberately flat and light-first; it builds depth from
two devices:

1. **One tonal step** — Panel White for cards, the status band, inputs, and active tabs; Surface Haze one step up for the topbar, nav, banners, the guard chip, and default buttons; Page Mist behind everything.
2. **Full hairline borders** — a single 1px Hairline frames every card, band, banner, notice, input, and field, and rules every table row.

**Shadow Vocabulary:** the only `box-shadow` in the system is `inset 4px 0 <status>` — the
rule-row draft-state bar (added/ok, modified/warn, moved/accent, removed/danger). It reads as a
structural edge on a dense table where a full coloured border would fight the row rules; it is not
a lift. There are no ambient or drop shadows anywhere.

**The Full-Plate Rule.** State surfaces — banners, notices, the status band, and the current nav
item — carry a **full 1px border plus a tint fill** (and for the band, a tinted glyph plate),
never a one-sided left bar. The inset leading status bar survives *only* on dense rule rows. If
you reach for a drop shadow to show importance, use a full bordered tint plate instead.

## Shapes

Two soft radii govern the UI: **14px** (`--radius-lg`) on cards and the status band, and **8px**
(`--radius`) on buttons, inputs, fieldsets, notices, the guard chip, diff blocks, and the top
corners of tabs. Smaller chips step down — **4px** verdict pills, **3px** draft/state tags — the
band's glyph plate is a **12px** rounded square, and **badges and lock pills are fully round**
(999px). Borders are 1px solid Hairline (default buttons use the firmer Hairline Strong); the only
heavier frames are the deliberate 2px borders on the risk box (danger) and caution box (warn).
Focus is a **3px Guard Green outline at 2px offset** on every interactive element. Icons are
authored inline SVG on a 24×24 viewBox at a single **1.8** stroke weight (`.ico`; the band's 1.6rem
glyph relaxes to 1.7), `fill: none`, round caps and joins.

## Components

**Status band (signature)** — the dashboard headline and the world's showcase. A three-track grid
(`auto 1fr auto`): a 3rem tinted glyph plate (12px square) holding an authored shield-check icon, a
body with a 1.2rem headline and muted meta (backend, version, rule count, persistence) plus a
primary action, and the rollback-guard chip at the right. Panel White, 1px Hairline, 14px radius.
State modifiers recolour the border and glyph plate together: `.is-pending` (Pending Violet),
`.is-drift` (Caution Amber), `.is-down` (Danger Red); the default secured state is Guard Green.

**Rollback-guard chip (signature)** — the always-on proof that a change is reversible. Surface
Haze, 1px Hairline, 8px radius, max 16rem. A 0.7rem uppercase muted key ("Rollback guard"), a
650-weight value line with an authored icon (clock when *Armed*, padlock when *Not armed*) — the
armed state shows the live countdown in Pending Violet — and a muted `small` explaining that the
backend holds the timer even if the page is closed.

**Buttons** — three weights sharing 8px radius and `0.4rem 0.9rem` padding. *Default*
(`.btn` — Surface Haze fill, Hairline Strong border) for secondary actions; *Primary*
(`.btn-primary` — Guard Green fill, Panel White text) for the one main action per view; *Danger*
(`.btn-danger` — Danger Red fill) for destructive actions, placed apart and never auto-focused. A
borderless *link button* (underlined Guard Green) handles inline actions. Disabled drops to opacity
.55 with `not-allowed`; focus shows the 3px Guard Green outline.

**Badges & owner / lock pills** — fully-round, 1px-Hairline, 0.8rem chips. The owner variant tints
only the *text*: Guard Green for rulewarden, Tool Amber for a tool, Ink Muted for unowned. The
lock pill (`.lockpill`) carries an authored padlock icon in Tool Amber.

**Verdict pills** — Mono, 4px, bordered in `currentColor`, coloured by meaning: Accept Green
(ACCEPT), Danger Red (DROP/REJECT), Caution Amber (UNKNOWN), Guard Green (RETURN/LOG/jump).

**Tags** — tiny 0.75rem, 3px labels on Surface Haze for draft state and rule facts; the
`runtime only` tag is re-bordered and coloured Caution Amber.

**Cards** — Panel White, 1px Hairline, 14px radius, `1rem 1.1rem` padding, laid out in the
dashboard's auto-fit grid; each heading leads with a muted authored icon. Feed lists inside
(`.feed`) separate items with a hairline rule.

**Inputs & fieldsets** — full-width (max 32rem) Panel White fields with Hairline borders and 8px
radius; textareas are Mono. Fieldsets group forms with a bold legend.

**Navigation** — the left sidebar lists destinations on Surface Haze; the current item is marked
by a **Guard Green wash fill plus bold weight and Guard Green ink** (`nav.side a[aria-current=page]`),
not a one-sided bar. Table tabs sit on a Hairline baseline and the active tab notches into the
content below it (`margin-bottom: -1px`).

**Banners (global chrome)** — full-width strips with a **full 1px border plus tint**: **Pending**
(Pending Violet border on Pending Wash, sticky, ⏱), **Drift / Warn** (Caution Amber border on
Caution Wash, ⚠), **Error** (Danger Red border on Danger Wash, ⛔). This full-plate treatment
replaced the previous one-sided left-bar banners. (The icon glyphs in this shared chrome are a
pending port to authored SVG — see Do's and Don'ts.)

**Notices** — inline blocks with a **full 1px border plus wash** recoloured by variant (accent /
warn / danger / ok) and a leading authored icon; the everyday way a screen explains a locked chain,
a consequence, or a tip.

**Rule row (signature)** — a 40px table row: a drag handle, a tabular number, Mono summary columns,
the target as a verdict pill, an owner badge, and a `⋯` disclosure revealing the exact canonical
line. Draft state shows as an inset 4px leading bar + wash + tag: added (Accept Green), modified
(Caution Amber), moved (Guard Green), removed (Danger Red + strikethrough). Tool-owned rows an
admin hasn't unlocked take the Locked BG fill and a padlock in place of the handle.

**Diff block** — Mono, 1px-bordered, 8px radius; added/removed/modified lines on their washes, each
led by a glyph and a visually-hidden "added/removed" label for screen readers.

States, system-wide: focus = 3px Guard Green outline at 2px offset on everything interactive;
disabled = opacity .55 with `not-allowed`; destructive controls are Danger-styled, separated, and
never given initial focus.

## Do's and Don'ts

### Do:

- **Do** signal every state with colour **+** authored icon **+** words (the Never-Colour-Alone Rule).
- **Do** keep structure and chrome neutral; spend hue only on status and the single Guard Green accent (the One-Green Rule).
- **Do** frame state surfaces — banners, notices, the band, nav — with a full 1px border and tint, not a one-sided bar (the Full-Plate Rule).
- **Do** keep the inset 4px status bar for dense rule rows only; build all other depth from borders and the one tonal step.
- **Do** show the exact canonical `iptables` line in Mono for every rule.
- **Do** draw icons as authored inline SVG on a 24×24 viewBox at the single 1.8 stroke weight.
- **Do** use only the system-font and ui-monospace stacks; keep cards and the band at 14px, controls at 8px.
- **Do** give every interactive element the 3px Guard Green focus outline at 2px offset, and ≥ 44px targets below 1280px.
- **Do** keep the Secured band and rollback-guard chip in view, and place destructive actions apart in Danger Red, never auto-focused.

### Don't:

- **Don't** add ambient or drop shadows, gradients, or glows for elevation.
- **Don't** reintroduce one-sided left-bar banners, notices, or nav markers.
- **Don't** convey a verdict, risk, owner, or diff with colour alone.
- **Don't** use emoji or an icon package for glyphs; the shared-chrome emoji that remain are a pending defect to port to `.ico`, not a pattern to copy.
- **Don't** introduce web fonts, `<img>`/CDN assets, inline styles, or any off-origin load (strict CSP).
- **Don't** hide the canonical rule line behind summary columns only.
- **Don't** make a destructive action the default or primary button, or auto-focus it.
- **Don't** reach for a second brand hue; Guard Green is the only accent.
