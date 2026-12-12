# UI/UX specification

This spec covers what users see and do in rulewarden. It builds on
[`../architecture.md`](../architecture.md), in particular the ownership model (§3), the
apply flow (§5.1), drift detection (§5.3) and lockout analysis (§5.4). Low-fidelity
wireframes are in [`wireframes.html`](wireframes.html). Open that file in a browser; it has
no JavaScript and no external assets.

## 1. Design principles

1. **Safe by default.** The easy path is always the safe path. Edits go to a draft. Applying
   always arms a rollback timer, which can't be turned off. Chains owned by other tools (Docker,
   ufw, …) are **locked by default**, and an admin can unlock them per owner. The UI never offers
   a "skip review" shortcut.
2. **Risk is visually distinct and never colour-only.** Every risky element combines a
   colour, an icon (⚠ warning, ⛔ destructive, 🔒 locked, 🔓 unlocked tool-owned, ⏱ pending)
   and words ("Will
   drop SSH from your IP"). Destructive buttons sit apart from primary actions, are never the
   default focus, and always open a confirm dialog.
3. **Teach inline, don't slow experts down.** Each concept has a short tooltip (`?` icon) and an
   optional longer help panel. Experts can collapse help panels permanently in their account
   preferences. Every rule shows its exact canonical `iptables` line, so experts can read the
   truth and beginners learn the syntax.
4. **Keyboard first.** Every action is reachable by keyboard, focus order follows the visual
   order, and drag-and-drop always has a keyboard equivalent. Shortcuts exist for the hot paths
   (§7.5).
5. **Show the whole picture, edit anything, protect what others own.** Chains show *all*
   rules in evaluation order, including Docker's and ufw's, so the user understands what a
   packet actually meets. Every iptables chain is editable. Rules owned by another tool need
   that owner unlocked, carry a "runtime only" label, and trigger impact analysis.
6. **Say what will happen to packets, not just to text.** The diff review leads with a
   plain-language impact summary and lockout analysis, then shows the line-level diff.

## 2. Information architecture

### 2.1 Navigation

```text
rulewarden
├── Dashboard                         /
├── Ruleset                           /ruleset
│   ├── filter | nat | mangle | raw   /ruleset/{table}
│   │   └── Chain view                /ruleset/{table}/{chain}
│   │       └── Rule editor           /ruleset/{table}/{chain}/rules/{n}/edit · …/new
│   └── Native nftables tables        /ruleset/nft  (read-only)
├── Wizards                           /wizards/{allow-port|masquerade|port-forward|block}
├── Templates                         /templates
├── Draft & apply                     /draft         (badge: number of pending changes)
├── History                           /history → /history/{version}
├── Drift                             /drift         (only shown when there is drift)
├── Coexistence                       /coexistence
├── Import / Export                   /transfer
├── Audit log                         /audit
├── Users                             /admin/users
├── Settings                          /admin/settings
└── Account (user menu)               /account  (password, 2FA, recovery codes, theme, help prefs)
```

Global chrome, top to bottom:

1. **Pending-apply banner.** Sticky, full width, shown to *every* signed-in user while an apply
   is pending (§5).
2. **Drift banner.** Shown when unresolved drift exists in rulewarden-owned or unowned chains.
3. **Header.** Product name, host label (configurable display name, never auto-filled from the
   hostname in screenshots or docs), backend badge (`nf_tables` / `legacy`), Draft button with a
   change count, theme toggle, user menu.
4. **Left nav.** On tablet it collapses to icons plus a menu button.

### 2.2 Role visibility matrix

| Screen / action | viewer | operator | admin |
|---|:-:|:-:|:-:|
| Dashboard, Ruleset browse, Coexistence, native nft view | ✓ | ✓ | ✓ |
| Show counters, export live ruleset | ✓ | ✓ | ✓ |
| History (view, diff) | ✓ | ✓ | ✓ |
| Edit draft, wizards, use templates, import into draft | – | ✓ | ✓ |
| Apply, confirm own apply | – | ✓ | ✓ |
| Confirm or roll back **someone else's** pending apply | – | – | ✓ |
| Edit unowned rules and chains in place (built-in chains, hand-made chains, policies) | – | ✓ | ✓ |
| Edit chains of an **unlocked** tool owner (Docker, ufw, …) | – | ✓ | ✓ |
| Unlock or lock a tool owner (Settings → Protection, step-up auth) | – | – | ✓ |
| Revert to a version, adopt or discard drift, move unowned rules into rulewarden's chain | – | ✓ | ✓ |
| Create or edit user-defined templates | – | ✓ | ✓ |
| Audit log view | own events | own events | ✓ all |
| Audit log export (JSON) | – | – | ✓ |
| Users (create, role, require 2FA, unlock, reset) | – | – | ✓ |
| Settings | – | – | ✓ |
| Account (own password, 2FA, theme) | ✓ | ✓ | ✓ |

Rules for controls a user can't use: hidden when the whole screen is out of scope; shown
**disabled with a reason** ("Viewers can't edit rules") when it teaches the user something,
for example the Apply button for a viewer. Server-side RBAC is authoritative. The UI only
mirrors it.

## 3. Key screens

Each screen lists its purpose, content, actions, states and role differences.

### 3.1 Dashboard

- **Purpose:** "Is my firewall in the state I think it is?" in five seconds.
- **Content:**
  - A status strip: **Live = last confirmed version vN** ✓, *or* ⚠ drift detected, *or* ⏱ apply
    pending.
  - Backend and iptables version, and the persistence status ("Saved for reboot ✓" or "⚠ Not
    persisted: netfilter-persistent not detected").
  - **Exposure summary:** INPUT policy, a short list of open ports derived from the effective INPUT ACCEPT
    rules (e.g. `22/tcp from 198.51.100.0/24`), and the listen-address warning when the UI is
    bound to `0.0.0.0`.
  - **Coexistence card:** Docker ✓ (rule counts), ufw inactive, firewalld absent, native nft
    tables (e.g. 1 table, `inet vpnclient`, with a policy-drop warning).
  - Recent history (last 5 versions) and recent security events (admins only).
- **Actions:** Open draft · Start a wizard (operator and admin) · View drift.
- **States:**
  - Empty (fresh install, nothing applied yet): an onboarding card, "Your current rules are
    shown as they are. You can edit them directly, start with a wizard, or add new rules to
    rulewarden's own chains (recommended: they come with a one-command off-switch). Docker's and
    other tools' rules are locked until an admin unlocks them."
  - Executor unreachable: a full-width error, "Can't reach the executor. Rules can't be read
    or changed", with a runbook link.

### 3.2 Ruleset browser: table tabs → chain list

- **Tabs** for `filter`, `nat`, `mangle`, `raw` (with counts), plus a separate **nftables
  (read-only)** tab when native tables exist.
- **Chain list** per table, grouped as **Built-in** (INPUT, FORWARD, OUTPUT …), **rulewarden**
  (`RW-*`, shown without the prefix plus a small `RW-` tag), **Other user chains** (unowned,
  editable) and **Tool-owned** (grouped by owner: Docker, ufw …, collapsed by default, each
  group with a 🔒 locked or 🔓 unlocked badge).
- Each row shows the name, policy (built-ins), rule count, packet and byte counters (toggle)
  and owner badge.
- Built-in chain policy is editable inline (operator and admin) through a select. Choosing
  DROP opens the "policy change" help and immediately runs lockout analysis for the draft.

### 3.3 Chain view (the main working screen)

It shows the chain **in evaluation order**, split into labelled sections:

1. **Hook rule** (position 1). A single row: "→ rulewarden rules (RW-INPUT)", with a help icon
   explaining why it's first (§9). For FORWARD on a Docker host, the row reads "via DOCKER-USER".
   It can be moved or removed like any rule, but doing so shows a warning that the rulewarden
   section is then evaluated later or not at all.
2. **rulewarden rules** (the contents of `RW-<chain>`). The default place for new rules.
   Editable, with a drag handle (⠿), row number, summary columns (Proto, Source, Destination,
   Port/Match, Target, Comment), counters and a row menu (Edit · Duplicate · Move up · Move down
   · Delete). Rows changed in the draft carry a left border and a tag: `+ added`,
   `~ modified`, `↕ moved` or `– deleted` (shown struck through until apply).
3. **Other rules in this chain**, in their real positions, each with an **owner badge**:
   - **Unowned** rules (for example added by hand) are **editable in place**, with the same
     handle and menu as above, plus **Move into rulewarden's chain**.
   - **Tool-owned** rules (`Docker`, `ufw`, …):
     - **Locked** (default): 🔒, no handle. The menu shows only "Why is this locked?"; admins
       also see "Unlock Docker's rules…", which links to Settings → Protection.
     - **Unlocked:** 🔓 amber badge. Fully editable. Every change gets the inline tag
       `runtime only` and the note "Docker may overwrite this; it's not restored at boot".
   - Rules using extensions rulewarden can't model can be moved, deleted or edited in the expert
     raw-line editor, but not field by field ("Uses `-m recent`: edit as raw line").
     Untouched, they are always preserved byte-for-byte.
4. **Policy footer.** "If no rule matches: **ACCEPT**" (or DROP/REJECT styling) with a help icon.

A tool-owned chain (for example `DOCKER` in nat) opens in the same view. When locked, it shows a
header notice, "🔒 Owned by Docker: read-only until an admin unlocks Docker's rules", with a
"Why?" help link.

Each row expands to show the exact canonical line, for example
`-A RW-INPUT -s 198.51.100.0/24 -p tcp -m tcp --dport 22 -j ACCEPT`.

- **Actions:** Add rule (top and bottom of the rulewarden section, or at any position in an editable section) · Add from template · Show
  counters · Copy line · Filter rows (text filter across all columns).
- **States:**
  - Empty rulewarden section: "No rulewarden rules in INPUT yet." [Add rule] [Use a wizard]
  - Chain doesn't exist live but does in the draft: "New chain (will be created on apply)".
- **Viewer:** the same screen, no handles or menus, with "Read-only (viewer)" in the header.

ASCII wireframe (laptop):

```text
┌ rulewarden · host: edge-01 · nf_tables ───────────────── [Draft (3)] [◐] alice ▾ ┐
│ filter  nat  mangle  raw  | nftables (ro)                                         │
├──────────┬────────────────────────────────────────────────────────────────────────┤
│ Built-in │ INPUT  policy [ACCEPT ▾] ?        12.4k pkts / 3.1 MB      [Counters ☐]│
│ ▸INPUT   │ ┌─ 1  → rulewarden rules (RW-INPUT)  hook ?                          ─┐│
│  FORWARD │ ├─ rulewarden rules ──────────────────────────────── [+ Add] [Template]┤│
│  OUTPUT  │ │ ⠿ 1  tcp  198.51.100.0/24  any  dport 22     ACCEPT  ssh-admin   ⋯  ││
│ rulewarden││ ⠿ 2  all  any              any  ctstate R,E  ACCEPT  established ⋯  ││
│  WEB     │ │+⠿ 3  tcp  any              any  dport 443    ACCEPT  https       ⋯  ││
│ Tool     │ │–⠿ 4  tcp  any              any  dport 8080   ACCEPT  old-app     ⋯  ││
│  Docker🔒│ ├─ Other rules in INPUT ───────────────────────────────────────────────┤│
│  ufw 🔓  │ │ ⠿ 2  udp any any dport 51820 ACCEPT   [unowned]               ⋯     ││
│          │ │ ⠿ 3  all any any -j ufw-before-input  [ufw 🔓 runtime only]   ⋯     ││
│          │ │ 🔒 4  all any any -j DOCKER-INPUT     [Docker 🔒]       Why locked? ││
│          │ └─ If no rule matches: ACCEPT ? ───────────────────────────────────────┘│
└──────────┴────────────────────────────────────────────────────────────────────────┘
```

### 3.4 Rule editor

The editor is a full page on tablet and a right-side panel (about 480 px) on laptop. It keeps
the chain visible so the user sees where the rule lands.

| Field group | Fields | Maps to the rule model |
|---|---|---|
| Basics | Position (number / "top" / "bottom"), Comment (≤255 chars, `[A-Za-z0-9 _.,:/@()+-]`) | order, `-m comment --comment` |
| Match: L3 | Protocol (tcp/udp/icmp/all/other number), Source (CIDR, range via `iprange`), Destination, each with a **"not"** toggle | `-p`, `-s`, `-d`, `!`, `-m iprange` |
| Match: interfaces | In interface, Out interface (picker of live interfaces + free text, `+` wildcard) | `-i`, `-o` |
| Match: ports | Source/destination port, single, range `1000:2000` or list (auto-switches to `multiport`, max 15) | `-m tcp/udp --dport`, `-m multiport` |
| Match: state | Conntrack state checkboxes NEW / ESTABLISHED / RELATED / INVALID | `-m conntrack --ctstate` |
| Match: advanced (collapsed) | ICMP type, rate limit (`limit`), MAC source, address type, mark | per-module schema |
| Action | ACCEPT · DROP · REJECT (with reject-with) · LOG (prefix, level) · RETURN · Jump to any chain in the same table · nat targets (DNAT/SNAT/MASQUERADE/REDIRECT) shown **only** when valid for the table/chain | `-j` + options |

- **Live preview** under the form shows the canonical line, updated as the user types (htmx,
  debounced 300 ms, validated server-side):
  `-A RW-INPUT -s 203.0.113.0/24 -p tcp -m tcp --dport 443 -m comment --comment "https" -j ACCEPT`
- **Inline validation.** Errors are shown next to the field (`aria-describedby`) and summarised
  at the top with links to each field. Examples: "Port must be 1–65535", "`dport` needs
  protocol tcp, udp or sctp", "DNAT is only valid in nat PREROUTING or OUTPUT".
- **Inline warnings** (non-blocking, ⚠): "This rule drops all TCP from any source, including
  SSH", "Matches no traffic: source and destination are the same host address".
- **Raw mode** (expert toggle) lets the user type the rule line. It is parsed into the same
  model and validated with the same schema. Unsupported modules are rejected with the name of
  the offending token. It is never passed through unparsed.
- **Actions:** Save to draft (primary) · Cancel (Esc). Delete appears only when editing an
  existing rule, separated and styled as destructive.
- **Move into rulewarden's chain** is in the row menu of an unowned rule in a built-in chain of
  filter, nat, mangle or raw (not for tool-owned rules, the hook, user chains or rules already in
  `RW-*`). A confirmation shows: "rulewarden's rules are checked before the rest of INPUT, so this
  rule will now be evaluated earlier. Review the order before you apply." Move puts the rule at
  the end of `RW-INPUT` in the draft. It is disabled with the reason for RETURN rules (inside
  `RW-*`, RETURN continues the built-in chain instead of applying its policy) and goto (`-g`)
  rules (the return would land somewhere else).

### 3.5 Draft and diff review (`/draft`)

- **Purpose:** review *everything* that will change before applying.
- **Header:** "Draft based on v41 by alice · 3 changes · last edited 2 min ago". If live has
  moved on since the draft was based (another apply or adopted drift): a ⚠ **"Draft is
  out of date"** block with *Review differences* / *Rebase draft* / *Discard draft*. Apply is
  disabled until the draft is resolved.
- **Impact summary** (plain language, first):
  - "Opens 443/tcp to anyone"
  - "Removes ACCEPT for 8080/tcp"
  - "Changes FORWARD policy ACCEPT → DROP. Forwarded traffic not accepted by a rule will be
    dropped. Docker's published ports keep working, because Docker's own rules accept them."
- **Lockout analysis panel**, with one row per probe:

  | Probe | Live | After apply |
  |---|---|---|
  | SSH 22/tcp from **your IP 198.51.100.7** | ✓ ACCEPT | ✓ ACCEPT |
  | UI 9473/tcp from your IP | ✓ ACCEPT | ⛔ **DROP (rule 5 in RW-INPUT)** |
  | Established return traffic | ✓ ACCEPT | ? UNKNOWN (`-m recent` not modelled) |

  It ends with the note: "Native nftables tables (1) are not evaluated and may drop traffic
  independently."
- **Docker impact panel** (when the draft touches FORWARD, `DOCKER-USER`, any Docker chain or
  the nat/raw chains Docker uses). One row per published container port, plus "container
  egress", each live vs after apply, for example "8080/tcp → 172.17.0.2:80 ✓ forwarded → ⛔ not
  forwarded (FORWARD policy DROP, rule removed from DOCKER)". Regressions escalate exactly like
  lockout risks.
- **Tool-owned changes block** (when the draft touches an unlocked tool's chains): it lists each
  owner with the chains touched, and the note "🔓 Runtime only: Docker may overwrite these
  changes, and they are not restored at boot". The apply dialog repeats it with a required
  acknowledgement checkbox per owner.
- **Diff**, grouped by table → chain. Rule-level rows (added / removed / modified / moved) with
  the canonical lines, word-level highlighting inside modified lines, and a "Show unified
  restore diff" toggle for experts.
- **Validation result:** the server-side checks (schema, references, `iptables-restore --test`)
  ✓ / ✗ with messages.
- **Apply form:** comment (optional; required when risky), rollback timer (default from
  settings, 15–600 s), [Apply…] primary. Plus Discard draft (destructive), Export draft.

ASCII wireframe:

```text
┌ Draft based on v41 · 3 changes ─────────────────────────────────────────────────┐
│ Impact                                                                            │
│  • Opens 443/tcp to anyone          • Removes ACCEPT 8080/tcp                     │
│ ┌ ⛔ LOCKOUT RISK ───────────────────────────────────────────────────────────────┐│
│ │ Probe                          Live        After apply                         ││
│ │ SSH 22/tcp from 198.51.100.7   ✓ ACCEPT    ✓ ACCEPT                            ││
│ │ UI 9473/tcp from 198.51.100.7  ✓ ACCEPT    ⛔ DROP  (RW-INPUT rule 5)          ││
│ │ Native nft tables are not evaluated. ?                                         ││
│ └────────────────────────────────────────────────────────────────────────────────┘│
│ filter / INPUT (RW-INPUT)                                                         │
│  + -A RW-INPUT -p tcp -m tcp --dport 443 -m comment --comment "https" -j ACCEPT   │
│  - -A RW-INPUT -p tcp -m tcp --dport 8080 -m comment --comment "old-app" -j ACCEPT│
│  + -A RW-INPUT -j DROP                                                            │
│ Validation: schema ✓  references ✓  iptables-restore --test ✓                     │
│ Comment [ close 8080, add https            ]  Rollback timer [ 60 ] s             │
│                                                [Discard draft]      [ Apply… ]    │
└───────────────────────────────────────────────────────────────────────────────────┘
```

### 3.6 Apply and confirm

See §5 for the full flow. Screens involved:

- **Apply dialog** (modal). It restates the change count and timer. In the risky variant it
  shows the lockout table again and requires typing a phrase (§5.2).
- **Pending view** (`/draft` becomes the pending view after apply). It shows a large countdown
  `0:47`, a **Confirm — rules work** primary button, a **Roll back now** secondary button, and
  this text: "If you don't confirm, the previous rules are restored automatically at 14:32:10.
  This happens on the server, even if you close this page or lose your connection."
- **Global pending banner** for all users on all pages: "⏱ alice applied v42: auto-rollback in
  0:47. [View]". The applier and admins also get [Confirm] and [Roll back].
- **Result toasts and persistent notices:**
  - "✓ v42 confirmed and saved for reboot."
  - "↩ v42 was rolled back automatically at 14:32:10 (not confirmed). Your draft is
    preserved." This notice stays until the user dismisses it, and it also appears the next
    time the applier signs in.

### 3.7 History

- **List:** version, kind badge (`apply`, `revert`, `adopt`, `import`, `drift-adopt`,
  `bootstrap`), status (`confirmed` ✓ / `rolled back` ↩ / `failed` ✗ / `pending` ⏱), author,
  time, comment and change count. Filters by author, kind, status and date. Paged, 50 per page.
- **Version detail:** metadata, the apply record (timer, confirmed by or rollback reason), the
  diff against its parent, a "Compare with…" any version selector, and a link to its audit
  events.
- **Actions** (operator and admin): **Revert to this version…** loads the version into a new
  draft and navigates to `/draft`, using the same review, lockout and timer flow. It is
  disabled while an apply is pending. By default a revert restores rulewarden-owned and
  unowned chains; a checklist lets the user also include chains of **unlocked** tool owners.
  Also: Export this version (full snapshot, or the persistable part only).
  Versions that touched tool-owned chains carry a `runtime only` badge.

### 3.8 Drift

- **Banner** (all users): "⚠ Rules changed outside rulewarden 3 min ago. [Review]". Shown for
  drift in rulewarden-owned or unowned chains, and when a tool overwrote one of your edits.
  Hook repairs are audited (`hook.repaired`) and listed on the Drift page as "Recent hook
  repairs", not as a banner. Routine tool-owned and native changes appear only on the Drift
  page and the dashboard.
- **Drift page:** grouped by class (rulewarden and unowned, hook, tool overwrote your edit,
  tool-owned, native nft). Each group shows a diff (live vs last confirmed), when it was first
  seen, and the likely cause where it can be inferred ("Docker added DNAT for 172.17.0.5:8080").
- **Actions** for rulewarden-owned and unowned drift (operator and admin):
  - **Adopt.** Record live as a new version. It needs a comment, and nothing is applied to the
    kernel.
  - **Discard.** Re-apply the last confirmed version through the normal apply flow, with a timer.
- **Hook repair.** A drift scan puts a moved or duplicated hook (or one left in the other
  FORWARD parent) back first by itself (Settings → Drift turns that off). A hook gone from every
  chain is not re-inserted by the scan, since it may be the emergency unhook: its item adds
  `# note: <hook>: hook is missing entirely; not re-inserted automatically (it may have been
  removed on purpose, e.g. the emergency unhook). Use Repair now to put it back.` A hook repaired 3 times in 10 minutes is paused, and its item shows
  "rulewarden repaired this hook 3 times in 10 minutes; something keeps moving it (often Docker
  restarting containers). Repair is paused for this hook." Operators get **Repair now** for any
  broken first-position hook: it puts the hook back first once, clears that hook's count and
  uses no rollback timer. A failed repair adds `# note: repair failed: <reason>` to the item,
  and a paused hook keeps that note while it is paused.
  Below the items, "Recent hook repairs" names the newest repair and links admins to the audit
  log filtered to `hook.repaired`.
- "Tool overwrote your edit" items read "Docker overwrote your change from v43 in nat/DOCKER",
  with when it was first seen and the diff (− your rules that are missing, + rules you removed
  that are back). Operators get two buttons:
  - **Re-apply my change** puts your edit (only the rules of it that a later version has not
    taken over), merged with what the tool and anyone else changed since, into your draft and
    takes you to it; it applies nothing, so the normal apply flow follows (owner
    unlocked, owner tick, rollback timer). It refuses with a message if your draft already
    touches that chain ("finish or discard your draft's changes to nat/DOCKER first"). With the
    owner locked the button is replaced by "Unlock Docker to re-apply" (admins get a link to
    Settings → Protection). If the chain is gone it says Re-apply is offered again once the chain
    exists.
  - **Dismiss** closes the notice for good, after a confirmation: the edit is not watched again,
    even if it becomes live again. It is audited as `drift.dismissed`.

  A later confirmed change that removes, adds again or restores some of your rules takes those
  over (it watches them from then on); the notice closes by itself once nothing of your edit is
  left to watch. A change to other rules of the chain leaves the notice open. The page notes that
  a Docker restart or a reboot (rulewarden does not restore these edits at start-up) is the usual
  cause; after a reboot every watched edit is listed. Routine tool-owned changes are
  informational.
- **Native nftables** group: the changes to other software's tables (a VPN client's, firewalld's),
  newest first, each with a "Show changes" fold for the diff. A table that appeared or vanished is
  listed without a diff. These tables are read-only here and filter independently of iptables;
  counters never count as a change. There is no banner and no action. The dashboard adds "Native
  nftables tables changed 3 min ago" while the newest change is under 24 hours old.

### 3.9 Coexistence panel

*As built (2026-12-10).* `/coexistence` is one card per component, each with its status, what
rulewarden does about it, and *why*. Admins see the controls; a step-up banner appears when the
page needs one.

- **iptables:** backend and version, a danger notice if the executor is read-only, and the host
  setting `RULEWARDEN_FOREIGN_EDITS=allow|deny`. "An apply writes only the chains your draft
  touched. Other tools' chains are never rewritten unless you unlock their owner."
- **Docker** (iptables backend), with a 🔒/🔓 status and, for admins, an [Unlock…] / [Lock]
  button (step-up): "Docker owns DOCKER, DOCKER-USER, DOCKER-FORWARD … and some rules in
  built-in chains (FORWARD, nat PREROUTING/POSTROUTING, raw PREROUTING). They're locked by
  default because editing them can break container networking, and Docker rebuilds them when
  containers or the daemon restart, so your edits are temporary. You can unlock them to debug
  or fix something. For lasting container filtering, add rules to FORWARD in rulewarden; they're
  hooked through DOCKER-USER, which Docker evaluates first." It also shows where the FORWARD
  hook is, the bridge networks, and a table of published ports (host port, host address,
  container). On Docker's nftables backend the card says its rules live in a native nft table,
  are evaluated separately and can't be edited in v1. With no Docker, "not seen".
- **ufw** and **firewalld:** "not seen", or "active" with who acknowledged it and when. An
  active tool shows a red banner on every page and **blocks applies until an admin clicks
  Acknowledge** (step-up, audited); the banner then turns amber and stays as a reminder, and the
  draft's apply button shows the reason while it is red. ufw counts as active when a `ufw-*` or
  `ufw6-*` chain exists, firewalld when `inet firewalld` exists or a chain matches its legacy
  names. The acknowledgement is dropped after the tool has been absent for 3 consecutive drift
  scans. There is no "installed but disabled" state (it needs `/etc/ufw` in the executor).
- **Native nftables tables:** each table not created by iptables-nft, with its base chains
  (hook, type, priority, policy, "⚠ drops traffic") and a [View rules] link (read-only
  `nft list table` output). "⚠ A packet must be accepted by every base chain on its hook. A
  drop here overrides an accept in rulewarden."
- **Other tools** (fail2ban, CrowdSec, Kubernetes, libvirt, Tailscale, …): detected by chain
  prefix, each with its lock state, and a table of the prefixes. The prefix list is not edited
  in the UI: the host adds to it with `RULEWARDEN_EXTRA_TOOL_PREFIXES` on the executor.

### 3.9a Import and export (`/transfer`)

- **Export** (all roles; draft export operator+): the live ruleset in full or its persistable
  part (as written to the boot file), and the user's draft applied to live. Each version page
  offers the same two exports of its snapshot. Files are `iptables-save` text without
  counters, with a comment header naming what was exported and anything left out. Every
  export is audited.
- **Import** (operator+): paste or upload a file, then a preview table lists each chain with
  its owner and result: create, replace, unchanged, delete (replace mode only) or skipped
  with the reason. Validation problems the draft would have are listed but don't block the
  import. "Add to my draft" merges the result into the user's draft; other draft changes are
  kept. An out-of-date draft must be rebased first.
- Rules: each chain in the file replaces the draft's version; other tools' rules inside
  built-in and user chains stay as they are live; tool-owned chains are skipped unless the
  owner is unlocked (then the apply needs the usual acknowledgement); with "replace", user
  chains of the file's tables that the file lacks are deleted (never built-in or tool-owned
  ones). Tables other than filter, nat, mangle and raw are ignored.
- Applying a draft that came from an import records version kind `import`.

### 3.10 Users (admin)

- **Table:** username, role, 2FA (enabled / required-not-enrolled ⚠ / off), status (active,
  locked until 14:50, disabled), last login, created.
- **Actions:**
  - Create user: username, role, a temporary password (generated by default and shown once with
    a copy button) or "set by user on first login", and a require-2FA checkbox.
  - Change role.
  - Require 2FA (the user must enrol at their next login before doing anything else).
  - Unlock.
  - Reset password: generates a temporary one, forces a change, and revokes sessions.
  - Reset 2FA: confirm dialog plus admin password re-entry.
  - Disable/enable.
  - Revoke all sessions.
  - Delete (only if the user authored no versions; otherwise only Disable is offered).
- **Guards:** you can't demote, disable or delete the last active admin, or yourself, and the
  disabled control explains why.

As built: creating a user and every action here except Unlock needs step-up (password and
TOTP, one 10-minute window shared with the Security and Syslog settings and unlocking a tool
owner); a banner on the page shows whether the window is open. Unlock is exempt so an admin
locked out of one browser can lift a lockout from another. "End sessions" ends all of a user's
sessions; ending your own keeps the current one. If an admin requires 2FA for all admins, admins
without it are asked to enrol at their next request.

### 3.11 Account

- Change password (current password required).
- **TOTP enrolment:**
  1. Re-enter your password.
  2. Scan the QR code. A server-rendered PNG data URI (allowed by CSP `img-src data:`) is shown,
     with the secret in text below it as a fallback.
  3. Enter a 6-digit code to verify.
  4. Recovery codes (10, shown once) with Download .txt / Copy / "I have stored these" checkbox
     required to finish.
- Regenerate recovery codes. Disable 2FA, which is blocked if an admin requires it. Active
  sessions with Revoke. Theme (system / light / dark). Help panels (expanded / collapsed).

### 3.12 Audit log

- **Table:** time, actor, source IP, event type, target and a summary. Click a row for the
  details JSON (pretty-printed, copyable).
- **Filters:** time range, actor, type (multi-select: auth, 2fa, user, apply, confirm, rollback,
  revert, drift, settings, executor), and free text.
- **Hash-chain status** at the top: "✓ Chain verified: 12,345 events, last at 14:31" or
  "⛔ Chain broken at event #8,812 (hash mismatch). The log may have been tampered with." It
  has a [Verify now] button.
- **Export JSON** (admin): the current filter, NDJSON, including hashes so the chain can be
  verified offline.

As built: the chain status is cached for 60 s; [Verify now] always re-runs. The type filter is
a set of category checkboxes; filters add an actor (anyone, system or a named user) and a
from/to date in UTC, and the filtered list can be exported. An export writes an audit event.
When syslog forwarding is configured, a status line shows "Forwarding to tls://logs.example.com:6514:
up to date (#1234 at 14:31 UTC)" or how far behind it is with the last error and the next retry,
plus "The previous destination missed events after #N" after a switch that could not flush
(held in memory, cleared on restart). A remote copy is checked with `rulewarden verify-audit`
(runbook §3.1).

### 3.13 Settings (admin)

Settings are grouped into cards, and each change asks for a confirm and creates an audit entry:

- **Apply:** default rollback timer (15–600 s, default 60). Extra SSH ports to protect.
  Confirmation phrase for risky applies (fixed default; can't be disabled).
- **Network exposure:** the current listen address (read-only, set by environment) with a ⚠ if
  it is `0.0.0.0`. Trusted reverse-proxy CIDRs (for client IP detection).
- **Drift:** scan interval (10–600 s). "Repair rulewarden's hooks automatically" on/off
  (default on, step-up): "When a scan finds a jump into a rulewarden chain below other rules or
  copied elsewhere (for example after Docker restarts), the executor puts it back first, with no
  rollback timer, and the repair is audited. A jump deleted from every chain is not put back
  automatically (it may be the emergency unhook): it shows as drift with a Repair now button. A
  hook repaired 3 times in 10 minutes is paused and shown as drift with a Repair now button.
  Turning this off shows moved hooks as drift only."
- **Persistence:** status (netfilter-persistent detected? file last written? matches last
  confirmed?), plus a [Re-write persistence file] action.
- **Protection:** one row per detected tool owner (Docker, ufw, fail2ban, …): 🔒 Locked
  (default) / 🔓 Unlocked toggle. Unlocking requires step-up re-authentication and a dialog
  explaining the consequences (breakage risk, runtime-only, overwritten by the tool), and it is
  audited. When the executor's host setting is `RULEWARDEN_FOREIGN_EDITS=deny`, the toggles are
  disabled with "Disabled on the host by the executor configuration". Extra tool chain
  prefixes are host configuration (`RULEWARDEN_EXTRA_TOOL_PREFIXES`), not a setting here.
- **Security:** session lifetime, idle timeout, login lockout threshold and duration, require
  2FA for all admins.
- **Syslog output:** off / host:port / protocol. Optional.
- **Backup:** download database backup (admin password re-entry).

As built: the Security card holds idle timeout 5–240 min (default 30), session lifetime 1–72 h
(12), failed sign-ins before lockout 5–50 (10), first lockout 1–240 min (15, doubling on each
further lockout), maximum lockout 1–72 h and at least the first lockout (24), and "require 2FA
for all admins" (off). Changes apply without a restart and need step-up. The Syslog card has an
enable checkbox, transport (tls, tcp, udp), host (DNS name or IPv4), port (empty: 514 for udp
and tcp, 6514 for tls), an optional PEM CA (tls only, at most 64 KiB), [Save] and [Test
connection] (both need step-up). The CA is never written to audit details, only its
`sha256:<hex>`. Delivery is at least once, so a collector can see an event twice. Switching the
destination sends the change event to the old one first (up to 5 s), then starts the new one
from that event.

### 3.14 Login, 2FA and first-run setup

- **Login:** username, password, [Sign in]. Generic error "Invalid username or password". After
  lockout: "Too many attempts. Try again in 15 minutes." (the same message whether or not the
  user exists). No "remember me" in v1.
- **2FA step:** a 6-digit code field (`autocomplete="one-time-code"`, `inputmode="numeric"`) and
  a "Use a recovery code" link.
- **Forced enrolment:** when an admin requires 2FA, the user lands on enrolment straight after
  password login. No other page is reachable until enrolment is done.
- **First run:** while no admin exists, every route redirects to `/setup`.
  1. "Paste the setup token printed in the container log (`docker compose logs web | grep
     setup-token`)."
  2. Create the admin: username, password ×2 with a strength meter (zxcvbn-style score
     computed server-side, minimum 12 characters), and "Set up 2FA now" (checked by default).
  3. TOTP enrolment (if chosen).
  4. "Done. The setup token is now invalid."

  The token page shows a hint when the token has expired: "Restart the web container to print
  a new token."

## 4. Wizards and templates

Wizards are short, linear forms (2–4 steps) that end in the **draft**. They never apply
directly. The last step always shows the exact rules generated, with Edit-in-draft and
Add-to-draft buttons.

As built (v1): each wizard is one page whose numbered fieldsets are the steps; "Preview rules"
shows the exact rules, warnings and what the draft will also get (new `RW-*` chains, hooks at
the top of the parent chain, which is `DOCKER-USER` for FORWARD on Docker hosts), then "Add to
draft" or "Add and edit in the chain". Allow rules are appended to the rulewarden chain;
blocks and ESTABLISHED,RELATED accepts go to its top. The port-forward wizard also offers the
ESTABLISHED,RELATED accept in RW-FORWARD when there is none, because replies are forwarded
too. "Forwarded" blocks match the source address in RW-FORWARD.

### 4.1 Allow a port or service

1. **Service:** pick from a list (SSH 22/tcp, HTTP 80, HTTPS 443, DNS 53 tcp+udp, WireGuard
   51820/udp, Custom) or enter custom port(s) and protocol.
2. **From where:** anyone / a single IP / a subnet / an IP range. A ⚠ hint is shown for
   "anyone" on management ports (22, the UI port).
3. **On which interface** (optional) and a comment.

Generated rule (example):
`-A RW-INPUT -s 198.51.100.0/24 -p tcp -m tcp --dport 22 -m comment --comment "ssh from admin lan" -j ACCEPT`.
If the draft has no ESTABLISHED,RELATED accept and the INPUT policy is or will be DROP, the
wizard offers to add `-A RW-INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT` at the
top.

### 4.2 NAT / masquerade (share an uplink)

1. Internal subnet (e.g. `10.10.0.0/24`), outbound interface.
2. The forwarding rules to add (checked by default): allow internal→out, allow established
   back.
3. Note: "Requires `net.ipv4.ip_forward=1`." rulewarden shows the current value read-only; it
   never changes sysctls.

Generated rules:
- `nat`: `-A RW-POSTROUTING -s 10.10.0.0/24 -o eth1 -j MASQUERADE`
- `filter`: `-A RW-FORWARD -s 10.10.0.0/24 -o eth1 -j ACCEPT` and
  `-A RW-FORWARD -d 10.10.0.0/24 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT`

### 4.3 Port forward (DNAT)

1. External port and protocol, incoming interface (optional), allowed source (default anyone).
2. Internal destination IP:port.
3. Review. A ⚠ warning is shown if a Docker-published port with the same number exists
   ("rulewarden's rule is evaluated first and will take over this port").

Generated rules:
- `nat`: `-A RW-PREROUTING -i eth0 -p tcp -m tcp --dport 8443 -j DNAT --to-destination 10.10.0.20:443`
- `filter`: `-A RW-FORWARD -d 10.10.0.20/32 -p tcp -m tcp --dport 443 -m conntrack --ctstate NEW -j ACCEPT`

### 4.4 Block an IP or range

1. Address, CIDR or range (e.g. `203.0.113.0/24`), direction (incoming / outgoing / both /
   forwarded), action (DROP silently / REJECT politely, with help on each).
2. Comment, and an optional "temporary" label (v1 records the intent only; expiry is
   production scope, see §8 of the scope doc).

The wizard refuses (hard error) to block the requesting user's own IP or a range containing it,
unless the user ticks "I understand this blocks my current connection", which also forces the
risky-apply path.

Generated rule: `-I RW-INPUT 1 -s 203.0.113.0/24 -m comment --comment "block scanner" -j DROP`
(blocks go at the **top** of the rulewarden chain by default).

### 4.5 Templates

- **Built-in templates** (read-only, versioned with the app): Baseline host (loopback accept,
  ESTABLISHED,RELATED accept, ICMP echo rate-limited, SSH from subnet, DROP policy); Restrict
  rulewarden UI to subnet; Web server (80/443); WireGuard endpoint; Log and drop (LOG with
  rate limit followed by DROP).
- **User templates:** created from a selection of editable rules ("Save as template") with
  parameter placeholders (`{{subnet}}`, `{{port}}`, `{{iface}}`). The parameter schema is typed
  (cidr, port, iface, text) and validated with the same validators.
- **Using a template:** fill in the parameters, preview the generated rules, choose the
  insertion position, and add to the draft.

As built (v1): a template is an ordered list of rule specs for one table, with a default chain
and an optional suggested policy for the built-in chain behind it (a checkbox naming that chain,
ticked by default; it is applied only when the rules go to that built-in chain or its `RW-`
chain, never to another one). Built-ins target `RW-INPUT`, are seeded when the web service
starts, never take over a user template of the same name, and can be duplicated into an editable
copy. `/templates` lists them (viewers read-only); "Use" fills the values, picks the chain (the
draft's editable chains of that table, plus the default chain; a missing `RW-<built-in>` chain
is created and hooked, any other missing chain is refused, and so is a chain deleted in the
draft) and the position (top, bottom or before rule N; N may be one past the last rule, which
appends), previews the rules and what else the draft gets, then adds them. The chain page has a
"Template" button and checkboxes with "Save selected rules as a template", which prefills
`/templates/new`; you replace values with `{{name}}` and declare each parameter (name, type,
label, default). Saving checks that every placeholder is declared and used and that every rule
parses and validates with sample values. Text values are quoted automatically, so a text
placeholder must stand alone, outside quotes. Creating, editing and deleting templates is
audited (`template.*`).

## 5. Apply-and-confirm flow

### 5.1 State machine

```mermaid
stateDiagram-v2
    [*] --> Editing: change in draft
    Editing --> Reviewing: open /draft
    Reviewing --> Editing: edit more
    Reviewing --> Blocked: validation fails / draft out of date
    Blocked --> Editing: fix or rebase
    Reviewing --> ConfirmApply: Apply… (no lockout risk)
    Reviewing --> RiskyConfirm: Apply… (lockout probe DROP/UNKNOWN)
    RiskyConfirm --> Reviewing: cancel
    RiskyConfirm --> Applying: phrase typed + comment
    ConfirmApply --> Reviewing: cancel
    ConfirmApply --> Applying: confirm
    Applying --> Failed: executor rejects (kernel error, atomic, nothing changed)
    Failed --> Reviewing: draft kept, error shown
    Applying --> Pending: applied, timer armed
    Pending --> Confirmed: Confirm (new request reaches server)
    Pending --> RolledBack: timer expires / Roll back now / executor restart or stop
    Confirmed --> [*]: version confirmed, persisted
    RolledBack --> Reviewing: draft kept, notice shown
```

### 5.2 Escalation levels

| Level | Trigger | UI |
|---|---|---|
| **Normal** | No lockout probe worsens, no policy change to DROP | Simple modal: "Apply 3 changes? Auto-rollback in 60 s unless you confirm." [Cancel] [Apply] |
| **Caution** | Policy changes to DROP/REJECT, or a FORWARD/nat change on a Docker host | Same modal with a ⚠ block listing the impact items. Comment is required. |
| **Tool-owned** | The draft touches an unlocked tool's chains (with no probe regression) | Caution modal plus one required checkbox per owner: "I understand Docker may overwrite these changes and that they are not restored at boot." Comment required. |
| **Risky** | Any lockout probe goes from ACCEPT to DROP/REJECT/UNKNOWN, or any Docker impact probe regresses | ⛔ modal in danger styling. Repeats the probe table. The timer default drops to 30 s ("shorter timer = shorter outage if you're locked out") but can still be edited. The user must **type the phrase** `apply and risk lockout` (case-insensitive, exact). The Apply button stays disabled until it matches. Comment required. |

### 5.3 Pending

- The countdown is driven by the **server deadline**, not a client timer. The page polls
  `/apply/status` every 2 s (htmx); the local clock only interpolates between polls.
- **Confirm** is a fresh POST. It is only valid for the applier or an admin, and only if the
  executor reports the same `apply_id` as pending.
- **Closing the browser or losing the network does not matter.** The executor rolls back at
  the deadline. The pending page says so explicitly, and so does the help panel.
- If the server can't be reached while polling, the page shows: "⚠ Lost contact with the
  server. If this is because of the new rules, they will be rolled back automatically at
  14:32:10."
- All other users see the banner. Apply is disabled for them ("An apply by alice is pending").

### 5.4 Outcomes

- **Confirmed:** toast, history entry `confirmed`, persistence status updated. The draft is
  cleared.
- **Rolled back:** a persistent notice with the reason (timer, manual, executor restart). The
  draft is preserved so the user can fix it. Audit event.
- **Failed:** an inline error with the executor's message translated into plain language
  ("The kernel rejected the change: chain RW-WEB is still referenced"), plus the raw error in a
  details disclosure. Nothing changed.

## 6. Interaction details

### 6.1 Reordering rules

- **Mouse and touch:** drag by the ⠿ handle (SortableJS, handle-only so text stays
  selectable). A drop zone line shows the target position. Rows can't be dropped into
  locked sections, and moving a rule between sections (for example from INPUT into RW-INPUT) is done with "Move into rulewarden's chain", not by dragging.
- **Keyboard:** focus a row, then press **Alt+↑ / Alt+↓** to move it one position, or
  **Alt+Home / Alt+End** to move it to the top or bottom. The row menu also has *Move up*,
  *Move down* and *Move to position…*.
- After each move, the server re-renders the affected section (htmx swap), focus returns to the
  moved row, and a polite live region announces "Rule 'https' moved to position 2 of 5".
- Every move is a draft change (`↕ moved`) and can be undone (Ctrl+Z on the chain view, or
  revert that item in the draft).

### 6.2 Focus management

- Opening a modal moves focus to its first interactive element. The danger modal focuses
  **Cancel**, never Apply. Focus is trapped inside, Esc closes, and focus returns to the
  trigger.
- After an htmx swap, focus goes to the swapped region's heading, or to the element marked
  `data-autofocus`.
- After form errors, focus goes to the error summary.
- A skip link ("Skip to content") is the first focusable element.

### 6.3 Live regions

- Countdown: an `aria-live="polite"` region announces at 60, 30, 15, 10 and 5 s remaining, not
  every second. A visually hidden `role="timer"` holds the exact value.
- Outcomes (confirmed / rolled back / failed) use `role="alert"`.
- Validation summaries use `role="alert"` on the first render only.

### 6.4 Confirm dialog pattern for destructive actions

Destructive actions are: delete rule, delete chain, discard draft, roll back, revert, reset
2FA, delete user, set a policy to DROP.

1. The button is styled as destructive (outline in the danger colour plus a ⛔ icon) and placed
   at the far left or bottom, away from primary actions.
2. The modal has a verb-specific title ("Delete rule 4 from INPUT?") and a consequence sentence
   ("This only changes your draft. Nothing is applied until you click Apply."). Draft-only
   deletions say this so users aren't scared off.
3. Buttons are labelled with the verb ("Delete rule"), never "OK". Cancel has initial focus.
4. Irreversible or account-level actions (reset 2FA, delete user) also need password re-entry.

### 6.5 Keyboard shortcuts

Press `?` to show the shortcut list. Shortcuts are disabled while typing in a field.

| Keys | Action |
|---|---|
| `g d` / `g r` / `g h` / `g a` | Go to Dashboard / Ruleset / History / Audit |
| `g x` | Go to Draft |
| `n` | New rule in the current chain |
| `e` / `Enter` | Edit the focused rule |
| `j` / `k` | Next / previous rule |
| `Alt+↑` / `Alt+↓` | Move the focused editable rule |
| `Del` | Delete the focused editable rule (opens the confirm) |
| `/` | Focus the filter box |
| `c` | Toggle counters |
| `Ctrl+Z` | Undo the last draft change on this chain |
| `Esc` | Close the panel or modal |

There is deliberately **no** shortcut for Apply or Confirm.

## 7. Visual language

### 7.1 Colour tokens

These are CSS custom properties on `:root` and `[data-theme=dark]`. The default follows
`prefers-color-scheme`, and the user can override it.

| Token | Light | Dark | Use / contrast note |
|---|---|---|---|
| `--bg` | `#ffffff` | `#111418` | page |
| `--surface` | `#f5f6f8` | `#1a1e24` | cards, panels |
| `--border` | `#d0d5dd` | `#353b45` | 3:1 against bg for UI component borders |
| `--text` | `#1a1d21` | `#e6e8eb` | ≥ 15:1 |
| `--text-muted` | `#4f5662` | `#a3aab5` | ≥ 7:1 light, ≥ 7:1 dark |
| `--accent` | `#1f5fbf` | `#7aa7f0` | links, primary buttons; ≥ 4.5:1 for text |
| `--ok` | `#17703a` | `#5cc98a` | ACCEPT, confirmed; with ✓ |
| `--warn` | `#8a5a00` | `#e3b341` | caution, drift; with ⚠ |
| `--danger` | `#b42318` | `#f97066` | DROP/REJECT, destructive, lockout; with ⛔ |
| `--pending` | `#6b3fa0` | `#b692f6` | apply pending; with ⏱ |
| `--readonly-bg` | `#eef0f3` | `#20252c` | locked tool-owned rows; with 🔒 |
| `--diff-add-bg` / `--diff-del-bg` | `#e6f4ea` / `#fdecea` | `#16331f` / `#3d1714` | diff rows; also prefixed `+` / `–` |

- All text/background pairs meet WCAG 2.1 AA (≥ 4.5:1 for body text, ≥ 3:1 for large text
  and UI components). They are checked in CI with an automated contrast test over the token
  table.
- Target verdicts are shown as **text pills** ("ACCEPT", "DROP"). Colour only reinforces them.
- Diff rows always carry `+`, `–`, `~` or `↕` glyphs and a visually hidden "added"/"removed"
  label.

### 7.2 Typography and density

- UI font: the system font stack (no web fonts, which keeps the CSP and offline use simple).
  Code: `ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`.
- Base size 15 px, line height 1.45. Rule tables use 14 px monospace for addresses and ports.
- Density toggle in Account: **comfortable** (default, 40 px rows) / **compact** (30 px rows),
  for people with long chains.
- Numbers (counters) are right-aligned in tabular figures, abbreviated (12.4k) with exact
  values in a tooltip.

### 7.3 Responsive breakpoints

| Width | Layout |
|---|---|
| ≥ 1280 px (laptop) | Left nav + chain list + chain view; the rule editor is a right panel |
| 768–1279 px (tablet) | Icon nav; the chain list becomes a select above the chain view; the editor is full screen; the diff stacks vertically |
| < 768 px | Read-mostly. Browsing, history, confirm and roll back work. Editing shows "Use a larger screen for editing" with an option to continue anyway |

Touch targets are ≥ 44×44 px at tablet widths. Drag handles are ≥ 44 px tall on touch.

## 8. Inline help

### 8.1 Strategy

- **Tooltip** (`?` button, opened on focus or click, never hover-only): one or two sentences,
  ≤ 200 characters, always with a "Learn more" link to the help panel.
- **Help panel** (a right drawer, `aria-labelledby`): 80–200 words, structured as *What it is
  → Why it matters here → What rulewarden does*. It ends with an example rule.
- The content lives in `web/help/*.md` (embedded) so it's reviewable in PRs and could later be
  translated. Each entry has an id used by `data-help="chain-policy"`.
- Tone: plain and direct, no jargon without a definition, never patronising. Experts can
  collapse panels globally. Tooltips stay.

### 8.2 Sample help texts

**What is a chain policy?** (`chain-policy`)
A built-in chain's policy is what happens to a packet that reaches the end of the chain
without matching any rule that makes a final decision. ACCEPT lets it through; DROP silently
discards it. A DROP policy on INPUT is the classic "deny by default" firewall, but it means
*you must have rules that allow SSH and established traffic*, or you will cut yourself off.
rulewarden runs lockout checks whenever you change a policy.

**Why are Docker's rules locked?** (`docker-locked`)
Docker creates and rewrites its own chains (DOCKER, DOCKER-FORWARD, …) and some rules in
built-in chains every time containers start, stop or the daemon restarts. You *can* edit them:
an admin can unlock Docker's rules in Settings → Protection. But your edits are temporary,
because Docker overwrites them, and a wrong edit can break networking for every container. So
they're locked until someone decides otherwise. For lasting control over container traffic,
add rules to FORWARD in rulewarden. They are evaluated via DOCKER-USER, before Docker's own
rules, and Docker leaves them alone.

**Why does rulewarden insert one jump rule at the top?** (`hook-rule`)
New rules go into rulewarden's own chains (named RW-…) by default. One rule at the top of each
built-in chain, such as `-j RW-INPUT`, sends packets through them first. Because no other tool
rebuilds these chains, your rules stay where you put them. It also gives you an emergency
off-switch: `iptables -D INPUT -j RW-INPUT` disables all of rulewarden's INPUT rules at once,
and the drift scan leaves it that way (it only moves hooks back, it doesn't re-insert a deleted
one; Repair now on the Drift page does). You can still edit any other chain directly.

**What is conntrack ESTABLISHED,RELATED?** (`ctstate`)
The kernel tracks connections. ESTABLISHED matches packets belonging to a connection that has
already been allowed; RELATED matches helper traffic such as ICMP errors about it. Accepting
these near the top lets replies flow back without separate rules for each direction, and is
required for most "deny by default" setups. Example:
`-A RW-INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT`

**DROP or REJECT?** (`drop-vs-reject`)
DROP discards silently: the sender waits for a timeout. REJECT sends back an error, so
legitimate clients fail fast. DROP gives scanners less information; REJECT is friendlier on
networks you trust. Neither is more "secure" for traffic you've decided not to accept.

**What does the rollback timer do?** (`rollback-timer`)
After you apply, rulewarden's backend waits for you to click Confirm. If you don't, because
the new rules cut you off or you closed the browser, it restores the previous rules at the
deadline by itself. Confirming proves that you can still reach rulewarden through the new
rules.

**Why can a rule here be overridden by another table?** (`native-nft`)
On nf_tables systems, other programs (VPN clients, firewalld, Docker's nftables mode) can
create their own nftables tables. A packet has to be accepted by *every* table's chain on the
same hook. If such a table drops it, an ACCEPT in rulewarden doesn't help. rulewarden shows
these tables read-only so you can see them.

**What does "Move into rulewarden's chain" do?** (`move-to-rw`)
Rules added by hand (`iptables -A INPUT …`) live directly in INPUT. You can edit them right
there. Moving one into rulewarden's chain (RW-INPUT) keeps it at the equivalent position, in a
single atomic apply, and puts it behind the one-command off-switch. Either way, every change is
versioned, diffable and revertible.

## 9. Content and microcopy rules

- Buttons are verbs: "Apply 3 changes", "Confirm — rules work", "Roll back now".
- Always say *when*: absolute times (14:32:10, the user's local time plus UTC in a tooltip)
  next to relative ones.
- Errors say what happened, why, and what to do next. Raw kernel or iptables errors go in a
  disclosure, never alone.
- Use generic placeholders in examples (RFC 5737 addresses, `eth0`, `alice`). The UI never
  shows secrets (TOTP secret only during enrolment, temporary passwords once).

## 10. UX decisions taken during design

1. **Per-user drafts** (one per user, based on a version). For 2–10 people this is simplest,
   and the "draft is out of date" flow handles concurrent work. A shared team draft can be
   revisited after v1.
2. **The confirmation phrase is `apply and risk lockout`.** Typing the hostname was rejected: it
   is fragile and would leak the hostname into screenshots.
3. **Below 768 px, the UI is read-only for editing.** Browsing, history, the audit log and the
   pending-apply **Confirm** and **Roll back** actions stay available, so you can confirm from a
   phone. Rule editing, drag-and-drop and wizards show "Use a tablet or larger screen to edit
   rules".
