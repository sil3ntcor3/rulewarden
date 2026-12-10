# Coexistence (Phase 3, item 5): design

## Intent

On a real host, rulewarden shares netfilter with Docker, ufw, firewalld, VPN clients and other
tools. The MVP already labels and locks their rules. This item makes coexistence hold up over
time and explain itself:

- **Hooks stay first without a person watching.** Docker re-inserts its own jumps when the
  daemon or a container restarts. When that pushes rulewarden's jump down (or removes it),
  traffic can bypass every RW rule until someone notices. ADR-0005 §5 decided this is repaired
  automatically. A hook that was deleted from every chain is the exception: it may be the
  runbook's emergency unhook, so it waits for an operator's **Repair now** (§2).
- **Conflicts are visible before they bite.** An active ufw or firewalld rewrites rules behind
  rulewarden's back; Docker on its nftables backend moves rules out of iptables; native nft
  tables drop traffic that iptables accepts. The UI says so where the operator will see it.

Scope row (`docs/scope-and-test-plan.md`): "Coexistence (full): Native nft table viewer, ufw and
firewalld banners, Docker info panel, Docker-on-nftables detection", plus hook auto-repair from
the Drift row (ADR-0005 §5 and ADR-0004's open Docker 29 question).

## What already exists (not rebuilt)

- Owner classification (`internal/owners`): Docker, ufw, firewalld, prefix-based tools, native nft
  tables (`ParseNftTables`). Extra prefixes come from the executor's
  `RULEWARDEN_EXTRA_TOOL_PREFIXES` and reach web through `Status.ExtraPrefixes`.
- Lock and unlock per owner (Settings → Protection, step-up, audited), the host gate
  `RULEWARDEN_FOREIGN_EDITS`, per-apply owner acknowledgements enforced by the executor.
- `/coexistence`: iptables backend, tools present with lock state, native tables, Docker bridges
  and published ports. `/ruleset/nft`: raw `nft list table` text per native table. Native-table
  warnings on the dashboard and the draft's lockout section.
- Drift: `drift.ClassHook` items when a hook disappears, appears or moves; resolved by adopt or
  discard. `audit.HookRepaired` (`hook.repaired`) is defined but never emitted.
- Executor `applyNoTimer`: the start-up restore already changes the kernel without a timer
  because it only re-establishes confirmed state (ADR-0004).
- The FORWARD hook goes into `DOCKER-USER` when it exists, otherwise into FORWARD.

## Goals

1. Hook auto-repair: a misplaced or missing rulewarden hook returns to the top of its parent
   chain automatically, through a new executor operation, audited, with backoff.
2. Answer ADR-0004's open question (does Docker 29 keep `DOCKER-USER` and our hook across a
   daemon restart) with a CI job on a disposable runner, and fall back if it doesn't.
3. ufw and firewalld status with the banners ADR-0005 §6 describes, and an apply gate while one
   of them is active until an admin acknowledges it.
4. The Coexistence page becomes the explanation page ui-ux-spec §3.9 describes: per-component
   cards with status, what rulewarden does, and why; Docker card with lock/unlock for admins;
   Docker-on-nftables detection; native tables summarised (base chains, hooks, priorities,
   policies) with the raw view one click away; other known tools with their prefixes.

## Non-goals

- The other drift leftovers: "a tool overwrote your edit" with re-apply, moving unowned rules
  into RW chains, native nft change detection, the boot-file hash check. They are the next item.
- Editing native nftables, ip6tables, firewalld zones, or anything in Docker's nft tables.
- Detecting "ufw installed but disabled". It needs `/etc/ufw` mounted into the executor, and a
  bind mount of a missing path makes Docker create it on the host. ufw is reported only as
  active (its chains exist) or not seen. *(My call; ADR-0005's "installed but inactive" row is
  amended.)*
- Editing the tool prefix list in the UI. Prefixes stay host configuration
  (`RULEWARDEN_EXTRA_TOOL_PREFIXES`), so the executor's classification can't be changed from web;
  the Coexistence page lists them read-only with how to change them. *(My call; ui-ux-spec §3.9's
  "Admins can extend the prefix list in Settings" is amended.)*

## Anti-goals

- A repair that touches anything but rulewarden's own jump rule. It must never replace, flush or
  reorder a Docker or ufw rule, even as a side effect of rewriting a chain.
- A repair loop fighting Docker: endless repairs every scan, flooding the audit log.
- Banners that cry wolf: a red banner must mean a real, current conflict.

## Approaches considered (hook repair)

1. **New executor operation, triggered by web's drift scan. Chosen.** Web's drift scan (every
   10–600 s, default 30) asks the executor to repair; the executor reads live and its own
   last-confirmed state, computes the repair itself and refuses anything beyond moving
   rulewarden's jumps. The executor stays the independent guard, as it is for tool-owned edits.
2. Executor runs its own repair loop. Repairs continue while web is down, but the schedule and
   the on/off setting live in web's database, so both and a second drift scanner would be
   duplicated in the executor.
3. Web builds the change and sends it as a special apply. Least new code, but the executor would
   trust a web-built payload, weakening the privilege split.

## Design

### 1. Hook repair (executor)

**Operation** `OpRepairHooks = "repair-hooks"`. Request: `actor` ("drift-scan"), `hooks` (the
list of `table/parent→RW-chain` the caller wants repaired; the executor repairs only hooks that
are both requested and found broken by its own check). Response: an `Outcome` with
`Result: "hooks-repaired"` (or `"failed"`), the repaired hooks in a new `Repaired []string`
field, and `Notes` for hooks it declined and why.

**What counts as repairable.** Taken from the executor's `last-confirmed.rules`, never from
the request:

- A hook is a rule in a non-RW chain that jumps (`-j`) to an `RW-*` chain (existing
  `isHookRule`). Only hooks that were **at position 1** of their parent in the confirmed state
  are repaired. A hook the user deliberately placed lower is left to manual drift handling.
- Live is broken if that hook is missing from its parent, or present but not at position 1.
  Duplicates of our own hook in the parent are removed by the same repair.
- The RW target chain must exist live. If it is missing, it's not a repair (managed drift or
  the start-up restore handle it); the hook is declined with a note.
- **Effective parent.** The FORWARD hook's confirmed parent is `DOCKER-USER` on Docker hosts.
  The effective parent is `DOCKER-USER` when it exists live, otherwise FORWARD (the ADR-0004
  boot fallback, which also covers Docker on its nftables backend). For every other hook the
  effective parent is the confirmed parent, which must exist live or the hook is declined.
- **Stray copies.** A copy of the same hook in the *other* FORWARD parent (FORWARD when the
  effective parent is `DOCKER-USER`, or the reverse) is removed by the same repair, so
  RW-FORWARD is never reached twice. This is the reboot case: the boot file puts the hook at
  the top of FORWARD, Docker then creates `DOCKER-USER` and inserts its jumps above ours, and the
  repair moves our hook into `DOCKER-USER` in one transaction. *(Builder check; my call.)*
- **Drift equivalence.** The drift comparison treats the FORWARD hook at position 1 of FORWARD
  while `DOCKER-USER` doesn't exist live as matching a confirmed hook in `DOCKER-USER`, so the
  fallback isn't permanent drift. The confirmed state is not rewritten. *(Builder check; my
  call.)*

**Refusals.** `apply_pending` while an apply awaits confirmation; `read_only` in read-only mode;
`bad_request` for an empty or malformed hook list. `RULEWARDEN_FOREIGN_EDITS=deny` does **not**
block repair: our hook inside `DOCKER-USER` is rulewarden's rule (`RequiredAcks` already treats
it so).

**Payload.** One `iptables-restore --noflush` transaction per table containing only `-D` lines
for each live copy of our hook (in the effective parent and, for FORWARD, the other parent) and
one `-I <effective parent> 1 <hook spec>` line, rendered from the typed
model (no string-built commands from input). No chain is declared or replaced, so a concurrent
Docker change to the same chain is never overwritten; if Docker removed the rule in between,
`-D` fails, the whole transaction fails, and the next scan retries. `--test` runs first, as for
every apply.

**Journal and timer.** The executor writes a journal record of the repair (hooks, pre-state
text of the touched parents) before touching the kernel and deletes it after verification;
start-up with a leftover repair record logs it and records a `failed` outcome with "interrupted"
(no rollback: the repair only re-established confirmed state). No rollback timer, on the same
grounds as the start-up restore. **This is an exception to CLAUDE.md invariant 3; ADR-0005 and
the invariant text are amended to name both exceptions (start-up restore, hook repair).**

**Verification.** After the transaction, a fresh snapshot must show each repaired hook at
position 1 exactly once, and every other rule in the touched parents unchanged relative to each
other. Failure → `Result: "failed"`, `Reason` says what differed; nothing is retried in the same
request.

**Persistence.** Unchanged: the repair returns live to confirmed state, so the boot file and
`last-confirmed.rules` stay as they are.

### 2. Hook repair (web)

- **Setting** `drift.hook_repair` (bool, default on), in Settings next to the drift interval.
  Admin only, step-up, audited as `settings.changed`.
- **Trigger.** At the end of each drift scan, if the setting is on, no apply is pending and the
  scan found `ClassHook` items, web sends `repair-hooks` for those hooks, then rescans once.
  Repaired hooks are audited as `hook.repaired` (actor "drift-scan", details: table, parent,
  hook target, what was wrong: "missing" or "moved below N rules", the rule that had been in
  front if any). A hook the executor declined stays a normal drift item with the executor's note.
  *Amended after review (2026-12-10, Ruling 10; this changes the approved "missing → repair"
  behaviour and was confirmed by the maintainer the same day):* the scan sends only hooks that
  still have a live copy somewhere (moved, duplicated, or a stray copy in the other FORWARD
  parent). A hook
  missing from every chain is not re-inserted automatically, because the runbook's emergency
  unhook deletes it on purpose; it stays a hook drift item with a note saying so and a
  **Repair now** button. Repair now and the executor op still re-insert a missing hook.
- **Backoff.** Per hook: 3 repairs within 10 minutes stop automatic repair of that hook. Its drift
  item then reads "rulewarden repaired this hook 3 times in 10 minutes; something keeps moving
  it (often Docker restarting containers). Repair is paused for this hook." with a **Repair now**
  button (operator+, normal drift permissions) that clears the backoff and repairs once. The
  backoff also clears when a person adopts or discards that drift item, when the setting is
  toggled, and on web restart. State is in memory.
- **Drift page.** Repaired hooks don't appear as open drift. A "Recent hook repairs" line on the
  drift page shows the last repair (time, hook) with a link to the audit log filtered to
  `hook.repaired`.

### 3. Docker restart behaviour (CI)

The repair itself (move the hook down, remove it, reboot-style stray copy in FORWARD, missing
`DOCKER-USER`) is tested in the existing network-namespace integration job with fixture chains
named like Docker's; that job blocks merges as today.

Separately, a **non-blocking** workflow (`workflow_dispatch` plus a weekly schedule, not on
every PR) on GitHub's hosted runner (disposable VM, never the dev host) answers the Docker
question *(Builder check; my call: it reports, it doesn't gate)*: install a pinned Docker Engine
29 release, create `RW-FORWARD` with a marker rule and hook
it at position 1 of `DOCKER-USER`, start a container with a published port, then
`systemctl restart docker` and restart the container. It writes to the job summary whether
`DOCKER-USER` still exists, whether our hook is still in it, and its position, and then runs the
executor's repair path against real Docker chains and asserts the hook ends at position 1.

If Docker 29 only moves our hook down, repair puts it back first on the next scan. If it
deletes the hook (or `DOCKER-USER` with the hook in it), the hook is gone from every chain, so
the scan lists it with **Repair now** instead of re-inserting it (§2); while `DOCKER-USER` is
absent, Repair now puts the hook at FORWARD position 1 (the fallback from ADR-0004). The
finding is recorded in ADR-0004 either way.

### 4. ufw and firewalld

| State | Detected by | UI |
|---|---|---|
| ufw active | `ufw-*` / `ufw6-*` chains exist (existing classifier) | Red banner on every page |
| firewalld active | native table `inet firewalld`, or firewalld's fixed iptables chains (`*_direct`, `*_ZONES`, `*_ZONES_SOURCE`) | Red banner on every page |
| neither | | Coexistence card says "not seen" with the detection rule |

The banner and the apply gate use the narrower firewalld test above, because the classifier's
`IN_*` / `FWD_*` patterns also match user chains such as `IN_SSH`. The classifier keeps its
broader patterns for locking (a wrongly locked chain is an inconvenience; a wrongly blocked apply
is a false alarm). *(Builder check; my call.)*

Banner text (ADR-0005 §6): "ufw is managing this firewall. Running `ufw reload`, `ufw enable`
or `ufw disable` rewrites its chains and can conflict with rulewarden. Pick one tool for INPUT
rules." firewalld: "firewalld is managing this firewall. A firewalld reload can reset policies
and flush iptables rules on some versions. Pick one tool."

**Apply gate.** While ufw or firewalld is active and not acknowledged, apply (and revert, wizard
and template applies, which share the apply path) is refused in web with the banner text and a
link to the acknowledgement. **Acknowledgement:** Coexistence page, admin, step-up, audited as
`settings.changed` (setting `coexistence.ack`, a map tool → acknowledged-at). After
acknowledgement the banner turns amber and stays ("ufw is active alongside rulewarden;
acknowledged by alice on …") and applies proceed. The acknowledgement is dropped when the tool
has not been detected in 3 consecutive drift scans, so a later re-enable asks again but a
`ufw reload` (which deletes and recreates its chains) doesn't. *(Builder check; my call.)* This is a web-side gate (it protects the
operator, not the kernel); the executor does not enforce it.

### 5. Coexistence page

Cards per ui-ux-spec §3.9, each with status, what rulewarden does, and why:

- **iptables:** backend, version, read-only reason, `RULEWARDEN_FOREIGN_EDITS`.
- **Docker:** absent / iptables backend / nftables backend.
  - iptables backend: 🔒/🔓 state with [Unlock…] / [Lock] for admins (same form and step-up as
    Settings → Protection), the §3.9 explanation text, bridges and published ports (existing),
    and where the FORWARD hook is (DOCKER-USER or FORWARD).
  - **nftables backend:** detected when no `DOCKER*` iptables chain exists and a native table
    whose owner guess is "docker" does. Text: Docker's rules live in a native nftables table,
    are evaluated separately, and can't be edited in v1; rulewarden's FORWARD hook is in FORWARD.
- **ufw**, **firewalld:** active (with acknowledgement state and action) or not seen.
- **Native nftables tables:** per table, its base chains with hook, priority and policy, parsed
  from the `nft list table` text the snapshot already carries; a table with a `drop` policy on
  `input` or `forward` is flagged. [View rules] links to the existing raw view.
- **Other tools:** owners present with lock state, and the full prefix list (defaults plus the
  executor's extra prefixes) with the env var that extends it.

### 6. Verification on the dev host (maintainer's decision)

Repair is verified live **only with an INPUT hook**, never `DOCKER-USER` (the dev host's Docker
chains stay untouched). Procedure, following CLAUDE.md's host-safety rules:

1. Read-only first: save the current ruleset and confirm no rulewarden hook exists in FORWARD
   or `DOCKER-USER`.
2. When the maintainer is ready: fresh baseline (`iptables-save > ~/fw-baseline-<ts>.rules`) and
   the 5-minute dead-man switch.
3. Through the UI, give `RW-INPUT` a hook at INPUT position 1 (with no rules in `RW-INPUT`, or a
   harmless LOG rule) and confirm the apply.
4. Insert one harmless rule above the hook by hand (for example an ACCEPT for 192.0.2.1 from
   TEST-NET-1), so the hook is no longer first; wait one scan; check the hook is back at
   position 1, the hand-inserted rule is still there, and `hook.repaired` is in the audit log.
5. Confirm SSH still works, cancel the dead-man switch, remove the test hook and rule through
   the normal flows, and diff the live ruleset against the baseline for the maintainer.

Until that session the stack runs with `drift.hook_repair` as deployed, which is harmless there
because the dev host has no rulewarden hooks.

### 7. Docs

ADR-0005 (status Accepted, §5 hook repair as built, invariant exception, §6 ufw-installed row,
prefix list), ADR-0004 (Docker 29 finding), CLAUDE.md invariant 3, architecture.md, ui-ux-spec
§3.9 and §3.13 (drift page repair line), threat model (repair op: what a compromised web can make
the executor do), runbook (what a paused hook repair means and how to find what moves it),
README, CHANGELOG.

## Constraints

- Executor invariants: fixed argv, payloads rendered from the typed model, only rulewarden's jump
  rules in a repair payload, journal before kernel.
- RFC 5737 addresses, example.com, alice/bob in tests and docs; no host-specific values.
- Kernel-level tests only in a network namespace; Docker restart only on a CI runner.
- Coverage gate unchanged (≥80 % for rules, diff, lockout, drift, persist, syslog); the executor
  repair path joins the executor apply-path coverage.

## Left to the builder

- Names of new types and helpers, the exact journal record shape, test layout.
- How the nft text is parsed (line-based on `chain … { type … hook … priority …; policy …; }`),
  as long as unknown lines are ignored.
- Exact card layout and copy beyond the texts fixed above.
