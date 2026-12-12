# Remaining Phase 3 scope: design

Status: draft for maintainer approval (2026-12-12).

## 1. Intent

The scope doc ([scope-and-test-plan.md](../../scope-and-test-plan.md) §1) lists three Phase 3
features that were never built, and a fourth item, "health and readiness checks", that is only
half there. The maintainer wants all of them built before `v1.0.0` is tagged, so that v1 ships
the whole agreed scope rather than a list of exceptions.

| # | Feature | Scope row | Spec text it implements |
|---|---|---|---|
| 1 | "Tool overwrote your edit" detection with re-apply | Drift | architecture §5.3 table row; ui-ux-spec §3.8; ADR-0005 "Runtime-only" |
| 2 | Move unowned rules into rulewarden's chain | Drift | architecture §3 (unowned row); ui-ux-spec §3.4 item 3 and the role table; test plan §2.2 scenario 8 (second half) |
| 3 | Native nft table change notices | Coexistence (full) | architecture §5.3 table row "Native nft table changed → Info only"; ui-ux-spec §3.8 "native nft" group |
| 4 | Readiness check | Hardening | "health and readiness checks" |

## 2. Goals, non-goals, anti-goals

**Goals**

- Each feature behaves as the existing spec text describes, except where §4 records a
  maintainer decision that changes it (Dismiss).
- Every invariant in `CLAUDE.md` still holds. Re-apply and Move both go through the normal
  draft → diff → apply → confirm flow, with the rollback timer, freshness check, owner
  acknowledgement and lockout analysis that flow already has.
- The spec documents say "built" instead of "not yet implemented", and the CHANGELOG lists the
  features.

**Non-goals**

- No new executor operations. All four features live in web (and in `internal/drift` or a
  sibling package). The one executor change is additive: the snapshot gains stateless nft text
  (§6.3).
- No editing of native nft tables (still out of v1 scope).
- No bulk "move all unowned rules" action. One rule per action, from the row menu.
- No change to `/healthz` or the container `HEALTHCHECK`.

**Anti-goals (would make this a failure even if it works)**

- A notice that cannot be made to go away, so the drift banner is always on and gets ignored.
- nft notices that fire on every scan because a counter ticked.
- Re-apply or Move bypassing the timer, the owner gates or the lockout check.
- Overwrite events blocking applies, being adopted or discarded by the managed-drift actions,
  or being auto-cleared by the managed-drift sync.

## 3. Constraints

- All CLAUDE.md invariants, in particular: tool-owned edits are runtime-only and never
  persisted; the executor independently enforces `RULEWARDEN_FOREIGN_EDITS` and owner
  acknowledgements; kernel tests run only in a network namespace; RFC 5737 addresses and
  `alice`/`bob` in fixtures.
- SQLite migrations are forward-only files in `internal/store/migrations/` (next is `0003_`).
  SQLite cannot alter a CHECK constraint; `0002_drift_cleared.sql` shows the table-rebuild
  pattern if one is needed.
- Drift scans run every 30 s (configurable) and are skipped while an apply is pending. Work
  added to a scan must stay cheap.
- Every new route is covered by the generated route × role matrix tests
  (`TestRolesDeniedBelowMinimum`, `TestRolesServedAtOrAboveMinimum`) and by CSRF on POST.
- Coverage gates (≥ 80%) on `internal/rules`, `internal/diff`, `internal/lockout`, the executor
  apply path and `internal/executor` must still pass.

## 4. Decisions made with the maintainer

1. **Overwrite notices end with Re-apply or Dismiss.** The spec only offered Re-apply. Because
   Docker rebuilds its chains often, a debugging edit nobody wants back would keep the banner up
   forever. Dismiss is audited. A newer confirmed edit to the same chain also replaces the old
   notice (§5.1, "superseded").
2. **Overwrite detection records the edit at confirm time** (approach A below), in a new
   `tool_edits` table, rather than deriving it from version history on every scan.
3. **Moved rules go to the end of `RW-<chain>`; `-j RETURN` rules are refused.** (Proposed by
   Claude, not objected to.)
4. **nft changes are shown on the Drift page only**, with no banner, as the spec says.
5. **`/readyz` is new; `/healthz` is unchanged**, so the web container is not restarted just
   because the executor is down.
6. All four features ship in **one PR**, one commit group per feature, because they share the
   Drift page, architecture §5.3, the UI spec and the CHANGELOG.

## 5. Approaches considered for overwrite detection

| | A. Record at confirm (chosen) | B. Derive on every scan |
|---|---|---|
| How | When a version that changed tool-owned rules is confirmed, store exactly what it changed per chain. Each scan checks the open records against live. | Each scan finds the newest version that touched each tool-owned chain and diffs it against its parent. |
| Scan cost | One lookup per open record | A version-history walk and two diffs per chain per scan |
| Dismiss | A status on the record | Still needs storage, so no saving |
| History pruning | Unaffected | Would break if versions were ever pruned (none are today) |

The other three features had one sensible way each.

## 6. Design

### 6.1 Tool overwrote your edit

**What counts as a tool edit.** For every chain in an apply's `ChangeSet`, *before* is that
chain **as it was live when the apply passed its freshness check** (the draft's base for that
chain, which the freshness check guarantees is still live), and *after* is the chain in the
apply's observed snapshot. The parent version's snapshot is **not** used: Docker changes its
chains between versions, and that churn must not be counted as the user's edit. Web keeps
*before* with the pending apply, and records the rows when the version becomes `confirmed`, on
**every** path that confirms a version (the confirm button, the outcome reconcile, and any
other). Versions with no tool-owned change (adopt, bootstrap, most applies) record nothing.

From *before* and *after*, the **tool-owned part** of the change is the rules owned by a tool
(as `internal/owners` classifies them), split by owner exactly as `internal/drift` splits
chains. Detection uses:

- `added`: canonical rule texts in *after* but not *before* (multiset difference);
- `removed`: canonical rule texts in *before* but not *after*.

A chain whose tool-owned part did not change records nothing. Unowned or rulewarden-owned rules
in the same version are not tool edits (managed drift already covers them).

**Storage.** Migration `0003_tool_edits.sql` adds:

```
tool_edits(
  id INTEGER PRIMARY KEY,
  version_id INTEGER NOT NULL REFERENCES versions(id),
  owner TEXT NOT NULL,            -- "docker", "ufw", ...
  tbl TEXT NOT NULL, chain TEXT NOT NULL,
  before_text TEXT NOT NULL,      -- the whole chain before, one canonical rule per line
  after_text TEXT NOT NULL,       -- the whole chain after the edit
  status TEXT NOT NULL CHECK (status IN ('watching','overwritten','dismissed','superseded')),
  drift_event_id INTEGER REFERENCES drift_events(id),
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL)
```

`added`/`removed` are derived from the tool-owned part of `before_text`/`after_text` when
needed. Whole chains are stored because Re-apply's three-way merge works on whole chains.
One row per (owner, table, chain); a chain whose tool-owned part did not change records nothing.

**Granularity and timing.** A notice is per row (one owner's edit to one chain) and its diff
lists exactly which of the user's rules are missing or back. Detection looks only at the
user's own added and removed rules, never at the tool's other churn, so Docker adding or
removing its own rules for a starting container does not raise a notice. There is no grace
period: if the tool removed the user's rule, that is the event being reported.

**Supersede.** Recording a new edit for the same (owner, table, chain) sets every older
`watching` or `overwritten` row for that key to `superseded` and resolves its open drift event
(see below). This covers re-applies, history reverts and later edits that deliberately undo the
first one: all of them touch the chain and therefore record a newer row.

**Detection (each drift scan, after the existing managed/hook work).** For every `watching` or
`overwritten` row, take the live tool-owned rules of (table, chain) for that owner:

- **Overwritten** when at least one `added` rule is missing live, or at least one `removed`
  rule is present live again (multiset counts).
- If the chain no longer exists live, it is overwritten, and the notice says the chain is gone;
  Re-apply is not offered until it exists again.
- `watching` → `overwritten`: open a drift event with scope `overwrite:<table>/<chain>` and
  class `overwrite`, audited as `drift.detected` with `class: "overwrite"`, the owner and
  `since: v<version>`.
- `overwritten` → edit fully live again (someone redid it by hand): back to `watching`, event
  resolved `cleared` (`drift.cleared`).

**Separation from managed drift.** Overwrite events are drift events, so the existing banner
(which counts open events only) counts them automatically and the existing resolve/audit code
is reused. They must be excluded from every consumer of actionable drift: the managed-drift
sync in `syncDrift`, Adopt and its fingerprint (`h_drift.go:258`, `:311`), Discard
(`h_drift.go:395`, `:400`), hook repair's drift lookup (`hookrepair.go:181`) and the apply
gate. Use a new `drift.Class` (`ClassOverwrite`) that `Item.Actionable()` reports as
non-actionable. **Restricting `syncDrift`'s resolve loop to `managed:` and `hook:` scopes is
mandatory:** that loop builds its "still open" set from actionable items only, so without the
restriction it would resolve every open `overwrite:` event as `cleared` or `discarded` on the
next scan. Overwrite events are opened and resolved only by the overwrite detection.

**Drift page.** A new group "Tool overwrote your edit", between Hooks and Tool-owned, one item
per overwritten row: "Docker overwrote your change from v43 in nat/DOCKER", first seen, the
diff of what is missing or back, and two buttons (operator and admin):

- **Re-apply my change** → `POST /drift/overwrite/{id}/reapply`. Builds the whole chain with
  `diff.MergeRollback(ours=after_text, base=before_text, theirs=live chain)`, i.e. the user's
  edit replayed onto the chain as it is now, keeping everything the tool (and anyone else)
  changed since. The result is an ordinary whole-chain `ChainChange`, so the draft model, the
  freshness check and the apply path are unchanged. Merge conflicts refuse with a message
  listing them and nothing is drafted. If the user's draft already touches that chain, the
  action refuses ("finish or discard your draft's changes to nat/DOCKER first"); otherwise the
  chain is added to their draft. The user lands on the draft page and applies normally: the owner
  must be unlocked, the owner tick and `RULEWARDEN_FOREIGN_EDITS=allow` apply as always. If the
  owner is locked, the button is replaced by "Unlock Docker to re-apply" (admins get the link to
  Settings → Protection).
- **Dismiss** → `POST /drift/overwrite/{id}/dismiss`. Sets the row `dismissed`, resolves the
  event as `ignored` (an existing resolution value, so the CHECK constraint does not change),
  audited as a new type `drift.dismissed` with the version and chain. Dismissed is final: the
  row is not watched again, even if the edit later becomes live again. (Add the type wherever
  audit types are enumerated; check for any list or CHECK that must include it.)

**Banner.** Unchanged code; it already counts every open event, so an overwrite notice raises
it as the UI spec says.

### 6.2 Move into rulewarden's chain

**Where.** The row menu of an **unowned** rule in a **built-in** chain of `filter`, `nat`,
`mangle` or `raw` (ui-ux-spec §3.4 item 3). Not offered for tool-owned rules (even unlocked),
rulewarden's hook rule, rules in user chains, or rules already in `RW-*` chains. Operator and
admin.

**What it does.** A new draft operation `MoveIntoManaged(base, cs, table, builtin, idx)` in
`internal/web/draftops.go`:

1. Calls the existing `ensureManaged` (`internal/web/wizards.go:367`) so `RW-<builtin>` and its
   hook exist in the draft (on Docker hosts the FORWARD hook lives in `DOCKER-USER`).
2. Deletes the rule at that index from the built-in chain and appends the identical rule to
   the **end** of `RW-<builtin>`. A rule the parser keeps unmodelled (an unknown match or
   target, kept as its raw text) is moved as that raw text, unchanged. Duplicates are not a
   problem: the operation works on the index the user picked, like the existing row actions.

**Refused**, with the reason shown in the menu as a disabled item and on POST:

- `-j RETURN`: in a built-in chain RETURN applies the policy; inside `RW-*` it returns to the
  built-in chain and evaluation continues.
- `-g <chain>` (goto): for the same reason, return from the goto target lands somewhere else.

**Warning.** The confirmation step says: "rulewarden's rules are checked before the rest of
INPUT, so this rule will now be evaluated earlier. Review the order before you apply." Lockout
and Docker impact analysis run on apply as for any draft.

**Route.** `POST /ruleset/{table}/{chain}/rules/{n}/move-managed` (or the nearest match to the
existing rule-action routes), CSRF-protected, with the draft's freshness rules.

**Kernel test.** Test plan §2.2 scenario 8, second half: in the netns, move an unowned rule from
`INPUT` (with a `-m recent` rule left in INPUT) into `RW-INPUT` → atomic; the `-m recent` rule
survives byte-for-byte; letting the timer expire restores the rule to its original position.

### 6.3 Native nft table change notices

**Baseline.** Migration `0004_native_tables.sql` adds:

```
native_tables(family TEXT, name TEXT, fingerprint TEXT, text TEXT,
              first_seen TEXT, last_changed TEXT, PRIMARY KEY (family, name))
native_changes(id INTEGER PRIMARY KEY, detected_at TEXT, family TEXT, name TEXT,
               kind TEXT CHECK (kind IN ('added','removed','changed')), diff_text TEXT)
```

**Normalisation.** The fingerprint is a SHA-256 of the table's `nft --stateless list table`
output (counters, quotas and similar stateful values omitted), so traffic never raises a
change. The executor's `Snapshot` (`internal/executor/engine.go`, nft backend only) adds a new
JSON field, for example `native_stateless`, next to `NativeText`, which the read-only viewer
keeps using. The field is additive and optional: web and executor ship in the same release, but
a web that receives no stateless text records nothing rather than failing.

**Each scan.** Compare the snapshot's native tables with `native_tables`:

- new table → `added`; gone → `removed`; fingerprint differs → `changed` with a unified line
  diff of the stateless text; update `native_tables`.
- **First run** (empty `native_tables`): record the baseline silently, no changes.
- If the executor did not return native tables at all (legacy backend, or the listing
  failed), record nothing and remove nothing. A table listed without stateless text (its own
  `nft list table` failed) is skipped: neither changed nor removed.
- Keep the newest 200 `native_changes` rows; prune older ones on insert.

**Display.** The Drift page's "Native nftables" group lists recent changes (newest first, with
the diff collapsed) under the existing note that these tables are read-only and filter
independently. The dashboard's coexistence card says "changed 3 min ago" when the newest change
is under 24 h old. No banner, no actions.

**Audit.** Table `added` and `removed` are audited (`nft.table_added`, `nft.table_removed`,
actor `drift-scan`), since a new table that drops or accepts traffic is security-relevant.
Content changes are not audited: a VPN client reconnecting rewrites its table and would flood
the log. (Claude's call; easy to flip.)

### 6.4 Readiness

- `GET /readyz`, public like `/healthz`, excluded from access logging like `/healthz`.
- 200 `ready` when the database answers and the executor's `Status` call succeeds within 3 s.
- 503 with `database unavailable` or `executor unreachable`, and nothing more specific.
- A pending apply or a read-only executor is still ready.
- Runbook: a short note in the monitoring part on using `/readyz` for an external monitor or a
  reverse-proxy health check, and why the container healthcheck stays on `/healthz`.

## 7. Documentation changes

- `docs/architecture.md` §5.3: replace "Not yet implemented …" with descriptions of overwrite
  detection (including Dismiss and supersede) and nft change notices; §3 unowned row: say how
  Move works and what it refuses.
- `docs/ui/ui-ux-spec.md` §3.8: add Dismiss to overwrite items; describe the nft group.
  §3.4: note the RETURN/goto refusal and the warning.
- `docs/adr/0005-coexistence.md`: note the Dismiss addition under "Runtime-only".
- `docs/operations-runbook.md`: `/readyz`.
- `docs/scope-and-test-plan.md` §2.2 scenario 8: no change needed (now implemented).
- `CHANGELOG.md` `[Unreleased]` → `Added`.

## 8. Tests

- `internal/drift` (or a new `internal/tooledits` package): extracting tool edits from a
  before/after pair split by owner; overwrite detection for missing-added, back-removed, chain
  gone, and edit live again; multiset counts with duplicate rules.
- Store: migration up from 0002 with data; `tool_edits` supersede; `native_changes` pruning.
- Web, with the fake executor: confirm creates rows only for tool-owned changes; scan opens one
  `overwrite:` event and raises the banner; the event is not resolved by the managed sync, not in
  Adopt's fingerprint and not in the apply gate; Re-apply builds the merged draft and refuses on
  conflict and on a locked owner; Dismiss resolves as `ignored` and audits `drift.dismissed`;
  a newer edit supersedes; Move builds the right draft, refuses RETURN, goto, tool-owned and
  hook rules; nft first-run baseline, added/removed/changed, counter-only change ignored,
  missing listing records nothing; `/readyz` 200 and both 503 cases.
- Route × role matrix: the new POST routes are operator-minimum; `/readyz` is public.
- Kernel integration (netns): scenario 8 second half (§6.2).
- No new E2E spec is required.

## 9. Left to the builder

- Package placement for tool-edit extraction and nft comparison.
- Exact route paths, template markup and copy beyond the strings quoted above.
- Whether the executor sends stateless nft text instead of or alongside the current text.
- How the Move confirmation is presented (inline confirm step or a dialog), keeping it keyboard
  accessible like the other row actions.
