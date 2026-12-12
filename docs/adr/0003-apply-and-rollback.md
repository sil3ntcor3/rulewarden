# ADR-0003: Apply and rollback mechanism

- **Status:** Proposed (Checkpoint 2)
- **Date:** 2026-12-04
- **Revision:** 2026-12-04, after Checkpoint 2 review. **Every chain is editable** (ADR-0005),
  not only rulewarden's own. The apply unit changed from "managed state" to "the chains the
  draft touched".

## Context

Requirements:

- Atomic apply with `iptables-restore`. Never a series of individual `iptables` commands.
- Validate before apply.
- A rollback timer owned by the backend, which restores the previous ruleset even if the browser
  or the network disappears.
- **Any chain can be edited**: rulewarden's own, built-in chains, hand-made user chains, and
  (once unlocked) chains owned by Docker, ufw and other tools.
- Docker containers must keep working after any apply. The live ruleset is shared with Docker,
  which adds and removes rules at any moment (a container starts, a network is created), and
  possibly with ufw, fail2ban and others.

Verified behaviour of iptables 1.8.11 on the nf_tables backend, tested in a throwaway network
namespace on 2026-12-04:

| Behaviour | Result |
|---|---|
| `iptables-restore --noflush` with `:RW-X - [0:0]` for an existing user chain | **Flushes and refills** that chain within the same transaction |
| `--noflush` with `:INPUT DROP [0:0]` | Sets the policy and **keeps** the built-in chain's rules |
| `--noflush` with `-F INPUT` followed by `-A INPUT …` lines | Replaces the built-in chain's contents **atomically**. If the same transaction fails later, the chain is left untouched. |
| `--noflush` replacing a Docker-style chain (`:DOCKER`) and `INPUT` in one file | Both replaced in one transaction; untouched chains (`FORWARD`, `DOCKER-FORWARD`) unchanged |
| `-D`, `-I <n>` and `-X` lines inside a restore file | Supported |
| Restore with an invalid rule (port 99999) | Whole transaction rejected. **Nothing changes** (atomic). |
| `--test` with a jump to a non-existent chain | **Passes** (rc 0). The real apply then fails atomically. |
| `--test` with `-X` of a chain whose last reference is removed in the same file | **Passes**. The real apply fails with `EBUSY` (atomic). |
| `-X` of that chain in a *second* transaction | Succeeds |

So `--test` is a syntax check only, and kernel-side errors still fail atomically.

## Options considered

1. **Full-table restore** (`iptables-restore` without `--noflush`, using a complete edited
   snapshot). Simple, but it overwrites every concurrent change from Docker in all chains,
   including chains the user never touched, and rollback would delete rules for containers
   started during the timer window.
2. **Individual `iptables -A/-D/-R` commands.** Not atomic, and explicitly forbidden.
3. **Per-chain replacement with `--noflush`.** Only the chains the draft touched are replaced,
   each as a whole, in a single atomic transaction. A freshness check guards against stale
   drafts, and a three-way merge on rollback preserves other tools' concurrent changes.

## Decision

**Option 3, with a two-phase apply, a pre-validated rollback payload, a three-way rollback merge
and an executor-owned journal and timer.**

### Unit of change

A draft is a `ChangeSet`, the list of touched chains. Each entry has an operation (`create`,
`replace`, `delete` or `set-policy`), the chain's **base hash** (SHA-256 of its canonical text
when the draft was based) and, for create and replace, the full desired contents. Untouched
chains are never in the payload. If nobody edits a Docker chain, Docker's chains are never
written.

### Payload shape (rendered by the executor)

```text
*filter
:INPUT DROP [0:0]                       # set-policy (also emitted when a built-in chain is replaced)
-F INPUT                                # replace a BUILT-IN chain: flush + full contents
-A INPUT -j RW-INPUT                    #   ...including the hook
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -s 198.51.100.7/32 -j DROP     #   an unowned rule edited in place
:RW-INPUT - [0:0]                       # replace a USER chain: declaration = flush + refill
-A RW-INPUT -p tcp -m tcp --dport 443 -j RW-WEB
:RW-WEB - [0:0]                         # create a user chain
-A RW-WEB -s 203.0.113.0/24 -j ACCEPT
:RW-OLD - [0:0]                         # delete: flushed now, removed with -X in phase 2
COMMIT
```

- Rules rulewarden cannot model (unknown match modules) are re-emitted **byte-for-byte** from
  the snapshot, so replacing a chain never silently drops or alters them.
- Phase 2 (a separate transaction) runs `-X` for chains deleted by the draft, once nothing
  references them. A phase 2 failure leaves only an empty, unreferenced chain. It is logged and
  retried on the next apply.
- Only tables that have changes are included.
- On the legacy backend, `iptables-restore -w` waits on `/run/xtables.lock`. That lock is shared
  with the host through a bind mount, so Docker's own `iptables -w` calls are serialised with
  ours.

### Sequence

1. Take the global apply lock. Reject the request if another apply is pending.
2. Snapshot S0 with `iptables-save -c`.
3. **Freshness check:** for every touched chain, compare its canonical text in S0 with the
   draft's `base_hash`. If any differ, reject with `conflict` and the list of changed chains. The
   UI offers a rebase. This shrinks the window in which a concurrent change could be overwritten
   to the milliseconds between steps 2 and 6.
4. Re-validate the request: schema, references (no missing targets, no loops, no deleting a
   referenced chain), table and chain target restrictions, and the **protection policy**
   (tool-owned chains need `RULEWARDEN_FOREIGN_EDITS=allow` plus an owner acknowledgement; the
   executor re-classifies owners from S0 itself).
5. Render P1 (apply) and R0 (rollback: every touched chain and policy exactly as in S0; created
   chains flushed and later deleted). Run `iptables-restore --test --noflush` on **both**. If
   either fails, abort with nothing changed. *The plain rollback is known to be syntactically
   valid before we commit to the apply.*
6. Write `pending.json` = {apply_id, actor, deadline, S0 contents of the touched chains, P1, R0}
   and `fsync` it (and the directory).
7. Run `iptables-restore --noflush` with P1. If it fails, nothing changed (atomic). Delete
   `pending.json` and return the error.
8. Read back and compare the touched chains with the expected canonical text. If they differ,
   roll back immediately. Store the observed post-apply contents of the touched chains, B, in
   `pending.json`.
9. Return the deadline and the observed `iptables-save` text. The web service stores it as the
   version's snapshot, the baseline that drift detection and later reverts compare with, minus
   the chains this apply deletes: phase 1 only flushes them and phase 2 removes them at confirm
   (architecture §4.2, `VERSION.snapshot_text`).
10. **Confirm** (before the deadline): write `last-confirmed.rules`, write the persistence file
    (ADR-0004), delete `pending.json`, then run phase 2.
11. **Timeout**, **SIGTERM**, or **executor start-up with a `pending.json` present**: roll back
    (below), verify, delete `pending.json` and record `rolled_back` with the reason. Start-up
    rollback is unconditional, because a pending apply that survived a restart was never confirmed.

### Rollback with a three-way merge

At rollback time the executor snapshots L (live) and compares each touched chain with B, its
state right after our apply:

- **L == B for every touched chain** (the common case): apply the pre-validated **R0**.
- **A touched chain changed since our apply** (another tool, for example Docker adding
  MASQUERADE to `nat POSTROUTING` because `docker compose up` created a network): build a merged
  rollback per changed chain:
  - *ours* = S0 (what we restore);
  - *theirs* = the rule-level diff from B to L (what the other tool did since our apply).
  - Re-apply *theirs* onto S0: rules the other tool added are inserted next to the same
    neighbouring rules they have in L; rules it removed are removed from S0 if present.
  - Overlapping changes (the other tool modified a rule our apply had also changed) resolve in
    favour of S0, and are logged as a conflict in the audit event.
  - Run `--test` on the merged payload. If it fails, fall back to R0 and raise a warning naming
    the other tool's changes that may need re-creating (for Docker: restart the affected
    container).
- If the chosen rollback itself fails at the kernel level, retry once, then apply the **minimal
  safe state**: every touched built-in chain's policy restored to S0, and the `RW-*` hooks
  removed. A critical audit event is raised.

Untouched chains are never rolled back, so other tools' changes elsewhere are never at risk.

### Timer defaults and confirmation

- Default 60 seconds, configurable between 15 and 600. The UI suggests 30 seconds when lockout
  or Docker impact analysis flags a risk.
- Confirmation must arrive as a **new HTTPS request after the apply**. That proves the confirming
  browser can still reach the UI through the new rules. Only the user who applied, or an admin,
  can confirm.
- All users see a global "pending apply" banner with the countdown and the author.

### Validation layers

| Layer | Catches |
|---|---|
| Form and schema validation (web) | Malformed input, with field-level messages |
| Semantic validation (web and executor, shared code) | References, loops, target and table restrictions, protection policy, name limits |
| Lockout and Docker impact analysis (web) | Blocking SSH, the UI's port or the current source IP. Breaking published container ports or container egress. Warning plus typed confirmation. |
| Freshness check (executor) | Draft based on chain contents that have since changed |
| `iptables-restore --test` (executor) | Anything the iptables parser rejects (unknown modules, bad option syntax) |
| Atomic kernel commit | Anything else. Fails without partial state. |
| Post-apply read-back (executor) | Canonicalisation surprises or concurrent modification |
| Rollback timer | Everything a human notices only after applying |

### Backend detection (at executor start-up)

1. Read `/host/etc/alternatives/iptables` (read-only bind mount of `/etc/alternatives`) to find
   whether the host's `iptables` points to the nft or legacy variant.
2. Count rules visible to `iptables-nft-save` and `iptables-legacy-save`. This is the heuristic
   used by Kubernetes' `iptables-wrappers`.
3. Decide:
   - The configured value (`RULEWARDEN_BACKEND=auto|nft|legacy`) and the evidence agree → use it.
   - Rules exist only in the *other* backend, or in both → **refuse to start**, with a clear
     error naming what was found.
   - No evidence either way → use the alternatives link. If that is unreadable, use nft (the
     Debian and Ubuntu default since Debian 10 and Ubuntu 20.10) and log a warning.
4. If `iptables-nft-save` reports "table … is incompatible, use 'nft' tool", which means newer
   host userspace wrote rules this binary cannot parse, start in **read-only mode** with a
   visible error.

## Consequences

- **Positive:** any chain can be edited, and applies stay atomic. Only touched chains are written,
  and concurrent changes by other tools are protected in two ways: the freshness check before
  apply and the three-way merge on rollback. Rollback is pre-validated and journalled, so it
  survives browser loss, executor crashes and container restarts. Rules in `RW-*` chains can be
  disabled with one `-D` per hook.
- **Negative:** replacing a whole chain has a residual race. If another tool modifies a
  *touched* chain in the milliseconds between the freshness check and the commit, its change is
  overwritten. Post-apply drift scans detect this for tool-owned chains ("Docker's rule
  disappeared"), and the fix is to restart the container or re-run the tool. The race is limited
  to chains the user chose to edit. The three-way merge is the most complex piece of logic in the
  executor, so it gets dedicated fuzz and integration tests (scenarios in the test plan).
- **Limitation:** if the host loses power during the timer window, the kernel ruleset is gone
  anyway, and the boot-time restore uses the last **confirmed** persisted state (ADR-0004). So
  an unconfirmed change never survives a reboot.
- **Limitation:** `docker compose down` and `docker stop` send SIGTERM, which rolls back a
  pending apply (the stop grace period is set above the worst-case restore time). A crash, OOM
  kill or Docker daemon restart is covered by `restart: unless-stopped` plus the start-up
  rollback. The only uncovered case is an operator who deliberately runs `docker kill` on the
  executor and leaves it stopped. Then an unconfirmed apply stays live until the executor starts
  again or the host reboots. The runbook covers this, and the CLI command
  `rulewarden-executor rollback-pending` can be run with `docker compose run`.
