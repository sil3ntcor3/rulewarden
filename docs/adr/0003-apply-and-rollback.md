# ADR-0003: Apply and rollback mechanism

- **Status:** Proposed (Checkpoint 2)
- **Date:** 2026-12-04

## Context

Requirements:

- Atomic apply with `iptables-restore`. Never a series of individual `iptables` commands.
- Validate before apply.
- A rollback timer owned by the backend, which restores the previous ruleset even if the browser
  or the network disappears.
- Docker containers must keep working after any apply. The live ruleset is shared with Docker,
  which adds and removes rules at any moment (a container starts, a port is published), and
  possibly with ufw, fail2ban and others.

Verified behaviour of iptables 1.8.11 on the nf_tables backend, tested in a throwaway network
namespace on 2026-12-04:

| Behaviour | Result |
|---|---|
| `iptables-restore --noflush` with `:RW-X - [0:0]` for an existing user chain | **Flushes and refills** that chain within the same transaction |
| `--noflush` with `:INPUT DROP [0:0]` | Sets the policy and **keeps** the built-in chain's other rules |
| `-D`, `-I <n>` and `-X` lines inside a restore file | Supported |
| Restore with an invalid rule (port 99999) | Whole transaction rejected. **Nothing changes** (atomic). |
| `--test` with a jump to a non-existent chain | **Passes** (rc 0). The real apply then fails atomically. |
| `--test` with `-X` of a chain whose last reference is removed in the same file | **Passes**. The real apply fails with `EBUSY` (atomic). |
| `-X` of that chain in a *second* transaction | Succeeds |

So `--test` is a syntax check only, and kernel-side errors still fail atomically.

## Options considered

1. **Full-table restore** (`iptables-restore` without `--noflush`, using a complete edited
   snapshot). Simple, but it overwrites whatever Docker changed between snapshot and apply, and a
   rollback to the old snapshot would delete rules for containers started during the timer
   window. This violates "Docker keeps working".
2. **Individual `iptables -A/-D` commands.** Not atomic, and explicitly forbidden.
3. **Managed chains plus `--noflush` restore.** rulewarden owns `RW-*` chains and one hook rule
   per built-in chain, and replaces only those atomically.

## Decision

**Option 3, with a two-phase apply, a pre-validated rollback payload and an executor-owned
journal and timer.**

### Payload shape (rendered by the executor)

```text
*filter
:INPUT DROP [0:0]                      # policies: only for built-ins whose policy is managed
:RW-INPUT - [0:0]                      # declare = flush + refill each managed chain
:RW-WEB - [0:0]
-D INPUT -s 198.51.100.7/32 -j DROP    # adoptions: delete the exact unmanaged rule from the built-in chain...
-A RW-INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A RW-INPUT -s 198.51.100.7/32 -j DROP # ...which now lives in the managed chain
-A RW-INPUT -p tcp -m tcp --dport 443 -j RW-WEB
-A RW-WEB -s 203.0.113.0/24 -j ACCEPT
-I INPUT 1 -j RW-INPUT                 # hook: only if missing. Duplicates removed with -D.
COMMIT
```

- Chains that disappear in the new state are **flushed** in phase 1 (declared, with no rules)
  and **deleted** in phase 2 (`-X`, separate transaction) once nothing references them. A
  phase 2 failure only leaves an empty, unreferenced chain. It is logged and retried on the next
  apply.
- Only tables that have changes are included.
- On the legacy backend, `iptables-restore -w` waits on `/run/xtables.lock`. That lock is shared
  with the host through a bind mount, so Docker's own `iptables -w` calls are serialised with
  ours.

### Sequence

1. Take the global apply lock. Reject the request if another apply is pending.
2. Snapshot S0 with `iptables-save -c`. Extract M0, the current managed state, including the
   original position of every rule being adopted.
3. Re-validate the request: schema, references (no missing targets, no loops, no deleting a
   referenced chain), table and chain target restrictions, ownership, and adoption preconditions.
4. Render P1 (apply) and R0 (rollback to M0). Run `iptables-restore --test --noflush` on
   **both**. If either fails, abort with nothing changed. *The rollback is known to be
   syntactically valid before we commit to the apply.*
5. Write `pending.json` = {apply_id, actor, deadline, P1, R0} and `fsync` it (and the
   directory).
6. Run `iptables-restore --noflush` with P1. If it fails, nothing changed (atomic). Delete
   `pending.json` and return the error.
7. Read back and compare the managed part of the live ruleset with the expected canonical text.
   If it differs, roll back immediately with R0.
8. Return the deadline and the observed canonical text (stored as the version baseline).
9. **Confirm** (before the deadline): write `last-confirmed.rules`, write the persistence file
   (ADR-0004), delete `pending.json`, then run phase 2 chain deletion.
10. **Timeout**, **SIGTERM**, or **executor start-up with a `pending.json` present**: apply R0,
    verify, delete `pending.json` and record `rolled_back` with the reason. Start-up rollback is
    unconditional, because a pending apply that survived a restart was never confirmed.
11. If R0 itself fails (for example Docker deleted a chain we reference, which should be
    impossible because we never reference foreign chains), retry once. If it fails again,
    apply the **minimal safe state**: hooks removed and managed policies restored to S0's
    values. That disables rulewarden's rules entirely rather than leaving a half-known state.
    A critical audit event is raised.

### Rollback scope

The rollback restores **managed state only**: `RW-*` chains, hooks, managed policies and adopted
rules, which are re-inserted at their original positions (or the nearest valid position if the
chain changed meanwhile). Rules Docker added or removed during the window are not touched.

### Timer defaults and confirmation

- Default 60 seconds, configurable between 15 and 600. The UI suggests 30 seconds when lockout
  analysis flags a risk.
- Confirmation must arrive as a **new HTTPS request after the apply**. That proves the confirming
  browser can still reach the UI through the new rules. Only the user who applied, or an admin,
  can confirm.
- All users see a global "pending apply" banner with the countdown and the author.

### Validation layers

| Layer | Catches |
|---|---|
| Form and schema validation (web) | Malformed input, with field-level messages |
| Semantic validation (web and executor, shared code) | References, loops, target and table restrictions, ownership, name limits |
| Lockout analysis (web) | Blocking SSH, the UI's port or the current source IP. Warning plus typed confirmation. |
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

- **Positive:** applies are atomic and isolated from Docker's concurrent changes. Rollback is
  pre-validated and journalled, so it survives browser loss, executor crashes and container
  restarts. All of rulewarden's rules can be disabled with one `-D` per hook.
- **Negative:** the user's rules live in `RW-*` chains rather than directly in `INPUT`. The UI
  hides this by presenting "INPUT — managed rules" and explaining the hook in context. Adopting
  hand-written rules is an explicit step.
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
