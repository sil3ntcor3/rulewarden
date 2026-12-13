# Architecture

This document is the entry point to the rulewarden design. The decisions behind it are
recorded as ADRs in [`adr/`](adr/), the threats and mitigations in
[`threat-model.md`](threat-model.md), and the screens and flows in [`ui/`](ui/).

## 1. Goals and constraints

| Goal | Consequence for the design |
|---|---|
| A bad apply must never permanently lock anyone out | The apply flow is staged → diffed → validated → applied atomically → auto-rolled back unless confirmed. The rollback timer lives in the privileged backend, not the browser. |
| Manage **every** iptables chain, while coexisting with Docker, ufw, firewalld and other netfilter users | Every chain and rule can be edited. Each one carries an **owner** label and a **protection level**. Chains owned by other tools are locked by default, an admin can unlock them per owner, and edits to them come with impact analysis. An apply replaces only the chains the draft touched. New rules go into rulewarden's own `RW-*` chains by default. |
| Least privilege, even though the job is inherently root-equivalent | Two processes: an unprivileged **web** service and a minimal privileged **executor** that accepts only structured, validated operations over a Unix socket. |
| Auditable | Every apply, rollback, revert and security event is recorded with who, when, what and why in a hash-chained audit log. Each applied ruleset is stored as a version. |
| Easy to run | `docker compose up -d`, self-signed TLS on first run, admin bootstrapped with a one-time setup token. |
| IPv4 iptables now, ip6tables/nftables later | The rule model and executor protocol carry a `family` field (`ipv4` only for now). The backend that talks to the kernel sits behind an interface. |

## 2. Components

```mermaid
flowchart LR
    subgraph Browser
        UI["UI<br/>(server-rendered HTML + htmx)"]
    end

    subgraph Host["Linux host (network namespace: host)"]
        subgraph Web["container: rulewarden-web<br/>uid 65532, no capabilities, read-only rootfs"]
            HTTP["HTTPS server<br/>auth · sessions · RBAC · CSRF"]
            Core["Domain core<br/>parse · validate · diff · lockout analysis"]
            DB[("SQLite<br/>users · drafts · versions · audit")]
            Drift["Drift watcher"]
        end
        subgraph Exec["container: rulewarden-executor<br/>root + CAP_NET_ADMIN, optional CAP_NET_RAW, read-only rootfs"]
            API["Socket server<br/>(JSON ops, peer-uid check)"]
            Val["Independent re-validation<br/>+ ownership enforcement"]
            Timer["Rollback timer<br/>+ pending-apply journal"]
            IPT["iptables-save / iptables-restore<br/>(host-matched backend)"]
        end
        Sock{{"Unix socket<br/>/run/rulewarden/executor.sock"}}
        Kernel[["netfilter<br/>(nf_tables or legacy)"]]
        Persist[("/etc/iptables/rules.v4<br/>(netfilter-persistent)")]
    end

    UI -- "HTTPS :9473" --> HTTP
    HTTP --> Core
    Core --> DB
    Drift --> Core
    Core -- "structured ops" --> Sock
    Sock --> API --> Val --> Timer --> IPT --> Kernel
    Timer -- "on confirm" --> Persist
```

### 2.1 rulewarden-web (unprivileged)

- Serves the UI and an internal JSON API over HTTPS. It generates a self-signed certificate on
  first run or loads a certificate you provide.
- Handles authentication (Argon2id, TOTP, recovery codes), sessions, RBAC, rate limiting, CSRF
  protection and security headers.
- Owns all application state in SQLite: users, drafts, versions, templates, audit log, drift
  events and settings.
- Parses snapshots, classifies rule ownership, computes diffs and runs **lockout analysis**.
- Never runs `iptables` and has no capabilities. Its only path to the kernel is the executor
  socket.

### 2.2 rulewarden-executor (privileged, minimal)

- Has a small fixed set of operations: `status`, `snapshot`, `apply`, `confirm`, `rollback`
  (see §6). It never accepts command lines or raw restore text.
- **Re-validates everything independently.** It does not trust the web service. It re-parses
  the requested change set, checks every field against the allowlist, enforces the
  **protection policy** and renders the `iptables-restore` payload itself. Under that policy,
  chains owned by other tools are writable only if the host-level setting
  `RULEWARDEN_FOREIGN_EDITS=allow` is set (web cannot change it) and the request explicitly
  acknowledges each owner it touches.
- Owns the **rollback timer** and a crash-safe **pending-apply journal**. An unconfirmed apply
  is rolled back when the deadline passes, when the executor receives SIGTERM, and on
  executor start-up.
- Detects the host's iptables backend at start-up and refuses to run on a mismatch.
- Reads managed IPv4 sets and builds typed `ipset restore` batches. It journals staging
  names before creating any sets and retains the old contents through confirmation.
- Writes the persistence file after a confirm or a drift adopt, and restores the last
  confirmed state at start-up when rulewarden's chains are entirely missing (ADR-0004).
- Has no web server, no database and no outbound network access.

### 2.3 Why two containers

See [ADR-0002](adr/0002-privilege-separation.md). In short, the code that parses untrusted
HTTP input, sessions and uploads (the web service) has no privileges. The code that holds
`CAP_NET_ADMIN` is small and auditable, and it accepts only a narrow structured protocol.
A compromised web service can still submit firewall changes. That is inherent, because it is
the product. It cannot run commands or bypass the rollback timer. If the operator has set
`RULEWARDEN_FOREIGN_EDITS=deny` on the host, it also cannot touch Docker's or ufw's chains.

## 3. The ownership and protection model

This is the core idea that lets rulewarden edit any chain while still coexisting safely with
other tools. The full rationale is in [ADR-0003](adr/0003-apply-and-rollback.md) and
[ADR-0005](adr/0005-coexistence.md).

**Every iptables chain and rule can be edited.** Each one in a live snapshot gets an **owner**
label, and the owner decides its **protection level**:

| Owner | What | Protection | Persisted at boot |
|---|---|---|---|
| **rulewarden** | Chains named `RW-*`, and the hook rule `-j RW-<CHAIN>` in each built-in chain | Editable. This is the default home for new rules. | Yes |
| **unowned** | Built-in chain policies, user chains and rules not recognised as belonging to any tool, for example rules added by hand with `iptables -A INPUT ...` | Editable in place, with lockout analysis. An unowned rule in a built-in chain can be moved into the managed section: the move drafts its deletion there and appends the same rule to the end of `RW-<chain>` (creating the chain and its hook if needed). RETURN rules and goto (`-g`) rules are refused, because they behave differently inside `RW-*`. | Yes |
| **tool-owned** | Rules and chains owned by a recognised tool: Docker (`DOCKER*`), ufw (`ufw-*`, `ufw6-*`), fail2ban (`f2b-*`), Kubernetes (`KUBE-*`), libvirt (`LIBVIRT_*`), CrowdSec, Tailscale (`ts-*`) and others in a configurable list, plus rules in built-in chains that jump to them or match Docker's known patterns | **Locked by default.** An admin unlocks editing per owner in Settings. Once unlocked, operators can edit, behind a warning dialog, impact analysis and a typed confirmation. | **No.** These are runtime-only, because the owning tool regenerates its rules (Docker when containers or the daemon restart, ufw on reload). The UI says so on every such edit. |
| **native nft** | nftables tables not created by iptables-nft, for example a VPN client's `inet <vendor>` table, `inet firewalld` or Docker's future nftables backend | Read only (`nft list table`). They are not iptables, so they are out of v1's scope. A warning explains that a drop there overrides an accept in iptables. | n/a |

The lock on tool-owned chains is there to prevent surprises, not to forbid editing. Editing
Docker's chains is legitimate, for example to debug or to remove a stale rule. However, the
owning tool can silently undo the change, and a wrong edit can break every container on the
host. The lock makes that a deliberate, audited choice.

There are two independent gates:

1. **Admin setting in the UI** (per owner, default *locked*). This is the everyday control.
2. **Executor setting on the host**, `RULEWARDEN_FOREIGN_EDITS=allow|deny` (default `allow`).
   Setting it to `deny` makes tool-owned chains read-only even if web is compromised, because
   web cannot change it.

**Hooks.** For each built-in chain that has managed rules, rulewarden keeps exactly one jump
rule at **position 1**, such as `-A INPUT -j RW-INPUT`, so managed rules are evaluated before
everyone else's. The exception is FORWARD on a host where Docker manages iptables: there the
hook goes at position 1 of `DOCKER-USER`. That is the chain Docker documents for user rules,
and Docker always jumps to it before its own forwarding rules. Hook placement is checked on
every drift scan and repaired automatically (with an audit event) if Docker or another tool
moves or copies it. A hook deleted from every chain is not re-inserted automatically (see the
off-switch below); **Repair now** on the Drift page puts it back.

**Emergency off-switch.** Because rules in `RW-*` chains hang off one hook per chain, an
operator at the console can disable them instantly with `iptables -D INPUT -j RW-INPUT`,
without touching anything else. The off-switch holds: hook repair only moves a hook that still
has a live copy, so a drift scan never re-inserts a deleted one. This is one reason new rules go into `RW-*` chains by default.
In-place edits to other chains are rolled back by the timer, but they are not covered by the
off-switch. The runbook documents both.

## 4. Data model

### 4.1 Rule model (shared Go package `internal/rules`)

```text
Ruleset          { family: ipv4, backend: nft|legacy, tables: map[TableName]Table }
Table            { name: filter|nat|mangle|raw, chains: []Chain }
Chain            { name, builtin: bool, policy: ACCEPT|DROP|"-", counters, owner, rules: []Rule }
Rule             { protocol?, src?, dst?, inIface?, outIface?, fragment?,   // each may be negated
                   matches: []Match, target: Target, comment?, counters, owner, raw }
Match            { module: "tcp"|"udp"|"conntrack"|"multiport"|..., options: []Option }
Option           { name: "--dport", negated: bool, args: []string }   // typed by per-module schema
Target           { kind: verdict|jump|extension, name: "ACCEPT"|"RW-WEB"|"DNAT"|..., options: []Option }
ChangeSet        { family, base_snapshot_id,
                   chains: []ChainChange,            // only chains the draft touched
                   owner_acks: []Owner }             // tool owners explicitly acknowledged
ChainChange      { table, chain, op: create|replace|delete|set-policy,
                   base_hash,                        // SHA-256 of the chain's canonical text when the draft was based
                   desired: Chain }                  // full desired contents (for create/replace)
```

- **Parsing** handles any line `iptables-save` can produce. Rules using modules outside the
  allowlist are kept as tokenised `raw` text and rendered back **byte-for-byte**. This means
  an edited chain can contain rules rulewarden cannot model (for example `-m recent` in a
  Docker or ufw chain): those rules are preserved untouched, and only fully modelled rules can be
  edited field by field. An expert "raw line" editor is available for the rest. It still parses
  and validates the line, and rejects unknown modules.
- **Rendering** emits the canonical form that `iptables-save` prints (explicit `-m tcp`, `/32`
  on host addresses, fixed option order). That keeps diffs and drift detection free of noise.
  After every apply, the *observed* canonical text is stored as the version's baseline.
- **Validation** checks each module and target option against a typed schema: ports and port
  ranges, CIDRs, interface names (15 characters, `+` wildcard), conntrack state sets, comment
  character class and length, and targets that are only valid in some tables or chains (for
  example DNAT only in `nat PREROUTING/OUTPUT` and in chains reachable only from them). It also
  checks references (every jump target exists, no loops, no deleting a chain that is still
  referenced) and the 28-character chain-name limit.

Each ruleset also carries its managed `IPSets` map. A set change identifies the name,
base hash and desired type and membership. An absent desired value requests deletion.
The same draft, version and drift paths carry sets and chains. The set match schema
allows a named source or destination, with optional negation. Lockout probes follow
group references. [ADR-0006](adr/0006-ipset.md) describes the ordering of set changes,
rule changes and rollback, including the restriction on editing in-use sets.

### 4.2 Persistent state (SQLite, owned by web)

```mermaid
erDiagram
    USER ||--o{ SESSION : has
    USER ||--o{ RECOVERY_CODE : has
    USER ||--o{ DRAFT : edits
    USER ||--o{ VERSION : authors
    VERSION ||--o| VERSION : parent
    VERSION ||--o| APPLY : "applied by"
    DRAFT }o--|| VERSION : "based on"
    USER ||--o{ TEMPLATE : creates
    USER ||--o{ AUDIT_EVENT : "actor of"
    DRIFT_EVENT }o--o| VERSION : "resolved into"

    USER { int id PK; text username UK; text password_hash; text role; blob totp_secret_enc; bool totp_enabled; bool require_2fa; int failed_logins; datetime locked_until; bool disabled; datetime created_at }
    SESSION { blob id_hash PK; int user_id FK; bool mfa_passed; text ip; text user_agent; datetime created_at; datetime last_seen; datetime expires_at }
    RECOVERY_CODE { int id PK; int user_id FK; text code_hash; datetime used_at }
    DRAFT { int id PK; int user_id FK; int base_version_id FK; json change_set; datetime updated_at }
    VERSION { int id PK; int parent_id FK; text kind; text status; json change_set; text snapshot_text; text diff_text; text owners_touched; text comment; int author_id FK; datetime created_at }
    APPLY { text apply_id PK; int version_id FK; int requested_by FK; int rollback_seconds; datetime deadline; datetime confirmed_at; int confirmed_by FK; datetime rolled_back_at; text outcome; text reason }
    TEMPLATE { int id PK; text name; bool builtin; json params_schema; json rules; int created_by FK }
    AUDIT_EVENT { int id PK; datetime ts; int actor_id FK; text actor_ip; text type; text target; json details; blob prev_hash; blob hash }
    DRIFT_EVENT { int id PK; datetime detected_at; text scope; text diff_text; text resolution; int resolved_by FK }
    SETTING { text key PK; json value }
```

- `VERSION.kind` is one of `bootstrap`, `apply`, `revert`, `adopt`, `import` or `drift-adopt`.
  `VERSION.status` is one of `pending`, `confirmed`, `rolled_back` or `failed`.
  `VERSION.snapshot_text` is the full observed `iptables-save` output (without counters)
  right after the apply, minus the chains the apply deletes: phase 1 only flushes them and
  phase 2 removes them at confirm, so the version records the state it confirms. A chain
  that phase 2 failed to remove then shows up as drift. A **revert** to version *M* builds a draft that restores *M*'s contents
  for every rulewarden-owned and unowned chain that differs from live. Tool-owned chains are
  included only if the user selects them and their owner is unlocked.
- TOTP secrets are encrypted at rest with AES-256-GCM using a key from `RULEWARDEN_SECRET_KEY`
  (environment variable or Docker secret). Recovery codes and session IDs are stored only as
  hashes.
- `AUDIT_EVENT.hash = SHA-256(prev_hash || canonical_json(event))`. This makes deletion or
  tampering detectable, and the UI verifies the chain.

### 4.3 Executor state (its own volume)

| File | Purpose |
|---|---|
| `pending.json` | The apply in flight: `apply_id`, deadline, the touched chains' pre-apply contents, the rendered apply payload, the **pre-validated rollback payload**, and (after apply) the observed post-apply contents used for the rollback merge. Written and fsynced *before* the kernel is touched. |
| `last-confirmed.rules` | The last confirmed state as `iptables-save` text. Only its persistable part (rulewarden-owned and unowned rules and chains, plus policies) is ever restored from it; tool-owned rules in it serve as the merge base. Used for the start-up restore and the boot file rewrite. |
| `/etc/iptables/rules.v4` (bind mount) | The persistence target, written atomically on confirm. See [ADR-0004](adr/0004-persistence.md). |

## 5. Key flows

### 5.1 Edit → diff → apply → confirm or rollback

```mermaid
sequenceDiagram
    autonumber
    actor U as Operator
    participant W as web
    participant E as executor
    participant K as kernel

    U->>W: Edit rules (draft, based on version N)
    W->>W: Validate, diff vs live, lockout + Docker impact analysis
    U->>W: Apply (comment, timer 60s, extra confirmation if risky or tool-owned)
    W->>E: apply{apply_id, change_set, owner_acks, rollback_seconds}
    E->>K: iptables-save (snapshot S0)
    E->>E: Freshness check: each touched chain in S0 still matches base_hash, else reject (conflict)
    E->>E: Re-validate, check protection policy, render P1 (new) and R0 (touched chains as in S0)
    E->>K: iptables-restore --test --noflush P1 and R0
    E->>E: Write pending.json (fsync) with deadline
    E->>K: iptables-restore --noflush P1 (atomic)
    E->>K: iptables-save and verify touched chains == expected (store as B)
    E-->>W: applied{deadline, observed text}
    W-->>U: Countdown + Confirm button (all users see a "pending apply" banner)
    alt Confirmed in time (a new request reaches the server through the new rules)
        U->>W: Confirm
        W->>E: confirm{apply_id}
        E->>E: Write last-confirmed.rules and rules.v4, delete pending.json
        E-->>W: confirmed
    else Deadline passes / browser gone / SIGTERM / executor restart
        E->>K: iptables-save (live L)
        E->>E: Touched chains unchanged since apply (L == B)? use R0. Else three-way merge (S0, B, L) and --test it
        E->>K: iptables-restore --noflush rollback payload (atomic)
        E->>E: Verify, delete pending.json, record outcome
        W->>W: Next poll: version marked rolled_back + audit event
    end
    E->>K: Phase 2: delete chains removed by the draft, now unreferenced (separate transaction)
```

Notes:

- `iptables-restore --test` only checks syntax. It does **not** catch kernel-side errors such as
  a missing jump target or a busy chain (verified on iptables 1.8.11 with nf_tables). Those are
  caught by rulewarden's own reference checks. If one slips through, the real apply fails
  **atomically** and nothing changes. See [ADR-0003](adr/0003-apply-and-rollback.md).
- Chain deletion happens in a second transaction, because on nf_tables a chain cannot be deleted
  in the same batch that removes the last jump to it. A failed phase 2 only leaves an empty,
  unreferenced chain behind. It does not change behaviour.
- **Only the chains the draft touched are written, and only those are rolled back.** Untouched
  chains, including all of Docker's chains unless you edited one, are never part of the payload.
- A touched chain is replaced as a whole and atomically (`:CHAIN` declaration for user chains,
  `-F CHAIN` followed by the full contents for built-in chains). The freshness check makes sure
  nobody changed it since the draft was based. Rules rulewarden cannot model are carried through
  byte-for-byte.
- If another tool changes a touched chain during the timer window (for example Docker adds a
  MASQUERADE rule to `nat POSTROUTING` because a new network was created), the rollback does a
  **three-way merge**. It restores the pre-apply contents and re-applies the other tool's
  concurrent changes, so they are not lost. See [ADR-0003](adr/0003-apply-and-rollback.md).
- Only one apply can be pending at a time. The executor enforces this.

### 5.2 Revert

A revert loads version *M* into a new draft. It then goes through exactly the same diff,
validation, lockout analysis and timer flow, and is recorded as a `revert` version that points
to *M*.

### 5.3 Drift detection

Every 30 seconds (configurable), and before every apply, web takes a snapshot and compares it
with the last confirmed version:

| Drift | Example | Action |
|---|---|---|
| Hook moved, duplicated or in the other FORWARD parent | Docker restart reinserted its jumps above ours | **Auto-repair** (move the hook back to position 1 through the executor's `repair-hooks` operation), audited as `hook.repaired`. Can be turned off. |
| Hook missing from every chain | An admin ran the emergency unhook | Shown as hook drift with a note. Not re-inserted automatically; **Repair now** re-inserts it. |
| rulewarden-owned or unowned chain changed | Someone ran `iptables -A RW-INPUT ...` or `iptables -I INPUT ...` by hand | Banner shows a diff. An operator can **adopt** it (record it as a new version) or **discard** it (re-apply the last version through the normal apply flow). |
| Tool-owned change | Docker added a container's DNAT | Info only, collapsed by default |
| A tool reverted a rulewarden edit | Docker rebuilt `DOCKER` and dropped a rule you edited in v43 | Notice: "Docker overwrote your change from v43 in nat/DOCKER", with **Re-apply my change** and **Dismiss** |
| Native nft table changed | VPN client reconnected | Listed on the Drift page (no banner, no action); a table added or removed is also audited |

How the comparison works (`internal/drift`):

- Rules are compared by **owner, not by chain**. A built-in chain such as FORWARD holds both
  unowned rules and Docker's jumps, and Docker's `DOCKER-USER` holds rulewarden's FORWARD hook.
  Each chain is split into its rulewarden/unowned rules and its tool-owned rules, and each part
  is diffed on canonical text, so counters and Docker's churn never raise the banner.
- A hook counts as moved when the rules in front of it changed, even if the hook itself did
  not: that is what a tool re-inserting its jumps looks like.
- Rulewarden/unowned and hook drift is recorded as one open `drift_event` per chain and class
  (`managed:filter/INPUT`, `hook:filter/DOCKER-USER`), with `drift.detected` in the audit log.
  An open event is updated when its diff changes, and resolved as `adopted`, `discarded`
  (a confirmed version made it go away) or `cleared` (it went away by itself).
- Scans are skipped while an apply is pending, because live is then expected to differ.
- **Adopt** checks a fingerprint of the drift the user reviewed, so it never records a
  change the user has not seen.
- **Discard** and history revert use the same restore: target's rulewarden/unowned rules,
  with the tool's changes since target replayed onto them (the rollback three-way merge),
  and a hook that was first in its chain put first again.
- **Apply gate:** an apply is refused while a chain with unresolved drift would still differ
  from the last confirmed version afterwards. Otherwise the new version's snapshot would record
  changes nobody reviewed. A discard draft passes the gate by construction.

Adopting also records the live state as confirmed in the executor, which rewrites the boot
file. The executor does this only if the live state still has the hash of the state the user
reviewed (`persist` op), so a change in between is never adopted unseen.

The boot file's health is part of every executor status: missing, intact, modified, or
foreign (for example after `netfilter-persistent save`). The UI shows a banner for the last
three, and an admin can rewrite the file from the last confirmed state.

**Hook repair** (ADR-0005 §5). After each scan web sends the executor the hooks it found
broken that still have a live copy somewhere: moved, duplicated, or a stray copy in the other
FORWARD parent (`repair-hooks`, refs only). A hook with no live copy at all may have been
deleted on purpose (the emergency unhook), so the scan leaves it as drift with a note and only
**Repair now** sends it; the executor op re-inserts it then. The executor re-checks each one against its own live
snapshot and last confirmed state (`internal/hooks`) and builds a `--noflush` transaction of
`-D` and `-I <parent> 1` lines for the hook rules alone, with `--test` first, the journal
before the kernel, and a read-back check after. There is no rollback timer: like the start-up
restore, it only re-establishes confirmed state, so `last-confirmed.rules` and the boot file
stay as they are. A hook confirmed in `DOCKER-USER` falls back to FORWARD while `DOCKER-USER`
doesn't exist live. Web counts repairs per hook in memory: 3 in 10 minutes pauses that hook
until an operator presses **Repair now** on its drift item. A repair is audited as
`hook.repaired` (actor `drift-scan` or the user). A failed repair is logged, counts toward the
backoff and is noted on the drift item; a paused hook keeps the note of its last failure.
Once the kernel has taken the payload the executor reports the moves even if the read-back
check fails, and web audits them as `hook.repaired` with `"verified": false` and the reason; a
repair cut short by an executor restart is audited the same way, once. The executor refuses
while an apply is pending; a scan that meets that refusal records no drift.

**ufw and firewalld.** Each scan records which of them is active (`internal/owners`). While one
is active every page shows a banner and web refuses applies until an admin acknowledges it.
The gate is computed from each request's live state and is web-only (the executor doesn't
enforce it). An acknowledgement is dropped, and the drop audited as `settings.changed` by
`drift-scan`, after the tool has been absent for 3 consecutive scans.

**Tool overwrote your edit.** When an apply changes tool-owned rules, in a tool-owned chain or
in a built-in chain (for example Docker's jumps in `FORWARD`), web records the edit: for each (owner, table, chain), the chain as it was live when the apply passed
its freshness check (not the parent version, because Docker's churn between versions is not the
user's edit), the chain as the apply observed it, the tool-owned rules added and removed, and a
`Deleted` flag when the edit removed the chain. The row is pending until the version is
confirmed, on any path that confirms it; any other outcome drops it. From then on each scan
checks the live tool-owned rules of that chain. The edit counts as **overwritten** when one of
the rules the user added is missing, or one they removed is back (compared as multisets, so
duplicates count). A chain that no longer exists is overwritten too, unless the edit itself
deleted it. Docker adding or removing its own rules is never a notice. An overwrite opens a drift
event with scope `overwrite:<table>/<chain>` and class `overwrite`, audited as `drift.detected`
with `class: "overwrite"`, the owner and `since: v<version>`. The notice reads "Docker overwrote
your change from v43 in nat/DOCKER" and lists the missing rules (−) and the returned ones (+). If
someone redoes the edit by hand (or a Re-apply leaves nothing of it missing), the row goes back
to watching and the event is resolved as `cleared`. Tool-owned edits are runtime only: the
start-up restore does not restore them, so after a reboot every watched edit shows as
overwritten.

- Overwrite events are never actionable drift: they are excluded from managed drift (the sync that resolves events),
  Adopt and its fingerprint, Discard, hook repair and the apply gate. The banner still counts them
  as open events. Only the overwrite check opens and resolves them.
- **Reduction.** A later confirmed version (an apply, a revert or a discard, all through the
  confirm path) takes away from each older watched or overwritten edit to the same chain only
  what its own tool edits there touch: a rule the older edit added leaves it when the newer
  version removes that rule or adds it again (its own edit then watches it), and a rule the older
  edit removed leaves it when the newer version adds it back or removes it again. Counts matter,
  and the stored after-chain follows. What is left keeps its status and is still watched, so two
  edits to one chain lost together (a reboot) are two notices. An edit left with nothing is
  `superseded`; its open event is resolved as `cleared` into the superseding version and audited
  as `drift.cleared` with `superseded_by: v<version>`. A version that deletes the chain supersedes
  every older edit to it, and one that creates it again supersedes the edit that deleted it. A
  version that changes only unowned rules, or a hook (a Move into `RW-FORWARD` that adds the hook
  to `DOCKER-USER`), takes nothing away, and neither does an Adopt (it adopts managed and hook
  drift only, never a tool's rules).
- **Re-apply my change** (`POST /drift/overwrite/{id}/reapply`, operator) adds the chain to the
  user's draft; it applies nothing. The draft is what is left of the user's edit replayed onto
  the chain as it is live now (`diff.MergeReapply` with the stored after-chain as ours and, as
  base, the after-chain with only that remaining delta undone), so everything the tool changed
  since is kept and nothing but the edit replays: an unowned rule that came with the same version
  and was deleted since is not put back. Once the re-apply is confirmed, its own edit takes the
  replayed rules over, so each rule is watched by one edit only. A rule that both
  the edit and the tool removed counts as agreed and stays removed, and the user's rules that are
  still live act as anchors, so the tool's rules do not slip above them. If the edit deleted the chain, the draft deletes it
  again. It refuses, and drafts nothing, when the draft already touches that chain ("finish or
  discard your draft's changes to nat/DOCKER first"), when the chain does not exist, or when the
  owner is locked ("Unlock Docker to re-apply"). The apply that follows is an ordinary one: owner
  unlocked, owner acknowledgement, `RULEWARDEN_FOREIGN_EDITS=allow`, rollback timer.
- **Dismiss** (`POST /drift/overwrite/{id}/dismiss`, operator) resolves the event as `ignored`
  and audits `drift.dismissed`. It is final: the edit is not watched again, even if it becomes
  live again.

**Native nft tables.** The executor's snapshot carries `native_stateless`: the output of
`nft --stateless list table` for each native table, with counters and other stateful values
left out, so traffic never counts as a change. It is `null` when there was no listing (a legacy
backend, a failed listing or an older executor), and `{}` for a host with no native tables. Each
scan, web compares it with the recorded tables (a SHA-256 of that text per family and name):

- With no listing, web records nothing and removes nothing. A table that is listed but whose own
  listing failed is skipped for that scan.
- The first valid listing, even an empty one, is recorded silently as the baseline; web marks it
  with the setting `native.baseline_recorded`, so a table that appears later on a host that
  started with none is reported.
- After that a new table is `added`, a missing one `removed`, and a different fingerprint
  `changed` with a line diff. The newest 200 changes are kept. A scan writes only when something
  changed (or to record the baseline), and then the changes and the tables in one transaction,
  so a failed write never records the same change twice.
- Only `added` and `removed` are audited (`nft.table_added`, `nft.table_removed`, actor
  `drift-scan`, audit category "nft"). A VPN client rewriting its table on every reconnect would
  flood the log. There is no banner and no action: the Drift page lists the changes, newest first,
  and the dashboard says "changed 3 min ago" while the newest change is under 24 hours old.

### 5.4 Lockout analysis

Before apply, web evaluates the **draft** and the **live** ruleset with a small packet
evaluator over the filter INPUT path (plus raw PREROUTING drops), using these probe packets:

1. TCP SYN to port 22 (and any extra SSH ports configured) from the requesting user's source IP.
2. TCP SYN to the UI's own port from the requesting user's source IP.
3. An established or related packet from the same source.

If any probe changes from ACCEPT to DROP/REJECT, or to **UNKNOWN** (a match the evaluator
cannot model), the UI shows a prominent warning. The user must type a confirmation phrase, and
a shorter rollback timer is suggested. The evaluator is deliberately conservative. It cannot see
native nftables tables, and the UI says so.

**Docker impact analysis** runs whenever the draft touches FORWARD, `DOCKER-USER`, any Docker
chain, nat PREROUTING, OUTPUT or POSTROUTING, or raw PREROUTING. The same evaluator follows each
**published container port** found in the snapshot through the path nat `PREROUTING` → `DOCKER`
(DNAT) → filter `FORWARD` (live vs draft). It also checks that container egress still works (the
FORWARD jumps and MASQUERADE for each bridge subnet). Any regression, for example "port
8080 → 172.17.0.2:80 would no longer be forwarded", is shown with the same escalation as a
lockout risk.

## 6. Executor protocol

- Transport: Unix stream socket `/run/rulewarden/executor.sock` on a volume shared only with
  web. Mode `0660`, owned by the web uid. The executor checks `SO_PEERCRED` and accepts only
  that uid.
- Framing: one JSON request and one JSON response per connection. Requests are capped at
  1 MiB. Each request carries a protocol version `"v": 1`.

| Op | Request | Response |
|---|---|---|
| `status` | — | backend, iptables version, persistence mode and boot file state, pending apply (if any), executor version |
| `snapshot` | `{counters: bool}` | raw `iptables-save` text, native nft table list and texts, timestamp |
| `apply` | `{apply_id, actor, change_set, owner_acks, rollback_seconds}` | `{deadline, observed_text}` or a structured error (`conflict`, `validation`, `forbidden_owner`, `kernel_rejected`) |
| `confirm` | `{apply_id, actor}` | `{confirmed_at, persisted: bool}` |
| `persist` | `{actor, expect_hash}` | records the live state as confirmed if `persist.StateHash(live) == expect_hash`, else `conflict` (drift adopt) |
| `export-state` | — | last confirmed state, outcomes, pending flag, state hash, latest outcome ID (read-only; used by backup) |
| `rewrite-boot-file` | `{actor}` | writes the boot file again from `last-confirmed.rules` |
| `rollback` | `{apply_id, actor, reason}` | `{rolled_back_at}` |

The executor enforces `rollback_seconds` within [15, 600]. No op applies without a timer. The
only timer-free change is the executor's own start-up restore of already confirmed state.

## 7. Deployment

```text
docker-compose.yml
├── rulewarden-executor   network_mode: host, cap_drop: [ALL], cap_add: [NET_ADMIN] (+NET_RAW for legacy or ipset),
│                         read_only: true, security_opt: [no-new-privileges:true], user: root,
│                         env: RULEWARDEN_FOREIGN_EDITS=allow|deny (host-level gate for tool-owned chains),
│                         volumes: executor-state, run-socket, /etc/iptables (rw), /run/xtables.lock,
│                                  /etc/alternatives (ro, backend detection)
└── rulewarden-web        network_mode: host, cap_drop: [ALL], read_only: true, user: 65532,
                          security_opt: [no-new-privileges:true], tmpfs: /tmp,
                          volumes: web-data (SQLite, TLS), run-socket
```

- Both services use host networking. The executor must, to reach the host's netfilter. Web uses
  it so that UI traffic arrives on the host's INPUT chain, like SSH does. That makes lockout
  analysis exact, and the UI does not depend on Docker's own NAT or FORWARD rules to stay
  reachable. ADR-0002 discusses the trade-off: web can reach services bound to the host's
  loopback.
- Default listen address `0.0.0.0:9473`, configurable with `RULEWARDEN_LISTEN`. Binding to all
  interfaces exposes the UI to every network the host is on, including the internet on a VPS.
  The README, `.env.example`, start-up log and a UI banner all say so. Restricting it to a LAN
  address is recommended, and so is the built-in "restrict UI to subnet" template.

## 8. Technology summary

See [ADR-0001](adr/0001-tech-stack.md): Go 1.27 (one module, two binaries), `net/http`
(including `http.CrossOriginProtection`), `html/template`, htmx 2 and SortableJS (vendored, no
CDN), `modernc.org/sqlite` (pure Go, so web is a static binary), `golang.org/x/crypto/argon2`,
`pquerna/otp` and `log/slog`. Images: web on `gcr.io/distroless/static-debian13:nonroot`;
executor on `debian:trixie-slim` with iptables 1.8.11 (both backends), pinned by digest.

## 9. Extensibility (not in v1)

- **ip6tables:** `family: ipv6` in the model, a second executor backend (`ip6tables-restore`)
  and ICMPv6-aware lockout probes. The UI already scopes everything per family.
- **Native nftables management:** a different `Backend` implementation behind the same
  `ChangeSet` → payload interface. The ownership model maps onto an `inet rulewarden` table.
