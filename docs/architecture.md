# Architecture

This document is the entry point to the rulewarden design. The decisions behind it are
recorded as ADRs in [`adr/`](adr/), the threats and mitigations in
[`threat-model.md`](threat-model.md), and the screens and flows in [`ui/`](ui/).

## 1. Goals and constraints

| Goal | Consequence for the design |
|---|---|
| A bad apply must never permanently lock anyone out | The apply flow is staged → diffed → validated → applied atomically → auto-rolled back unless confirmed. The rollback timer lives in the privileged backend, not the browser. |
| Coexist with Docker, ufw, firewalld and other netfilter users | rulewarden writes only to **chains it owns** (`RW-*`) plus one hook rule per built-in chain. Everything else is read-only. |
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
        subgraph Exec["container: rulewarden-executor<br/>root + CAP_NET_ADMIN only, read-only rootfs"]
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
  the requested managed state, checks every field against the allowlist, enforces ownership
  (it writes only `RW-*` chains, hook rules, built-in policies and approved adoptions) and
  renders the `iptables-restore` payload itself.
- Owns the **rollback timer** and a crash-safe **pending-apply journal**. An unconfirmed apply
  is rolled back when the deadline passes, when the executor receives SIGTERM, and on
  executor start-up.
- Detects the host's iptables backend at start-up and refuses to run on a mismatch.
- Writes the persistence file after a confirm.
- Has no web server, no database and no outbound network access.

### 2.3 Why two containers

See [ADR-0002](adr/0002-privilege-separation.md). In short, the code that parses untrusted
HTTP input, sessions and uploads (the web service) has no privileges. The code that holds
`CAP_NET_ADMIN` is small and auditable, and it accepts only a narrow structured protocol.
A compromised web service can still submit firewall changes. That is inherent, because it is
the product. It cannot run commands, cannot touch Docker's or ufw's chains and cannot bypass
the rollback timer.

## 3. The ownership model

This is the core idea that makes coexistence and safe rollback possible. The full rationale is
in [ADR-0003](adr/0003-apply-and-rollback.md) and [ADR-0005](adr/0005-coexistence.md).

Every chain and every rule in a live snapshot is classified as exactly one of the following:

| Class | What | rulewarden may |
|---|---|---|
| **managed** | Chains named `RW-*`, and the single hook rule `-j RW-<CHAIN>` in each built-in chain | Create, edit, delete and reorder through the apply flow |
| **policy** | The default policy of each built-in chain | Change through the apply flow (with lockout analysis) |
| **foreign** | Rules and chains owned by a recognised tool: Docker (`DOCKER*`), ufw (`ufw-*`, `ufw6-*`), fail2ban (`f2b-*`), Kubernetes (`KUBE-*`), libvirt (`LIBVIRT_*`), CrowdSec, Tailscale (`ts-*`) and others in a configurable list, plus rules in built-in chains that jump to them or match Docker's known patterns | **Read only.** Shown with an owner badge and an explanation. |
| **unmanaged** | Anything else, for example rules someone added by hand with `iptables -A INPUT ...` | Read only by default. Can be **adopted**, which atomically moves them into the managed chain. |
| **native nft** | nftables tables not created by iptables-nft, for example a VPN client's `inet <vendor>` table, `inet firewalld` or Docker's future nftables backend | Read only (`nft list table`), with a warning that a drop there overrides an accept in iptables |

**Hooks.** For each built-in chain that has managed rules, rulewarden keeps exactly one jump
rule at **position 1**, such as `-A INPUT -j RW-INPUT`, so managed rules are evaluated before
everyone else's. The exception is FORWARD on a host where Docker manages iptables: there the
hook goes at position 1 of `DOCKER-USER`. That is the chain Docker documents for user rules,
and Docker always jumps to it before its own forwarding rules. Hook placement is checked on
every drift scan and repaired automatically (with an audit event) if Docker or another tool
moves it.

**Emergency off-switch.** Because all managed rules hang off one hook per chain, an operator
at the console can disable rulewarden's INPUT rules instantly with
`iptables -D INPUT -j RW-INPUT`, without touching anything else. The runbook documents this.

## 4. Data model

### 4.1 Rule model (shared Go package `internal/rules`)

```text
Ruleset          { family: ipv4, backend: nft|legacy, tables: map[TableName]Table }
Table            { name: filter|nat|mangle|raw, chains: []Chain }
Chain            { name, builtin: bool, policy: ACCEPT|DROP|"-", counters, class, rules: []Rule }
Rule             { protocol?, src?, dst?, inIface?, outIface?, fragment?,   // each may be negated
                   matches: []Match, target: Target, comment?, counters, class, owner?, raw }
Match            { module: "tcp"|"udp"|"conntrack"|"multiport"|..., options: []Option }
Option           { name: "--dport", negated: bool, args: []string }   // typed by per-module schema
Target           { kind: verdict|jump|extension, name: "ACCEPT"|"RW-WEB"|"DNAT"|..., options: []Option }
ManagedState     { per table: policies map[builtin]Policy, chains []Chain (RW-* only),
                   adoptions []AdoptedRule }
```

- **Parsing** handles any line `iptables-save` can produce. Rules using modules outside the
  allowlist are kept as tokenised `raw` text so they can be displayed. Only fully modelled rules
  can be managed or adopted.
- **Rendering** emits the canonical form that `iptables-save` prints (explicit `-m tcp`, `/32`
  on host addresses, fixed option order). That keeps diffs and drift detection free of noise.
  After every apply, the *observed* canonical text is stored as the version's baseline.
- **Validation** checks each module and target option against a typed schema: ports and port
  ranges, CIDRs, interface names (15 characters, `+` wildcard), conntrack state sets, comment
  character class and length, and targets that are only valid in some tables or chains (for
  example DNAT only in `nat PREROUTING/OUTPUT` and in chains reachable only from them). It also
  checks references (every jump target exists, no loops, no deleting a chain that is still
  referenced) and the 28-character chain-name limit.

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
    DRAFT { int id PK; int user_id FK; int base_version_id FK; json managed_state; datetime updated_at }
    VERSION { int id PK; int parent_id FK; text kind; text status; json managed_state; text canonical_text; text diff_text; text comment; int author_id FK; datetime created_at }
    APPLY { text apply_id PK; int version_id FK; int requested_by FK; int rollback_seconds; datetime deadline; datetime confirmed_at; int confirmed_by FK; datetime rolled_back_at; text outcome; text reason }
    TEMPLATE { int id PK; text name; bool builtin; json params_schema; json rules; int created_by FK }
    AUDIT_EVENT { int id PK; datetime ts; int actor_id FK; text actor_ip; text type; text target; json details; blob prev_hash; blob hash }
    DRIFT_EVENT { int id PK; datetime detected_at; text scope; text diff_text; text resolution; int resolved_by FK }
    SETTING { text key PK; json value }
```

- `VERSION.kind` is one of `bootstrap`, `apply`, `revert`, `adopt`, `import` or `drift-adopt`.
  `VERSION.status` is one of `pending`, `confirmed`, `rolled_back` or `failed`.
- TOTP secrets are encrypted at rest with AES-256-GCM using a key from `RULEWARDEN_SECRET_KEY`
  (environment variable or Docker secret). Recovery codes and session IDs are stored only as
  hashes.
- `AUDIT_EVENT.hash = SHA-256(prev_hash || canonical_json(event))`. This makes deletion or
  tampering detectable, and the UI verifies the chain.

### 4.3 Executor state (its own volume)

| File | Purpose |
|---|---|
| `pending.json` | The apply in flight: `apply_id`, deadline, rendered apply payload and the **pre-validated rollback payload**. Written and fsynced *before* the kernel is touched. |
| `last-confirmed.rules` | The managed-only restore payload of the last confirmed state. Used for start-up reconciliation and break-glass recovery. |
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
    W->>W: Validate, diff vs live, lockout analysis
    U->>W: Apply (comment, timer 60s, extra confirmation if risky)
    W->>E: apply{apply_id, managed_state, rollback_seconds}
    E->>K: iptables-save (snapshot S0)
    E->>E: Re-validate, check ownership, render P1 (new) and R0 (rollback)
    E->>K: iptables-restore --test --noflush P1 and R0
    E->>E: Write pending.json (fsync) with deadline
    E->>K: iptables-restore --noflush P1 (atomic)
    E->>K: iptables-save and verify managed part == expected
    E-->>W: applied{deadline, observed canonical text}
    W-->>U: Countdown + Confirm button (all users see a "pending apply" banner)
    alt Confirmed in time (a new request reaches the server through the new rules)
        U->>W: Confirm
        W->>E: confirm{apply_id}
        E->>E: Write last-confirmed.rules and rules.v4, delete pending.json
        E-->>W: confirmed
    else Deadline passes / browser gone / SIGTERM / executor restart
        E->>K: iptables-restore --noflush R0 (atomic)
        E->>E: Verify, delete pending.json, record outcome
        W->>W: Next poll: version marked rolled_back + audit event
    end
    E->>K: Phase 2: delete obsolete, now-unreferenced RW-* chains (separate transaction)
```

Notes:

- `iptables-restore --test` only checks syntax. It does **not** catch kernel-side errors such as
  a missing jump target or a busy chain (verified on iptables 1.8.11 with nf_tables). Those are
  caught by rulewarden's own reference checks. If one slips through, the real apply fails
  **atomically** and nothing changes. See [ADR-0003](adr/0003-apply-and-rollback.md).
- Chain deletion happens in a second transaction, because on nf_tables a chain cannot be deleted
  in the same batch that removes the last jump to it. A failed phase 2 only leaves an empty,
  unreferenced chain behind. It does not change behaviour.
- Rollback restores only the **managed state**. Docker rules added during the timer window
  (for example a container that started) are left alone.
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
| Hook missing or moved | Docker restart reinserted its jumps above ours | **Auto-repair** (move the hook back to position 1), audited. Can be turned off. |
| Managed chain changed | Someone ran `iptables -A RW-INPUT ...` by hand | Banner shows a diff. An operator can **adopt** it (record it as a new version) or **discard** it (re-apply the last version through the normal apply flow). |
| Unmanaged rule changed | Manual `iptables -I INPUT ...` | Info notice, offered for adoption |
| Foreign change | Docker added a container's DNAT | Info only, collapsed by default |
| Native nft table changed | VPN client reconnected | Info only |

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

## 6. Executor protocol

- Transport: Unix stream socket `/run/rulewarden/executor.sock` on a volume shared only with
  web. Mode `0660`, owned by the web uid. The executor checks `SO_PEERCRED` and accepts only
  that uid.
- Framing: one JSON request and one JSON response per connection. Requests are capped at
  1 MiB. Each request carries a protocol version `"v": 1`.

| Op | Request | Response |
|---|---|---|
| `status` | — | backend, iptables version, persistence mode, pending apply (if any), executor version |
| `snapshot` | `{counters: bool}` | raw `iptables-save` text, native nft table list and texts, timestamp |
| `apply` | `{apply_id, actor, managed_state, adoptions, rollback_seconds}` | `{deadline, observed_text}` or a structured error |
| `confirm` | `{apply_id, actor}` | `{confirmed_at, persisted: bool}` |
| `rollback` | `{apply_id, actor, reason}` | `{rolled_back_at}` |

The executor enforces `rollback_seconds` within [15, 600]. There is no way to apply without a timer.

## 7. Deployment

```text
docker-compose.yml
├── rulewarden-executor   network_mode: host, cap_drop: [ALL], cap_add: [NET_ADMIN] (+NET_RAW only for legacy),
│                         read_only: true, security_opt: [no-new-privileges:true], user: root,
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
  `ManagedState` → payload interface. The ownership model maps onto an `inet rulewarden` table.
