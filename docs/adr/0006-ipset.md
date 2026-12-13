# ADR-0006 — Managed IPv4 address sets and groups

- **Status** Proposed
- **Date** 2026-12-13

## Context

Changing one host or group can affect many rules even if the rule text stays the same.
The [apply and rollback design](0003-apply-and-rollback.md) relies on validating both
directions before committing changes. The iptables set match requires its set to exist at
validation time. iptables and ipset have separate commit points.

## Options considered

- Expand a named object into individual rules. This multiplies rule counts when both ends
  are groups and makes it hard to recover the original names from live state.
- Flush and refill a live set. Packets can observe an empty or partly populated list.
- Build a complete replacement and use [ipset swap](https://ipset.netfilter.org/ipset.man.html).
  The old contents remain available under a temporary name.

## Decision

Use the third option. Manage static IPv4 `hash:net` sets and `list:set` groups of those sets.
A one-member address set represents a named host. Allow [set matches](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)
in either direction with optional negation. Keep external matches opaque. Reserve the
`RWSET-` namespace for this executor and `rwstage-` for temporary copies. Other tools
must neither write these sets nor include them in their own lists. Names, canonical
membership and types are validated at the executor. The web service cannot submit
ipset commands or choose temporary names.

Keep the default executor at `NET_ADMIN`. The packaged iptables set extension also
needs `NET_RAW` on nft hosts. Testing the production image confirmed that listing
the inventory succeeds with only `NET_ADMIN`, while `iptables-restore --test` fails
when it tries to open the set socket. Opt in through `docker-compose.ipset.yml`.
The legacy overlay already supplies this capability. The executor checks its
effective capabilities before staging changes and the web service retains none.

Drafts carry a base hash per changed set and the desired membership or a deletion.
Reject dangling references, changes of type, nested lists, duplicate entries and networks
with host bits. Limit managed state to 128 sets and 8,192 entries in total. Follow
members through groups for lockout analysis and the existing tool ownership policy.
Treat membership changes as managed drift even when no chain changed.

1. Check freshness, references, owner acknowledgements and rollback rules. Journal the
   base snapshot and random staging names before any write.
2. Create and populate temporary sets, address sets first. Rename new sets and swap
   replacements. Allow only one swap affecting active rules, with no rule changes in
   that apply. New sets can accompany the rules that first reference them.
3. Test and commit the iptables payload, read back the changed objects, then arm the
   existing timer. Roll back partial staging on failure.
4. On rollback, restore rules first, reverse swaps using the journalled base membership
   and remove new sets. Clean up groups before their members. Keep the journal for
   retry if set recovery fails. On confirmation, omit scheduled deletions from the
   persisted state and clear the journal before destroying unused sets and old copies.

Store typed create and add records as comments in snapshots and the hashed boot file.
The [boot plugin](../../scripts/12-rulewarden-ipset) restores only these records before
`15-ip4tables` on a clean boot. Gate boot persistence on its presence. The executor
can recreate missing sets before restoring confirmed chains on startup. Leave a
partially changed live inventory for drift review.

## Consequences

A multi-object edit or revert involving several active swaps may require separate
drafts. No global flush or inventory restore is allowed. An interrupted cleanup after
confirmation can leave unused sets behind. A reserved name with unsupported options
requires operator attention to avoid losing data. The host needs the ipset kernel
modules and, for early boot persistence, the helper described in the [setup guide](../../README.md#ip-sets).

Unit tests simulate partial restores, ownership checks, missing rollback copies and
restarts. The integration test exercises real sets and set matches in a disposable
Linux network namespace.
