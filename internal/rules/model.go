// Package rules holds rulewarden's typed model of an iptables ruleset, together with the
// parser, canonical renderer, validator and restore-payload builder shared by the web
// service and the privileged executor.
//
// The executor re-validates everything with this same package, so it must never trust
// input that did not pass through Parse/Validate.
package rules

// Family is the address family. Only IPv4 is supported in v1; the field exists so
// ip6tables can be added without changing the model.
type Family string

const FamilyIPv4 Family = "ipv4"

// Built-in tables and chains rulewarden knows about.
var BuiltinChains = map[string][]string{
	"filter":   {"INPUT", "FORWARD", "OUTPUT"},
	"nat":      {"PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"},
	"mangle":   {"PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"},
	"raw":      {"PREROUTING", "OUTPUT"},
	"security": {"INPUT", "FORWARD", "OUTPUT"},
}

// IsBuiltin reports whether chain is a built-in chain of table.
func IsBuiltin(table, chain string) bool {
	for _, c := range BuiltinChains[table] {
		if c == chain {
			return true
		}
	}
	return false
}

// MaxChainNameLen is the longest chain name iptables accepts (XT_EXTENSION_MAXNAMELEN-1).
const MaxChainNameLen = 28

// ManagedPrefix marks chains owned by rulewarden.
const ManagedPrefix = "RW-"

// Ruleset is a parsed iptables-save document.
type Ruleset struct {
	IPSets IPSets   `json:"ipsets,omitempty"`
	Family Family   `json:"family"`
	Tables []*Table `json:"tables"`
}

// Table is one "*table ... COMMIT" section. Chains keep iptables-save order:
// declared chains in declaration order.
type Table struct {
	Name   string   `json:"name"`
	Chains []*Chain `json:"chains"`
}

// Counters are packet/byte counters. They are informational only and never affect
// canonical text, hashing or diffs.
type Counters struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// Chain is a built-in or user-defined chain.
type Chain struct {
	Name     string   `json:"name"`
	Builtin  bool     `json:"builtin"`
	Policy   string   `json:"policy,omitempty"` // "ACCEPT" or "DROP" for built-ins; empty for user chains
	Counters Counters `json:"counters"`
	Rules    []*Rule  `json:"rules"`
	Owner    Owner    `json:"owner"` // set by the owners classifier; ignored by validation
}

// Value is a negatable scalar such as "-s 192.0.2.0/24" or "! -i docker0".
type Value struct {
	Negated bool   `json:"negated,omitempty"`
	Value   string `json:"value"`
}

// Option is one option of a match or target, for example {Name:"--dport", Args:["22"]}
// or {Name:"--ctstate", Args:["RELATED,ESTABLISHED"]}. Negated means "! --opt".
type Option struct {
	Name    string   `json:"name"`
	Negated bool     `json:"negated,omitempty"`
	Args    []string `json:"args,omitempty"`
}

// Match is one "-m module [options]" group. Options keep their original order.
type Match struct {
	Module  string   `json:"module"`
	Options []Option `json:"options,omitempty"`
}

// Target is the "-j NAME [options]" (or "-g NAME") part of a rule.
type Target struct {
	Name    string   `json:"name"`
	Goto    bool     `json:"goto,omitempty"` // -g instead of -j
	Options []Option `json:"options,omitempty"`
}

// Rule is one "-A CHAIN ..." line.
//
// Field order in canonical text (matches iptables-save): -s -d -i -o -p -f, then matches in
// order, then -j/-g with target options.
//
// If any match module or target is not described by the schema, Modelled is false and Raw
// holds the exact rule specification (everything after "-A CHAIN ") so it can be displayed
// and re-emitted byte-for-byte. Unmodelled rules can be moved or deleted, but not edited
// field by field.
type Rule struct {
	Source   *Value   `json:"source,omitempty"`
	Dest     *Value   `json:"dest,omitempty"`
	InIface  *Value   `json:"in_iface,omitempty"`
	OutIface *Value   `json:"out_iface,omitempty"`
	Protocol *Value   `json:"protocol,omitempty"`
	Fragment *Value   `json:"fragment,omitempty"` // Value unused; presence means -f, Negated means ! -f
	Matches  []Match  `json:"matches,omitempty"`
	Target   *Target  `json:"target,omitempty"` // nil: rule has no target (counts only)
	Counters Counters `json:"counters"`
	Modelled bool     `json:"modelled"`
	Raw      string   `json:"raw,omitempty"`
	Owner    Owner    `json:"owner"`
}

// Comment returns the rule's "-m comment --comment" text, if any.
func (r *Rule) Comment() string {
	for _, m := range r.Matches {
		if m.Module != "comment" {
			continue
		}
		for _, o := range m.Options {
			if o.Name == "--comment" && len(o.Args) == 1 {
				return o.Args[0]
			}
		}
	}
	return ""
}

// OwnerKind says who owns a chain or rule, which decides its protection level.
type OwnerKind string

const (
	OwnerRulewarden OwnerKind = "rulewarden" // RW-* chains and their hook rules
	OwnerUnowned    OwnerKind = "unowned"    // policies, hand-made rules and chains
	OwnerTool       OwnerKind = "tool"       // Docker, ufw, fail2ban, ...: locked by default
)

// Owner identifies the owner. Name is the tool for OwnerTool ("docker", "ufw", ...).
type Owner struct {
	Kind OwnerKind `json:"kind,omitempty"`
	Name string    `json:"name,omitempty"`
}

// ChangeOp is a per-chain operation in a ChangeSet.
type ChangeOp string

const (
	OpCreate    ChangeOp = "create"     // new user chain with Desired contents
	OpReplace   ChangeOp = "replace"    // full replacement of an existing chain's rules (and policy for built-ins)
	OpDelete    ChangeOp = "delete"     // delete a user chain (flushed in phase 1, -X in phase 2)
	OpSetPolicy ChangeOp = "set-policy" // change only a built-in chain's policy
)

// ChainChange is one touched chain in a draft.
type ChainChange struct {
	Table    string   `json:"table"`
	Chain    string   `json:"chain"`
	Op       ChangeOp `json:"op"`
	BaseHash string   `json:"base_hash,omitempty"` // ChainHash of the chain when the draft was based; empty for create
	Desired  *Chain   `json:"desired,omitempty"`   // for create and replace
	Policy   string   `json:"policy,omitempty"`    // for set-policy
}

// ChangeSet is a draft: the list of chains it touches. Untouched chains are never written.
type ChangeSet struct {
	IPSets    []IPSetChange `json:"ipsets,omitempty"`
	Family    Family        `json:"family"`
	Changes   []ChainChange `json:"changes"`
	OwnerAcks []string      `json:"owner_acks,omitempty"` // tool owners the user explicitly acknowledged
}

// Table returns the named table or nil.
func (rs *Ruleset) Table(name string) *Table {
	for _, t := range rs.Tables {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// Chain returns the named chain or nil.
func (t *Table) Chain(name string) *Chain {
	if t == nil {
		return nil
	}
	for _, c := range t.Chains {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// Lookup returns table/chain or nil.
func (rs *Ruleset) Lookup(table, chain string) *Chain {
	return rs.Table(table).Chain(chain)
}

// LiveTables are the tables rulewarden shows and edits. ParseLive makes sure each exists.
var LiveTables = []string{"filter", "nat", "mangle", "raw"}

// ParseLive parses iptables-save output from the kernel. With the nf_tables backend a table
// (or one of its built-in chains) only exists once something uses it, so a fresh host may
// have no filter table at all. ParseLive adds every missing built-in chain of LiveTables as
// an empty chain with policy ACCEPT, which is exactly how the kernel behaves without it.
// Use Parse, not ParseLive, where the text must round-trip byte for byte.
func ParseLive(text string) (*Ruleset, error) {
	rs, err := Parse(text)
	if err != nil {
		return nil, err
	}
	EnsureBuiltins(rs)
	return rs, nil
}

// EnsureBuiltins adds the missing built-in chains of LiveTables to rs (see ParseLive).
func EnsureBuiltins(rs *Ruleset) {
	for _, tn := range LiveTables {
		t := rs.Table(tn)
		if t == nil {
			t = &Table{Name: tn}
			rs.Tables = append(rs.Tables, t)
		}
		var builtins, others, missing []*Chain
		for _, c := range t.Chains {
			if c.Builtin {
				builtins = append(builtins, c)
			} else {
				others = append(others, c)
			}
		}
		for _, cn := range BuiltinChains[tn] {
			if t.Chain(cn) == nil {
				missing = append(missing, &Chain{Name: cn, Builtin: true, Policy: "ACCEPT"})
			}
		}
		if len(missing) == 0 {
			continue
		}
		t.Chains = append(append(builtins, missing...), others...)
	}
}
