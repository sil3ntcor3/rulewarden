// Package drift compares the live ruleset with the last confirmed version and classifies
// every difference (docs/architecture.md §5.3):
//
//   - ClassManaged: rulewarden-owned or unowned rules, chains and policies changed outside
//     rulewarden (for example "iptables -I INPUT ..." by hand). Shown in a banner; an
//     operator adopts or discards it.
//   - ClassHook: a jump into an RW-* chain disappeared, appeared or now has different rules
//     in front of it (for example Docker re-inserted its jumps above it on restart).
//   - ClassTool: rules or chains owned by a tool (Docker, ufw, ...) changed. Informational:
//     tools regenerate their rules all the time.
//
// Rules are split by owner, not by chain: a built-in chain such as FORWARD holds both
// unowned rules and Docker's jumps, and Docker's DOCKER-USER chain holds rulewarden's
// FORWARD hook. Both rulesets must have been classified by the owners package.
package drift

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/diff"
	"github.com/sil3ntcor3/rulewarden/internal/hooks"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// Class is the kind of a drift item.
type Class string

// Drift classes.
const (
	ClassManaged Class = "managed"
	ClassHook    Class = "hook"
	ClassTool    Class = "tool"
	// ClassOverwrite: a tool undid a tool-owned edit that rulewarden confirmed. Informational
	// for the drift banner; the user acts on it through its own notice.
	ClassOverwrite Class = "overwrite"
)

// Item is the drift of one class in one chain.
type Item struct {
	Class Class
	Table string
	Chain string
	Owner string     // the tool, for ClassTool
	Diff  diff.Chain // confirmed → live, restricted to this class's rules (full chain for hooks)
}

// Scope identifies the item across scans, for example "managed:filter/INPUT".
func (it Item) Scope() string { return string(it.Class) + ":" + it.Table + "/" + it.Chain }

// Actionable reports whether the item needs a decision (adopt or discard). Tool-owned
// drift is informational.
func (it Item) Actionable() bool { return it.Class != ClassTool && it.Class != ClassOverwrite }

// Text renders the item's diff as unified-style lines for storage and display.
func (it Item) Text() string {
	var b strings.Builder
	b.WriteString("# " + it.Table + "/" + it.Chain)
	if it.Diff.OldPolicy != it.Diff.NewPolicy && it.Diff.OldPolicy != "" && it.Diff.NewPolicy != "" {
		b.WriteString(" policy " + it.Diff.OldPolicy + " → " + it.Diff.NewPolicy)
	}
	kind := "chain"
	if it.Table == "ipset" {
		kind = "IP set"
	}
	switch it.Diff.Status {
	case diff.ChainAdded:
		b.WriteString(" (" + kind + " created)")
	case diff.ChainRemoved:
		b.WriteString(" (" + kind + " deleted)")
	}
	b.WriteString("\n")
	for _, l := range it.Diff.Lines {
		switch l.Kind {
		case diff.Added:
			b.WriteString("+ " + l.New + "\n")
		case diff.Removed:
			b.WriteString("- " + l.Old + "\n")
		case diff.Modified:
			b.WriteString("- " + l.Old + "\n+ " + l.New + "\n")
		case diff.Moved:
			if l.NewIndex > 0 {
				b.WriteString("~ " + l.New + "\n")
			}
		}
	}
	return b.String()
}

// Fingerprint identifies a set of items: adopting checks that the drift the user reviewed
// is still the drift being recorded.
func Fingerprint(items []Item) string {
	h := sha256.New()
	for _, it := range items {
		h.Write([]byte(it.Scope() + "\x00" + it.Text() + "\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// Actionable filters items to those that need a decision.
func Actionable(items []Item) []Item {
	var out []Item
	for _, it := range items {
		if it.Actionable() {
			out = append(out, it)
		}
	}
	return out
}

// Compare returns the drift from confirmed to live, ordered by table, chain and class.
//
// While DOCKER-USER does not exist live, the FORWARD hook first in FORWARD matches a
// confirmed hook first in DOCKER-USER (the boot fallback, hooks.Expected), so that state is
// not drift.
func Compare(confirmed, live *rules.Ruleset) []Item {
	confirmed = hooks.Expected(confirmed, live)
	var out []Item
	for _, d := range diff.IPSets(confirmed, live) {
		out = append(out, Item{Table: d.Table, Chain: d.Chain, Class: ClassManaged, Diff: d})
	}
	for _, k := range chainKeys(confirmed, live) {
		c, l := lookup(confirmed, k), lookup(live, k)
		out = append(out, compareChain(k.table, k.chain, c, l)...)
	}
	return out
}

func compareChain(table, name string, c, l *rules.Chain) []Item {
	var out []Item
	toolChain := isTool(c) || isTool(l)

	// Managed view: every rule not owned by a tool. A tool-owned chain's existence is the
	// tool's business, so there the managed view is just the hook rules inside it.
	mc, ml := managedView(c, toolChain), managedView(l, toolChain)
	if rules.ChainText(table, nilSafe(mc, name)) != rules.ChainText(table, nilSafe(ml, name)) || (mc == nil) != (ml == nil) {
		d := diff.Chains(table, mc, ml)
		cls := ClassManaged
		if onlyHooks(name, d) {
			cls = ClassHook
		}
		out = append(out, Item{Class: cls, Table: table, Chain: name, Diff: d})
	} else if c != nil && l != nil && hookMoved(name, c, l) {
		out = append(out, Item{Class: ClassHook, Table: table, Chain: name, Diff: diff.Chains(table, c, l)})
	}

	// Tool view: tool-owned rules, and the chain itself when a tool owns it.
	tc, tl := toolView(c, toolChain), toolView(l, toolChain)
	if (tc == nil) != (tl == nil) || rules.ChainText(table, nilSafe(tc, name)) != rules.ChainText(table, nilSafe(tl, name)) {
		out = append(out, Item{Class: ClassTool, Table: table, Chain: name, Owner: toolName(c, l), Diff: diff.Chains(table, tc, tl)})
	}
	return out
}

func isTool(c *rules.Chain) bool { return c != nil && c.Owner.Kind == rules.OwnerTool }

// isHook reports whether r is a jump into a rulewarden chain from outside one.
func isHook(chain string, r *rules.Rule) bool {
	return !strings.HasPrefix(chain, rules.ManagedPrefix) && r.Target != nil &&
		strings.HasPrefix(r.Target.Name, rules.ManagedPrefix)
}

func managedView(c *rules.Chain, toolChain bool) *rules.Chain {
	if c == nil {
		if toolChain {
			return &rules.Chain{}
		}
		return nil
	}
	v := &rules.Chain{Name: c.Name, Builtin: c.Builtin, Policy: c.Policy, Owner: c.Owner}
	for _, r := range c.Rules {
		if r.Owner.Kind != rules.OwnerTool && (!toolChain || isHook(c.Name, r)) {
			v.Rules = append(v.Rules, r)
		}
	}
	if toolChain {
		v.Policy, v.Builtin = "", false
	}
	return v
}

func toolView(c *rules.Chain, toolChain bool) *rules.Chain {
	if c == nil {
		if toolChain {
			return nil
		}
		return &rules.Chain{}
	}
	v := &rules.Chain{Name: c.Name, Owner: c.Owner}
	for _, r := range c.Rules {
		if r.Owner.Kind == rules.OwnerTool || (toolChain && !isHook(c.Name, r)) {
			v.Rules = append(v.Rules, r)
		}
	}
	return v
}

// nilSafe gives ChainText something to render; existence is compared separately.
func nilSafe(c *rules.Chain, name string) *rules.Chain {
	if c == nil {
		return &rules.Chain{Name: name}
	}
	if c.Name == "" {
		cc := *c
		cc.Name = name
		return &cc
	}
	return c
}

// onlyHooks reports whether every changed line of d is a hook rule and the policy and
// chain existence are unchanged.
func onlyHooks(chain string, d diff.Chain) bool {
	if d.Status == diff.ChainAdded || d.Status == diff.ChainRemoved || d.OldPolicy != d.NewPolicy {
		return false
	}
	hook := func(text string) bool {
		_, tgt, ok := strings.Cut(text, "-j "+rules.ManagedPrefix)
		return ok && tgt != "" && !strings.HasPrefix(chain, rules.ManagedPrefix)
	}
	changed := false
	for _, l := range d.Lines {
		if l.Kind == diff.Unchanged {
			continue
		}
		changed = true
		if (l.Old != "" && !hook(l.Old)) || (l.New != "" && !hook(l.New)) {
			return false
		}
	}
	return changed
}

// hookMoved reports whether a hook present in both chains now has different rules in front
// of it, for example because a tool inserted its own jumps above it.
func hookMoved(chain string, c, l *rules.Chain) bool {
	before := func(ch *rules.Chain) map[string]string {
		out := map[string]string{}
		var prefix []string
		for _, r := range ch.Rules {
			t := rules.RenderRule(r)
			if isHook(chain, r) {
				if _, seen := out[t]; !seen {
					out[t] = strings.Join(prefix, "\n")
				}
			}
			prefix = append(prefix, t)
		}
		return out
	}
	bc, bl := before(c), before(l)
	for h, p := range bc {
		if q, ok := bl[h]; ok && p != q {
			return true
		}
	}
	return false
}

func toolName(chains ...*rules.Chain) string {
	for _, c := range chains {
		if isTool(c) {
			return c.Owner.Name
		}
	}
	for _, c := range chains {
		if c == nil {
			continue
		}
		for _, r := range c.Rules {
			if r.Owner.Kind == rules.OwnerTool {
				return r.Owner.Name
			}
		}
	}
	return ""
}

type chainKey struct{ table, chain string }

func lookup(rs *rules.Ruleset, k chainKey) *rules.Chain {
	if rs == nil {
		return nil
	}
	return rs.Lookup(k.table, k.chain)
}

func chainKeys(a, b *rules.Ruleset) []chainKey {
	seen := map[chainKey]bool{}
	var out []chainKey
	for _, rs := range []*rules.Ruleset{a, b} {
		if rs == nil {
			continue
		}
		for _, t := range rs.Tables {
			for _, c := range t.Chains {
				k := chainKey{t.Name, c.Name}
				if !seen[k] {
					seen[k] = true
					out = append(out, k)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].table != out[j].table {
			return out[i].table < out[j].table
		}
		return out[i].chain < out[j].chain
	})
	return out
}
