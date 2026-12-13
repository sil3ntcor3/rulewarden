// Package diff computes rule-level differences between rulesets (for the draft review,
// history and drift detection) and the three-way merge used when rolling back a chain that
// another tool modified during the confirmation window (ADR-0003).
//
// All comparisons use canonical rule text, so counters never cause differences.
package diff

import (
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// Kind classifies one line of a chain diff.
type Kind string

const (
	Unchanged Kind = "unchanged"
	Added     Kind = "added"
	Removed   Kind = "removed"
	Moved     Kind = "moved"    // same rule text, different relative position
	Modified  Kind = "modified" // a removed rule directly replaced by an added rule at the same position
)

// Line is one entry of a chain's diff, in display order.
type Line struct {
	Kind     Kind   `json:"kind"`
	OldIndex int    `json:"old_index"` // 1-based position in the old chain, 0 if none
	NewIndex int    `json:"new_index"` // 1-based position in the new chain, 0 if none
	Old      string `json:"old,omitempty"`
	New      string `json:"new,omitempty"`
}

// ChainStatus summarises a chain-level change.
type ChainStatus string

const (
	ChainSame    ChainStatus = "same"
	ChainAdded   ChainStatus = "added"
	ChainRemoved ChainStatus = "removed"
	ChainChanged ChainStatus = "changed"
)

// Chain is the diff of one chain.
type Chain struct {
	Table     string      `json:"table"`
	Chain     string      `json:"chain"`
	Status    ChainStatus `json:"status"`
	OldPolicy string      `json:"old_policy,omitempty"`
	NewPolicy string      `json:"new_policy,omitempty"`
	Owner     rules.Owner `json:"owner"`
	Lines     []Line      `json:"lines"`
}

// Changed reports whether the chain differs at all.
func (c Chain) Changed() bool { return c.Status != ChainSame }

// Counts returns the number of added, removed, modified and moved lines.
func (c Chain) Counts() (added, removed, modified, moved int) {
	for _, l := range c.Lines {
		switch l.Kind {
		case Added:
			added++
		case Removed:
			removed++
		case Modified:
			modified++
		case Moved:
			moved++
		}
	}
	return
}

// Rulesets diffs every chain of old and new and returns only the chains that changed, in
// table order then chain order (old order first, then chains only in new).
func Rulesets(old, new *rules.Ruleset) []Chain {
	out := IPSets(old, new)
	tables := tableNames(old, new)
	for _, tn := range tables {
		ot, nt := tableOf(old, tn), tableOf(new, tn)
		for _, cn := range chainNames(ot, nt) {
			oc, nc := ot.Chain(cn), nt.Chain(cn)
			// A built-in chain that is absent (its table not loaded yet) is equivalent to an
			// empty one with policy ACCEPT: a table appearing in iptables-save is not a change.
			if rules.IsBuiltin(tn, cn) {
				if oc == nil && nc != nil {
					oc = &rules.Chain{Name: cn, Builtin: true, Policy: "ACCEPT"}
				} else if nc == nil && oc != nil {
					nc = &rules.Chain{Name: cn, Builtin: true, Policy: "ACCEPT"}
				}
			}
			d := Chains(tn, oc, nc)
			if d.Changed() {
				out = append(out, d)
			}
		}
	}
	return out
}

// Chains diffs two versions of one chain; either may be nil (chain added or removed).
func Chains(table string, old, new *rules.Chain) Chain {
	d := Chain{Table: table}
	switch {
	case old == nil && new == nil:
		d.Status = ChainSame
		return d
	case old == nil:
		d.Chain, d.Status, d.NewPolicy, d.Owner = new.Name, ChainAdded, new.Policy, new.Owner
	case new == nil:
		d.Chain, d.Status, d.OldPolicy, d.Owner = old.Name, ChainRemoved, old.Policy, old.Owner
	default:
		d.Chain, d.OldPolicy, d.NewPolicy, d.Owner = new.Name, old.Policy, new.Policy, old.Owner
	}
	d.Lines = Lines(ruleTexts(old), ruleTexts(new))
	if d.Status == "" {
		d.Status = ChainSame
		if d.OldPolicy != d.NewPolicy {
			d.Status = ChainChanged
		}
		for _, l := range d.Lines {
			if l.Kind != Unchanged {
				d.Status = ChainChanged
				break
			}
		}
	}
	return d
}

// Lines diffs two lists of canonical rule texts.
func Lines(old, new []string) []Line {
	ops := lcsOps(old, new)

	// Detect moves: a text removed in one place and added in another.
	removedAt := map[string][]int{}
	for i, op := range ops {
		if op.kind == Removed {
			removedAt[op.text] = append(removedAt[op.text], i)
		}
	}
	for i := range ops {
		if ops[i].kind != Added {
			continue
		}
		if idx := removedAt[ops[i].text]; len(idx) > 0 {
			j := idx[0]
			removedAt[ops[i].text] = idx[1:]
			ops[i].kind = Moved
			ops[i].oldIndex = ops[j].oldIndex
			ops[j].kind = "" // drop the paired removal
		}
	}

	var out []Line
	for i := 0; i < len(ops); i++ {
		op := ops[i]
		switch op.kind {
		case "":
			continue
		case Removed:
			// A removal immediately followed by an addition is shown as a modification.
			if i+1 < len(ops) && ops[i+1].kind == Added {
				n := ops[i+1]
				out = append(out, Line{Kind: Modified, OldIndex: op.oldIndex, NewIndex: n.newIndex, Old: op.text, New: n.text})
				i++
				continue
			}
			out = append(out, Line{Kind: Removed, OldIndex: op.oldIndex, Old: op.text})
		case Added:
			out = append(out, Line{Kind: Added, NewIndex: op.newIndex, New: op.text})
		case Moved:
			out = append(out, Line{Kind: Moved, OldIndex: op.oldIndex, NewIndex: op.newIndex, Old: op.text, New: op.text})
		default:
			out = append(out, Line{Kind: Unchanged, OldIndex: op.oldIndex, NewIndex: op.newIndex, Old: op.text, New: op.text})
		}
	}
	return out
}

type op struct {
	kind               Kind
	text               string
	oldIndex, newIndex int
}

// lcsOps returns an edit script (unchanged/removed/added) using a longest common
// subsequence. Chains are small (hundreds of rules), so O(n*m) is fine; inputs above
// maxLCS fall back to a positional script to bound memory.
const maxLCS = 4000

func lcsOps(a, b []string) []op {
	n, m := len(a), len(b)
	if n > maxLCS || m > maxLCS {
		return positional(a, b)
	}
	// dp[i][j] = LCS length of a[i:], b[j:]
	dp := make([][]int32, n+1)
	for i := range dp {
		dp[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	var ops []op
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			ops = append(ops, op{kind: Unchanged, text: a[i], oldIndex: i + 1, newIndex: j + 1})
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			ops = append(ops, op{kind: Removed, text: a[i], oldIndex: i + 1})
			i++
		default:
			ops = append(ops, op{kind: Added, text: b[j], newIndex: j + 1})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, op{kind: Removed, text: a[i], oldIndex: i + 1})
	}
	for ; j < m; j++ {
		ops = append(ops, op{kind: Added, text: b[j], newIndex: j + 1})
	}
	return ops
}

func positional(a, b []string) []op {
	var ops []op
	for i := 0; i < len(a) || i < len(b); i++ {
		switch {
		case i < len(a) && i < len(b) && a[i] == b[i]:
			ops = append(ops, op{kind: Unchanged, text: a[i], oldIndex: i + 1, newIndex: i + 1})
		default:
			if i < len(a) {
				ops = append(ops, op{kind: Removed, text: a[i], oldIndex: i + 1})
			}
			if i < len(b) {
				ops = append(ops, op{kind: Added, text: b[i], newIndex: i + 1})
			}
		}
	}
	return ops
}

func ruleTexts(c *rules.Chain) []string {
	if c == nil {
		return nil
	}
	out := make([]string, len(c.Rules))
	for i, r := range c.Rules {
		out[i] = rules.RenderRule(r)
	}
	return out
}

func tableOf(rs *rules.Ruleset, name string) *rules.Table {
	if rs == nil {
		return nil
	}
	return rs.Table(name)
}

func tableNames(a, b *rules.Ruleset) []string {
	seen := map[string]bool{}
	var out []string
	for _, rs := range []*rules.Ruleset{a, b} {
		if rs == nil {
			continue
		}
		for _, t := range rs.Tables {
			if !seen[t.Name] {
				seen[t.Name] = true
				out = append(out, t.Name)
			}
		}
	}
	return out
}

func chainNames(a, b *rules.Table) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range []*rules.Table{a, b} {
		if t == nil {
			continue
		}
		for _, c := range t.Chains {
			if !seen[c.Name] {
				seen[c.Name] = true
				out = append(out, c.Name)
			}
		}
	}
	return out
}

// IPSets presents set membership changes alongside the rule diffs. Compare
// unordered members in linear time, without allocating a rule LCS matrix.
func IPSets(old, new *rules.Ruleset) []Chain {
	var a, b rules.IPSets
	if old != nil {
		a = old.IPSets
	}
	if new != nil {
		b = new.IPSets
	}
	var out []Chain
	for _, ch := range a.ChangesTo(b) {
		x, y := a[ch.Name], b[ch.Name]
		d := Chain{Table: "ipset", Chain: ch.Name, Owner: rules.Owner{Kind: rules.OwnerRulewarden}, Status: ChainChanged}
		if x.Type == "" {
			d.Status = ChainAdded
		}
		if y.Type == "" {
			d.Status = ChainRemoved
		}
		if x.Type != y.Type {
			if x.Type != "" {
				d.Lines = append(d.Lines, Line{Kind: Removed, Old: x.Type})
			}
			if y.Type != "" {
				d.Lines = append(d.Lines, Line{Kind: Added, New: y.Type})
			}
		}
		before, after := map[string]bool{}, map[string]bool{}
		for _, v := range x.Members {
			before[v] = true
		}
		for _, v := range y.Members {
			after[v] = true
		}
		for _, v := range x.Members {
			if !after[v] {
				d.Lines = append(d.Lines, Line{Kind: Removed, Old: v})
			}
		}
		for _, v := range y.Members {
			if !before[v] {
				d.Lines = append(d.Lines, Line{Kind: Added, New: v})
			}
		}
		out = append(out, d)
	}
	return out
}
