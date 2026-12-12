package drift

import (
	"slices"
	"sort"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// ToolEdit is one tool owner's part of an applied change to one chain.
type ToolEdit struct {
	Owner, Table, Chain string
	Before, After       []string // whole chain, canonical rule lines, in order
	Added, Removed      []string // this owner's tool-owned rules: after−before, before−after (multisets)
	Deleted             bool     // the edit deleted the chain (an emptied chain also has no After)
}

// ExtractToolEdits returns one ToolEdit per (owner, table, chain) among the touched chains
// whose tool-owned rules differ between before and after. Both rulesets must be
// owner-classified. The order is by table, chain, owner.
func ExtractToolEdits(before, after *rules.Ruleset, touched []rules.ChainChange) []ToolEdit {
	var out []ToolEdit
	for _, k := range touchedKeys(touched) {
		b, a := lookup(before, k), lookup(after, k)
		for _, owner := range toolOwners(b, a) {
			bo, ao := ownedLines(b, owner), ownedLines(a, owner)
			added, removed := multisetSub(ao, bo), multisetSub(bo, ao)
			if len(added) == 0 && len(removed) == 0 {
				continue
			}
			out = append(out, ToolEdit{
				Owner: owner, Table: k.table, Chain: k.chain,
				Before: chainLines(b), After: chainLines(a),
				Added: added, Removed: removed, Deleted: b != nil && a == nil,
			})
		}
	}
	return out
}

// OverwriteCheck is the result of comparing a confirmed tool edit with the live ruleset.
type OverwriteCheck struct {
	Missing   []string // Added rules with fewer live copies than in After
	Back      []string // Removed rules with more live copies than in After
	ChainGone bool     // the chain the edit left in place no longer exists
}

// Overwritten reports whether the tool undid any part of the edit.
func (c OverwriteCheck) Overwritten() bool {
	return c.ChainGone || len(c.Missing) > 0 || len(c.Back) > 0
}

// CheckOverwrite reports which parts of e are no longer true live. Only the rules the edit
// added or removed are checked; other churn in the chain is ignored. An edit that deleted
// the chain holds while the chain stays gone; if it comes back, its removed rules that are
// live again are reported in Back. Any other edit, an emptied chain included, is overwritten
// when the chain is gone.
func CheckOverwrite(e ToolEdit, live *rules.Ruleset) OverwriteCheck {
	c := lookup(live, chainKey{e.Table, e.Chain})
	if c == nil {
		return OverwriteCheck{ChainGone: !e.Deleted}
	}
	have, want := count(chainLines(c)), count(e.After)
	var res OverwriteCheck
	for _, l := range unique(e.Added) {
		if have[l] < want[l] {
			res.Missing = append(res.Missing, l)
		}
	}
	for _, l := range unique(e.Removed) {
		if have[l] > want[l] {
			res.Back = append(res.Back, l)
		}
	}
	return res
}

// Empty reports whether nothing of the edit is left to watch.
func (e ToolEdit) Empty() bool { return len(e.Added) == 0 && len(e.Removed) == 0 }

// ReduceToolEdit returns what is left of older once a newer confirmed version that changed
// the same chain has taken its part away. newerAdded and newerRemoved are the newer
// version's tool edits to that chain (all owners). A rule older added leaves Added when the
// newer version removed it, or added it again (its edit then watches it); a rule older
// removed leaves Removed when the newer version added it back, or removed it again. Counts
// matter: each newer rule takes one copy. After follows, so it stays Before plus what is
// left of the delta: a rule taken from Added loses its first copy there, a rule taken from
// Removed goes back where Before had it. changed reports whether anything was taken; older
// itself is not modified.
func ReduceToolEdit(older ToolEdit, newerAdded, newerRemoved []string) (reduced ToolEdit, changed bool) {
	newer := append(append([]string(nil), newerAdded...), newerRemoved...)
	added, removed := multisetSub(older.Added, newer), multisetSub(older.Removed, newer)
	if len(added) == len(older.Added) && len(removed) == len(older.Removed) {
		return older, false
	}
	out := older
	out.Added, out.Removed = added, removed
	out.After = append([]string(nil), older.After...)
	for _, l := range multisetSub(older.Added, added) {
		out.After = removeFirst(out.After, l)
	}
	for _, l := range multisetSub(older.Removed, removed) {
		out.After = putBack(out.After, older.Before, l)
	}
	return out, true
}

// ReapplyBase is the chain e's delta is replayed against: After with the rules e added
// taken out (the first copy of each) and the rules it removed put back where Before had
// them. Everything else in After (unowned rules, other owners' rules, rules a newer version
// took over) is in both the base and After, so a three-way merge of After onto the live
// chain with this base replays e's own delta and nothing else.
func ReapplyBase(e ToolEdit) []string {
	out := append([]string(nil), e.After...)
	for _, l := range e.Added {
		out = removeFirst(out, l)
	}
	for _, l := range e.Removed {
		out = putBack(out, e.Before, l)
	}
	return out
}

// removeFirst returns lines without the first copy of l.
func removeFirst(lines []string, l string) []string {
	if i := slices.Index(lines, l); i >= 0 {
		return slices.Delete(lines, i, i+1)
	}
	return lines
}

// putBack inserts l into lines right after the nearest rule that precedes l in before and
// is in lines, or at the top if there is none.
func putBack(lines, before []string, l string) []string {
	pos := 0
	if j := slices.Index(before, l); j >= 0 {
		for p := j - 1; p >= 0; p-- {
			if i := slices.Index(lines, before[p]); i >= 0 {
				pos = i + 1
				break
			}
		}
	}
	return slices.Insert(lines, pos, l)
}

func touchedKeys(touched []rules.ChainChange) []chainKey {
	seen := map[chainKey]bool{}
	var out []chainKey
	for _, t := range touched {
		k := chainKey{t.Table, t.Chain}
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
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

// toolOwners lists the tools that own the chain or any of its rules, sorted.
func toolOwners(chains ...*rules.Chain) []string {
	set := map[string]bool{}
	for _, c := range chains {
		if c == nil {
			continue
		}
		if isTool(c) {
			set[c.Owner.Name] = true
			continue
		}
		for _, r := range c.Rules {
			if r.Owner.Kind == rules.OwnerTool {
				set[r.Owner.Name] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for o := range set {
		out = append(out, o)
	}
	sort.Strings(out)
	return out
}

// ownedLines renders the rules of c that belong to owner, by the same rule as toolView.
func ownedLines(c *rules.Chain, owner string) []string {
	if c == nil {
		return nil
	}
	var out []string
	for _, r := range c.Rules {
		switch {
		case isTool(c):
			if c.Owner.Name == owner && !isHook(c.Name, r) {
				out = append(out, rules.RenderRule(r))
			}
		case r.Owner.Kind == rules.OwnerTool && r.Owner.Name == owner:
			out = append(out, rules.RenderRule(r))
		}
	}
	return out
}

func chainLines(c *rules.Chain) []string {
	if c == nil {
		return nil
	}
	out := make([]string, 0, len(c.Rules))
	for _, r := range c.Rules {
		out = append(out, rules.RenderRule(r))
	}
	return out
}

func count(lines []string) map[string]int {
	m := map[string]int{}
	for _, l := range lines {
		m[l]++
	}
	return m
}

func unique(lines []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range lines {
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	return out
}

// multisetSub returns a−b as a multiset, keeping a's order.
func multisetSub(a, b []string) []string {
	left := count(b)
	var out []string
	for _, l := range a {
		if left[l] > 0 {
			left[l]--
			continue
		}
		out = append(out, l)
	}
	return out
}
