package persist

import (
	"sort"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/diff"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// RestoreChangeSet returns the changes that bring live's rulewarden-owned and unowned rules,
// chains and policies back to target (history revert, drift discard). Tool-owned rules are
// runtime-only and stay as they are live, including the ones inside built-in chains (for
// example a MASQUERADE Docker added to nat POSTROUTING after target was recorded). Both
// rulesets must be classified.
//
// Per chain, target's full rule list is the starting point and the tool's changes since
// target (tool-owned rules added or removed) are replayed onto it with the same three-way
// merge a rollback uses. A rulewarden hook that was first in its chain in target is put
// first again, so a tool that re-inserted its jumps above it does not keep it there.
func RestoreChangeSet(live, target *rules.Ruleset) rules.ChangeSet {
	cs := rules.ChangeSet{Family: rules.FamilyIPv4, IPSets: live.IPSets.ChangesTo(target.IPSets)}
	target = hoistMissing(live, target)
	var deletes []rules.ChainChange
	for _, k := range unionKeys(live, target) {
		tn, cn := k[0], k[1]
		l, t := live.Lookup(tn, cn), target.Lookup(tn, cn)
		toolChain := isToolChain(l) || isToolChain(t)
		switch {
		case l == nil && t == nil:
			continue
		case toolChain && (l == nil || t == nil):
			continue // the tool's chain came or went: its business
		case l == nil:
			cs.Changes = append(cs.Changes, rules.ChainChange{Table: tn, Chain: cn, Op: rules.OpCreate, Desired: t.Clone()})
			continue
		case t == nil:
			if !l.Builtin {
				deletes = append(deletes, rules.ChainChange{Table: tn, Chain: cn, Op: rules.OpDelete, BaseHash: rules.ChainHash(tn, l)})
			}
			continue
		}
		want := MergeChain(cn, l, t, toolChain)
		if rules.ChainText(tn, want) != rules.ChainText(tn, l) {
			cs.Changes = append(cs.Changes, rules.ChainChange{Table: tn, Chain: cn, Op: rules.OpReplace, BaseHash: rules.ChainHash(tn, l), Desired: want})
		}
	}
	cs.Changes = append(cs.Changes, deletes...)
	return cs
}

// hoistMissing returns target with the rulewarden hooks of tool chains that do not exist
// live moved to the top of the built-in chain that jumps to them, as in the boot file: the
// FORWARD hook goes into FORWARD when Docker has not created DOCKER-USER yet.
func hoistMissing(live, target *rules.Ruleset) *rules.Ruleset {
	out := target.Clone()
	for _, t := range out.Tables {
		var notes []string
		gone := func(c *rules.Chain) bool { return isToolChain(c) && live.Lookup(t.Name, c.Name) == nil }
		for parent, hooks := range hoistHooks(t, gone, &notes) {
			c := t.Chain(parent)
			c.Rules = append(cloneRules(hooks), c.Rules...)
		}
	}
	return out
}

// MergeChain merges target's managed rules with live's tool-owned rules. In a tool-owned
// chain only rulewarden hooks count as managed; its policy is never touched.
func MergeChain(name string, l, t *rules.Chain, toolChain bool) *rules.Chain {
	managed := func(r *rules.Rule) bool {
		if toolChain {
			return isHookRule(name, r)
		}
		return r.Owner.Kind != rules.OwnerTool
	}
	byText := map[string]*rules.Rule{}
	var tFull, tTool, lTool []string
	for _, r := range t.Rules {
		txt := rules.RenderRule(r)
		byText[txt] = r
		tFull = append(tFull, txt)
		if !managed(r) {
			tTool = append(tTool, txt)
		}
	}
	for _, r := range l.Rules {
		txt := rules.RenderRule(r)
		if !managed(r) {
			lTool = append(lTool, txt)
			byText[txt] = r
		} else if _, ok := byText[txt]; !ok {
			byText[txt] = r
		}
	}
	merged, _ := diff.MergeRollback(tFull, tTool, lTool)
	if len(t.Rules) > 0 && isHookRule(name, t.Rules[0]) {
		first := rules.RenderRule(t.Rules[0])
		for i, txt := range merged {
			if txt == first {
				merged = append(append([]string{first}, merged[:i]...), merged[i+1:]...)
				break
			}
		}
	}
	out := l.Clone()
	if !toolChain {
		out.Policy = t.Policy
	}
	out.Rules = nil
	for _, txt := range merged {
		out.Rules = append(out.Rules, byText[txt].Clone())
	}
	return out
}

func isToolChain(c *rules.Chain) bool { return c != nil && c.Owner.Kind == rules.OwnerTool }

// isHookRule reports whether r jumps into a rulewarden chain from outside one.
func isHookRule(chain string, r *rules.Rule) bool {
	return !strings.HasPrefix(chain, rules.ManagedPrefix) && r.Target != nil &&
		strings.HasPrefix(r.Target.Name, rules.ManagedPrefix)
}

func unionKeys(a, b *rules.Ruleset) [][2]string {
	seen := map[[2]string]bool{}
	var keys [][2]string
	for _, rs := range []*rules.Ruleset{a, b} {
		for _, t := range rs.Tables {
			for _, c := range t.Chains {
				k := [2]string{t.Name, c.Name}
				if !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
			}
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i][0] != keys[j][0] {
			return keys[i][0] < keys[j][0]
		}
		return keys[i][1] < keys[j][1]
	})
	return keys
}
