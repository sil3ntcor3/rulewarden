package executor

import (
	"sort"

	"github.com/sil3ntcor3/rulewarden/internal/diff"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// RequiredAcks returns the tool owners whose rules or chains a change set modifies. base and
// desired must both be classified. Rulewarden hooks (even inside DOCKER-USER) and unowned
// rules never require an acknowledgement; creating or deleting a tool-named chain, or adding,
// removing, modifying or moving a tool-owned rule, does.
func RequiredAcks(base, desired *rules.Ruleset, cs rules.ChangeSet) []string {
	_, need := affectedRules(base, cs)
	for _, ch := range cs.Changes {
		b := base.Lookup(ch.Table, ch.Chain)
		d := desired.Lookup(ch.Table, ch.Chain)
		for _, c := range []*rules.Chain{b, d} {
			if c != nil && !c.Builtin && c.Owner.Kind == rules.OwnerTool && (ch.Op == rules.OpCreate || ch.Op == rules.OpDelete) {
				need[c.Owner.Name] = true
			}
		}
		if ch.Op == rules.OpSetPolicy {
			continue // policies are unowned
		}
		for _, l := range diff.Chains(ch.Table, b, d).Lines {
			if l.Kind == diff.Unchanged {
				continue
			}
			if l.OldIndex > 0 && b != nil {
				if o := b.Rules[l.OldIndex-1].Owner; o.Kind == rules.OwnerTool {
					need[o.Name] = true
				}
			}
			if l.NewIndex > 0 && d != nil {
				if o := d.Rules[l.NewIndex-1].Owner; o.Kind == rules.OwnerTool {
					need[o.Name] = true
				}
			}
		}
	}
	out := make([]string, 0, len(need))
	for k := range need {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// missingAcks returns required owners not acknowledged.
func missingAcks(required, acks []string) []string {
	have := map[string]bool{}
	for _, a := range acks {
		have[a] = true
	}
	var miss []string
	for _, r := range required {
		if !have[r] {
			miss = append(miss, r)
		}
	}
	return miss
}
