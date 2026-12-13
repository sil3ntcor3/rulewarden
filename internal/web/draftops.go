package web

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// Draft editing. A draft is a rules.ChangeSet against the live ruleset it was based on. Every
// edit rewrites the touched chain's change as a whole; an edit that brings a chain back to its
// base contents removes the change.

var errChainDeleted = errors.New("this chain is deleted in your draft")

func findChange(cs *rules.ChangeSet, table, chain string) int {
	for i, ch := range cs.Changes {
		if ch.Table == table && ch.Chain == chain {
			return i
		}
	}
	return -1
}

// DraftChain returns the chain as the draft sees it (nil if absent or deleted).
func DraftChain(base *rules.Ruleset, cs *rules.ChangeSet, table, chain string) *rules.Chain {
	i := findChange(cs, table, chain)
	b := base.Lookup(table, chain)
	if i < 0 {
		return b
	}
	ch := cs.Changes[i]
	switch ch.Op {
	case rules.OpDelete:
		return nil
	case rules.OpSetPolicy:
		if b == nil {
			return nil
		}
		c := b.Clone()
		c.Policy = ch.Policy
		return c
	default:
		return ch.Desired
	}
}

// EditChain applies f to a copy of the draft's version of a chain and records the result.
func EditChain(base *rules.Ruleset, cs *rules.ChangeSet, table, chain string, f func(c *rules.Chain) error) error {
	cur := DraftChain(base, cs, table, chain)
	if cur == nil {
		if findChange(cs, table, chain) >= 0 {
			return errChainDeleted
		}
		return fmt.Errorf("chain %s does not exist in table %s", chain, table)
	}
	c := cur.Clone()
	if err := f(c); err != nil {
		return err
	}
	setChain(base, cs, table, c)
	return nil
}

// setChain records c as the draft's version of its chain.
func setChain(base *rules.Ruleset, cs *rules.ChangeSet, table string, c *rules.Chain) {
	i := findChange(cs, table, c.Name)
	b := base.Lookup(table, c.Name)
	var ch rules.ChainChange
	switch {
	case b == nil:
		ch = rules.ChainChange{Table: table, Chain: c.Name, Op: rules.OpCreate, Desired: c}
	case rules.ChainText(table, b) == rules.ChainText(table, c): // back to base: no change
		if i >= 0 {
			cs.Changes = append(cs.Changes[:i], cs.Changes[i+1:]...)
		}
		return
	case b.Builtin && equalRules(b, c): // only the policy differs
		ch = rules.ChainChange{Table: table, Chain: c.Name, Op: rules.OpSetPolicy, Policy: c.Policy, BaseHash: rules.ChainHash(table, b)}
	default:
		ch = rules.ChainChange{Table: table, Chain: c.Name, Op: rules.OpReplace, Desired: c, BaseHash: rules.ChainHash(table, b)}
	}
	if i >= 0 {
		cs.Changes[i] = ch
	} else {
		cs.Changes = append(cs.Changes, ch)
	}
}

func rulesText(c *rules.Chain) []string {
	out := make([]string, len(c.Rules))
	for i, r := range c.Rules {
		out[i] = rules.RenderRule(r)
	}
	return out
}

func equalRules(a, b *rules.Chain) bool {
	x, y := rulesText(a), rulesText(b)
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// InsertRule inserts r at 0-based position pos (clamped; -1 appends).
func InsertRule(base *rules.Ruleset, cs *rules.ChangeSet, table, chain string, pos int, r *rules.Rule) error {
	return EditChain(base, cs, table, chain, func(c *rules.Chain) error {
		if pos < 0 || pos > len(c.Rules) {
			pos = len(c.Rules)
		}
		c.Rules = append(c.Rules, nil)
		copy(c.Rules[pos+1:], c.Rules[pos:])
		c.Rules[pos] = r
		return nil
	})
}

// ReplaceRule replaces the rule at 0-based index idx.
func ReplaceRule(base *rules.Ruleset, cs *rules.ChangeSet, table, chain string, idx int, r *rules.Rule) error {
	return EditChain(base, cs, table, chain, func(c *rules.Chain) error {
		if idx < 0 || idx >= len(c.Rules) {
			return fmt.Errorf("rule %d does not exist", idx+1)
		}
		r.Counters = c.Rules[idx].Counters
		c.Rules[idx] = r
		return nil
	})
}

// DeleteRule removes the rule at 0-based index idx.
func DeleteRule(base *rules.Ruleset, cs *rules.ChangeSet, table, chain string, idx int) error {
	return EditChain(base, cs, table, chain, func(c *rules.Chain) error {
		if idx < 0 || idx >= len(c.Rules) {
			return fmt.Errorf("rule %d does not exist", idx+1)
		}
		c.Rules = append(c.Rules[:idx], c.Rules[idx+1:]...)
		return nil
	})
}

// MoveRule moves the rule at from to position to (both 0-based).
func MoveRule(base *rules.Ruleset, cs *rules.ChangeSet, table, chain string, from, to int) error {
	return EditChain(base, cs, table, chain, func(c *rules.Chain) error {
		n := len(c.Rules)
		if from < 0 || from >= n || to < 0 || to >= n {
			return fmt.Errorf("position out of range")
		}
		r := c.Rules[from]
		c.Rules = append(c.Rules[:from], c.Rules[from+1:]...)
		c.Rules = append(c.Rules[:to], append([]*rules.Rule{r}, c.Rules[to:]...)...)
		return nil
	})
}

// SetPolicy sets a built-in chain's policy.
func SetPolicy(base *rules.Ruleset, cs *rules.ChangeSet, table, chain, policy string) error {
	if policy != "ACCEPT" && policy != "DROP" {
		return fmt.Errorf("policy must be ACCEPT or DROP")
	}
	return EditChain(base, cs, table, chain, func(c *rules.Chain) error {
		if !c.Builtin {
			return fmt.Errorf("only built-in chains have a policy")
		}
		c.Policy = policy
		return nil
	})
}

var chainNameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// CreateChain adds an empty user chain.
func CreateChain(base *rules.Ruleset, cs *rules.ChangeSet, table, name string) error {
	if len(name) == 0 || len(name) > rules.MaxChainNameLen || !chainNameRE.MatchString(name) {
		return fmt.Errorf("chain names are 1–%d characters: letters, digits, _ . -", rules.MaxChainNameLen)
	}
	if rules.IsBuiltin(table, name) || name == "ACCEPT" || name == "DROP" || name == "RETURN" || name == "REJECT" {
		return fmt.Errorf("%s is a reserved name", name)
	}
	if base.Table(table) == nil {
		return fmt.Errorf("unknown table %s", table)
	}
	if i := findChange(cs, table, name); i >= 0 {
		if cs.Changes[i].Op == rules.OpDelete { // un-delete: back to the base chain
			cs.Changes = append(cs.Changes[:i], cs.Changes[i+1:]...)
			return nil
		}
		return fmt.Errorf("chain %s already exists", name)
	}
	if base.Lookup(table, name) != nil {
		return fmt.Errorf("chain %s already exists", name)
	}
	cs.Changes = append(cs.Changes, rules.ChainChange{Table: table, Chain: name, Op: rules.OpCreate, Desired: &rules.Chain{Name: name}})
	return nil
}

// DeleteChain deletes a user chain. Rules that jump to it must be removed in the same draft.
func DeleteChain(base *rules.Ruleset, cs *rules.ChangeSet, table, name string) error {
	if rules.IsBuiltin(table, name) {
		return fmt.Errorf("built-in chains cannot be deleted")
	}
	i := findChange(cs, table, name)
	b := base.Lookup(table, name)
	if b == nil {
		if i >= 0 && cs.Changes[i].Op == rules.OpCreate {
			cs.Changes = append(cs.Changes[:i], cs.Changes[i+1:]...)
			return nil
		}
		return fmt.Errorf("chain %s does not exist", name)
	}
	ch := rules.ChainChange{Table: table, Chain: name, Op: rules.OpDelete, BaseHash: rules.ChainHash(table, b)}
	if i >= 0 {
		cs.Changes[i] = ch
	} else {
		cs.Changes = append(cs.Changes, ch)
	}
	return nil
}

// TouchedKeys lists "table/chain" for every change.
func TouchedKeys(cs rules.ChangeSet) []string {
	out := make([]string, 0, cs.Count())
	for _, ch := range cs.IPSets {
		out = append(out, "ipset/"+ch.Name)
	}
	for _, ch := range cs.Changes {
		out = append(out, ch.Table+"/"+ch.Chain)
	}
	return out
}

func setMatches(sets rules.IPSets, ch rules.IPSetChange) bool {
	s, ok := sets[ch.Name]
	if ch.Desired == nil {
		return !ok
	}
	return ok && s.Type == ch.Desired.Type && slices.Equal(s.Members, ch.Desired.Members)
}

// RebaseDraft drops changes whose chain is now identical in live, and refreshes base hashes of
// the rest so that they apply on top of the new live state. Conflicting chains are reported.
func RebaseDraft(live *rules.Ruleset, cs rules.ChangeSet) (rules.ChangeSet, []string) {
	out := rules.ChangeSet{Family: cs.Family, OwnerAcks: cs.OwnerAcks}
	var conflicts []string
	for _, ch := range cs.IPSets {
		if setMatches(live.IPSets, ch) {
			continue
		}
		if hash := live.IPSets.Hash(ch.Name); ch.BaseHash != hash {
			conflicts = append(conflicts, "ipset/"+ch.Name)
			ch.BaseHash = hash
		}
		out.IPSets = append(out.IPSets, ch)
	}
	for _, ch := range cs.Changes {
		l := live.Lookup(ch.Table, ch.Chain)
		switch ch.Op {
		case rules.OpCreate:
			if l != nil {
				conflicts = append(conflicts, ch.Table+"/"+ch.Chain)
				continue
			}
		case rules.OpDelete:
			if l == nil {
				continue
			}
			ch.BaseHash = rules.ChainHash(ch.Table, l)
		default:
			if l == nil {
				conflicts = append(conflicts, ch.Table+"/"+ch.Chain)
				continue
			}
			if ch.BaseHash != rules.ChainHash(ch.Table, l) {
				conflicts = append(conflicts, ch.Table+"/"+ch.Chain)
			}
			ch.BaseHash = rules.ChainHash(ch.Table, l)
		}
		out.Changes = append(out.Changes, ch)
	}
	return out, conflicts
}

// Moving an unowned rule into rulewarden's chain (design §6.2).
var (
	ErrMoveReturn     = errors.New("RETURN rules can't be moved: inside rulewarden's chain RETURN continues the built-in chain instead of applying its policy")
	ErrMoveGoto       = errors.New("goto (-g) rules can't be moved: their return would land somewhere else")
	ErrMoveNotUnowned = errors.New("only unowned rules can be moved into rulewarden's chain")
	ErrMoveNotBuiltin = errors.New("only rules in built-in chains can be moved into rulewarden's chain")
)

// MovableIntoManaged reports why rule r of chain c can't move into rulewarden's chain, or nil.
func MovableIntoManaged(c *rules.Chain, r *rules.Rule) error {
	switch {
	case c == nil || r == nil:
		return ErrMoveNotUnowned
	case strings.HasPrefix(c.Name, rules.ManagedPrefix):
		return ErrMoveNotUnowned
	case !c.Builtin:
		return ErrMoveNotBuiltin
	case r.Owner.Kind == rules.OwnerTool || r.Owner.Kind == rules.OwnerRulewarden,
		r.Target != nil && strings.HasPrefix(r.Target.Name, rules.ManagedPrefix):
		return ErrMoveNotUnowned
	case r.Target != nil && r.Target.Goto:
		return ErrMoveGoto
	case r.Target != nil && r.Target.Name == "RETURN":
		return ErrMoveReturn
	}
	return nil
}

// MoveIntoManaged moves the rule at 0-based idx of the built-in chain into the end of
// RW-<builtin>, creating the chain and its hook in the draft when they are missing. On error
// the draft is left as it was.
func MoveIntoManaged(base *rules.Ruleset, cs *rules.ChangeSet, table, builtin string, idx int) error {
	if !validTable(table) { // the tables the UI shows, and has rulewarden chains in
		return fmt.Errorf("unknown table %s", table)
	}
	c := DraftChain(base, cs, table, builtin)
	if c == nil {
		return fmt.Errorf("chain %s does not exist in table %s", builtin, table)
	}
	if idx < 0 || idx >= len(c.Rules) {
		return fmt.Errorf("rule %d does not exist", idx+1)
	}
	if err := MovableIntoManaged(c, c.Rules[idx]); err != nil {
		return err
	}
	moved := c.Rules[idx].Clone()
	moved.Owner = rules.Owner{}
	before := len(c.Rules)
	saved := append([]rules.ChainChange(nil), cs.Changes...)
	err := func() error {
		if _, err := ensureManaged(base, cs, table, builtin); err != nil {
			return err
		}
		// The hook goes first into the built-in chain itself unless it lives in DOCKER-USER.
		at := idx + len(DraftChain(base, cs, table, builtin).Rules) - before
		if err := DeleteRule(base, cs, table, builtin, at); err != nil {
			return err
		}
		return InsertRule(base, cs, table, managedChain(builtin), -1, moved)
	}()
	if err != nil {
		cs.Changes = saved
	}
	return err
}
