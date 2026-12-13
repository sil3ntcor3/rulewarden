package rules

import "fmt"

// ApplyChangeSet returns a deep copy of base with cs applied, plus every problem found.
//
// Each change is checked against base: create needs a chain that does not exist yet;
// replace, delete and set-policy need one that does, and their BaseHash must equal
// ChainHash of the chain in base (a mismatch is reported with Path
// "conflict:<table>/<chain>"). Delete is for user chains only and is refused while a
// remaining chain still jumps to it; set-policy is for built-in chains only. Replacing a
// built-in chain also applies Desired.Policy (an empty policy keeps the current one).
//
// The result is then validated: chain structure, references, loops and hook placement
// across the whole ruleset, and full schema validation of the rules in created and
// replaced chains. Two exceptions keep live rules editable: a rule that renders exactly
// like a rule of the same table in base is only checked for line safety and placement,
// and an unmodelled rule must be one that already exists in that table of base (it can
// be moved or deleted, never introduced).
//
// The returned ruleset is nil only when base is nil.
func ApplyChangeSet(base *Ruleset, cs ChangeSet) (*Ruleset, []Issue) {
	if base == nil {
		return nil, []Issue{{Path: "", Msg: "base ruleset is missing"}}
	}
	out := base.Clone()
	issues := out.IPSets.apply(cs.IPSets)
	if cs.Family != "" && cs.Family != FamilyIPv4 {
		issues = append(issues, Issue{Path: "family", Msg: fmt.Sprintf("family %q is not supported; only ipv4", cs.Family)})
	}
	touched := map[string]bool{} // "table/chain" of created and replaced chains
	deleted := map[string]bool{} // "table/chain" of deleted chains
	seen := map[string]bool{}
	for _, ch := range cs.Changes {
		key := ch.Table + "/" + ch.Chain
		if seen[key] {
			issues = append(issues, Issue{Path: key, Msg: "chain is changed more than once in this draft"})
			continue
		}
		seen[key] = true
		iss := applyChange(base, out, ch)
		issues = append(issues, iss...)
		if len(iss) > 0 {
			continue
		}
		switch ch.Op {
		case OpCreate, OpReplace:
			touched[key] = true
		case OpDelete:
			deleted[key] = true
		}
	}
	issues = append(issues, danglingRefs(out, deleted)...)

	baseRules := map[string]map[string]bool{} // table -> rendered rule specs in base
	for _, t := range base.Tables {
		set := map[string]bool{}
		for _, c := range t.Chains {
			for _, r := range c.Rules {
				set[RenderRule(r)] = true
			}
		}
		baseRules[t.Name] = set
	}
	var unmodelled []Issue
	vIssues := validateRuleset(out, func(table, chain string, i int, r *Rule) ruleMode {
		if !touched[table+"/"+chain] {
			return modeSkip
		}
		inBase := r != nil && baseRules[table][RenderRule(r)]
		switch {
		case r != nil && !r.Modelled && !inBase:
			unmodelled = append(unmodelled, Issue{
				Path: fmt.Sprintf("%s/%s/rules[%d]", table, chain, i),
				Msg:  "this rule uses modules or options rulewarden cannot model and is not in the live ruleset; such rules can be moved or deleted, but not created or edited",
			})
			return modeLenient
		case inBase:
			return modeLenient
		}
		return modeStrict
	})
	issues = append(issues, unmodelled...)
	return out, append(issues, vIssues...)
}

func applyChange(base, out *Ruleset, ch ChainChange) []Issue {
	key := ch.Table + "/" + ch.Chain
	fail := func(format string, args ...any) []Issue {
		return []Issue{{Path: key, Msg: fmt.Sprintf(format, args...)}}
	}
	if _, ok := BuiltinChains[ch.Table]; !ok {
		return fail("unknown table %q", ch.Table)
	}
	if msg := checkSafe(ch.Chain, false); msg != "" || ch.Chain == "" {
		return fail("chain name is invalid")
	}
	builtin := IsBuiltin(ch.Table, ch.Chain)
	bc := base.Lookup(ch.Table, ch.Chain)

	if ch.Op != OpCreate && bc != nil {
		if ch.BaseHash == "" {
			return fail("base_hash is required for %s", ch.Op)
		}
		if ch.BaseHash != ChainHash(ch.Table, bc) {
			return []Issue{{Path: "conflict:" + key, Msg: "the chain has changed since this draft was based on it"}}
		}
	}

	switch ch.Op {
	case OpCreate:
		if bc != nil {
			return fail("chain %s already exists", ch.Chain)
		}
		if builtin {
			return fail("%s is a built-in chain and cannot be created", ch.Chain)
		}
		if iss := checkDesired(ch, key); iss != nil {
			return iss
		}
		if ch.Desired.Policy != "" {
			return []Issue{{Path: key + ".policy", Msg: "user chains have no policy"}}
		}
		t := out.Table(ch.Table)
		if t == nil {
			t = newTable(ch.Table)
			out.Tables = append(out.Tables, t)
		}
		c := ch.Desired.Clone()
		c.Name, c.Builtin, c.Counters = ch.Chain, false, Counters{}
		t.Chains = append(t.Chains, c)

	case OpReplace:
		if bc == nil {
			return fail("chain %s does not exist", ch.Chain)
		}
		if iss := checkDesired(ch, key); iss != nil {
			return iss
		}
		c := ch.Desired.Clone()
		c.Name, c.Builtin, c.Counters = ch.Chain, builtin, bc.Counters
		if builtin {
			if c.Policy == "" {
				c.Policy = bc.Policy
			}
		} else if c.Policy != "" {
			return []Issue{{Path: key + ".policy", Msg: "user chains have no policy"}}
		}
		replaceChain(out, ch.Table, c)

	case OpDelete:
		if bc == nil {
			return fail("chain %s does not exist", ch.Chain)
		}
		if builtin {
			return fail("built-in chain %s cannot be deleted", ch.Chain)
		}
		t := out.Table(ch.Table)
		for i, c := range t.Chains {
			if c.Name == ch.Chain {
				t.Chains = append(t.Chains[:i], t.Chains[i+1:]...)
				break
			}
		}

	case OpSetPolicy:
		if bc == nil {
			return fail("chain %s does not exist", ch.Chain)
		}
		if !builtin {
			return fail("only built-in chains have a policy")
		}
		if ch.Policy != "ACCEPT" && ch.Policy != "DROP" {
			return []Issue{{Path: key + ".policy", Msg: "policy must be ACCEPT or DROP"}}
		}
		out.Lookup(ch.Table, ch.Chain).Policy = ch.Policy

	default:
		return fail("unknown operation %q", ch.Op)
	}
	return nil
}

func checkDesired(ch ChainChange, key string) []Issue {
	if ch.Desired == nil {
		return []Issue{{Path: key, Msg: fmt.Sprintf("%s needs the desired chain contents", ch.Op)}}
	}
	if ch.Desired.Name != "" && ch.Desired.Name != ch.Chain {
		return []Issue{{Path: key, Msg: fmt.Sprintf("desired chain is named %q, not %q", ch.Desired.Name, ch.Chain)}}
	}
	for i, r := range ch.Desired.Rules {
		if r == nil {
			return []Issue{{Path: fmt.Sprintf("%s/rules[%d]", key, i), Msg: "rule is missing"}}
		}
	}
	return nil
}

func replaceChain(rs *Ruleset, table string, c *Chain) {
	t := rs.Table(table)
	for i, old := range t.Chains {
		if old.Name == c.Name {
			c.Owner = pickOwner(c.Owner, old.Owner)
			t.Chains[i] = c
			return
		}
	}
}

func pickOwner(desired, old Owner) Owner {
	if desired.Kind != "" {
		return desired
	}
	return old
}

// newTable returns a table with its built-in chains at policy ACCEPT, which is what
// iptables-restore creates when a table is first used.
func newTable(name string) *Table {
	t := &Table{Name: name}
	for _, c := range BuiltinChains[name] {
		t.Chains = append(t.Chains, &Chain{Name: c, Builtin: true, Policy: "ACCEPT", Rules: []*Rule{}})
	}
	return t
}

// danglingRefs reports deleted chains that a remaining chain still jumps to.
func danglingRefs(rs *Ruleset, deleted map[string]bool) []Issue {
	if len(deleted) == 0 {
		return nil
	}
	var out []Issue
	for _, t := range rs.Tables {
		for _, c := range t.Chains {
			for i, r := range c.Rules {
				name, ok := jumpTarget(effective(r))
				if ok && deleted[t.Name+"/"+name] {
					out = append(out, Issue{
						Path: t.Name + "/" + name,
						Msg:  fmt.Sprintf("cannot delete %s: %s rule %d still jumps to it", name, c.Name, i+1),
					})
				}
			}
		}
	}
	return out
}
