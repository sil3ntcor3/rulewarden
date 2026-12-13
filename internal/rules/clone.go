package rules

import "slices"

// Clone returns a deep copy of rs.
func (rs *Ruleset) Clone() *Ruleset {
	if rs == nil {
		return nil
	}
	out := &Ruleset{IPSets: rs.IPSets.Clone(), Family: rs.Family, Tables: make([]*Table, len(rs.Tables))}
	for i, t := range rs.Tables {
		out.Tables[i] = t.Clone()
	}
	return out
}

// Clone returns a deep copy of t.
func (t *Table) Clone() *Table {
	if t == nil {
		return nil
	}
	out := &Table{Name: t.Name, Chains: make([]*Chain, len(t.Chains))}
	for i, c := range t.Chains {
		out.Chains[i] = c.Clone()
	}
	return out
}

// Clone returns a deep copy of c.
func (c *Chain) Clone() *Chain {
	if c == nil {
		return nil
	}
	out := *c
	out.Rules = make([]*Rule, len(c.Rules))
	for i, r := range c.Rules {
		out.Rules[i] = r.Clone()
	}
	return &out
}

// Clone returns a deep copy of r.
func (r *Rule) Clone() *Rule {
	if r == nil {
		return nil
	}
	out := *r
	out.Source = cloneValue(r.Source)
	out.Dest = cloneValue(r.Dest)
	out.InIface = cloneValue(r.InIface)
	out.OutIface = cloneValue(r.OutIface)
	out.Protocol = cloneValue(r.Protocol)
	out.Fragment = cloneValue(r.Fragment)
	if r.Matches != nil {
		out.Matches = make([]Match, len(r.Matches))
		for i, m := range r.Matches {
			out.Matches[i] = Match{Module: m.Module, Options: cloneOptions(m.Options)}
		}
	}
	if r.Target != nil {
		t := *r.Target
		t.Options = cloneOptions(r.Target.Options)
		out.Target = &t
	}
	return &out
}

func cloneValue(v *Value) *Value {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func cloneOptions(opts []Option) []Option {
	if opts == nil {
		return nil
	}
	out := make([]Option, len(opts))
	for i, o := range opts {
		out[i] = Option{Name: o.Name, Negated: o.Negated, Args: slices.Clone(o.Args)}
	}
	return out
}
