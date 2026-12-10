// Package hooks finds rulewarden hook rules that are missing from their parent chain or no
// longer first in it, and checks the result of putting them back
// (docs/superpowers/specs/2026-12-10-coexistence-design.md, "Hook repair").
//
// A hook is a rule in a non-RW chain whose target is an RW-* chain. Only hooks that were
// first in their parent in the confirmed ruleset are considered: a hook the user placed
// lower is left to normal drift handling.
//
// The FORWARD hook needs care: on a Docker host it lives in DOCKER-USER, but the boot file
// puts it first in FORWARD because DOCKER-USER does not exist yet at boot (ADR-0004). A hook
// confirmed in DOCKER-USER therefore has the effective parent DOCKER-USER when that chain
// exists live and FORWARD otherwise, and a copy in the other of the two chains is a stray
// to remove. Every other hook, including one confirmed in FORWARD, stays in its confirmed
// parent.
//
// The package is pure: it reads rulesets and returns values. Rendering the repair payload is
// rules.BuildHookRepair.
package hooks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

const (
	forward    = "FORWARD"
	dockerUser = "DOCKER-USER"
	arrow      = "→"
)

// Ref names a hook: its table, its parent in the confirmed ruleset and its RW-* target.
type Ref struct {
	Table, Parent, Target string
}

// String returns "table/parent→target", for example "filter/INPUT→RW-INPUT".
func (r Ref) String() string { return r.Table + "/" + r.Parent + arrow + r.Target }

// ParseRef parses Ref.String's format. The table must be one of rules.LiveTables, the
// target an RW-* chain and the parent a valid chain outside RW-*.
func ParseRef(s string) (Ref, bool) {
	table, rest, ok := strings.Cut(s, "/")
	if !ok {
		return Ref{}, false
	}
	parent, target, ok := strings.Cut(rest, arrow)
	if !ok {
		return Ref{}, false
	}
	r := Ref{Table: table, Parent: parent, Target: target}
	known := false
	for _, t := range rules.LiveTables {
		known = known || t == table
	}
	if !known || !validChain(table, parent) || strings.HasPrefix(parent, rules.ManagedPrefix) ||
		!strings.HasPrefix(target, rules.ManagedPrefix) || target == rules.ManagedPrefix ||
		rules.ChainNameProblem(target) != "" {
		return Ref{}, false
	}
	return r, true
}

func validChain(table, name string) bool {
	return rules.IsBuiltin(table, name) || rules.ChainNameProblem(name) == ""
}

// Problem is a confirmed position-1 hook that is not first, exactly once, in its effective
// parent live.
type Problem struct {
	Ref
	Effective string      // the parent the hook belongs in live (see EffectiveParent)
	Missing   bool        // no live copy in Effective
	Below     int         // rules in front of the first live copy in Effective (0 when Missing)
	Front     string      // rendered first rule of Effective when the hook is not first, else ""
	Copies    []string    // one chain name per live copy to delete: Effective first, then the other FORWARD parent
	Rule      *rules.Rule // the hook rule, copied from confirmed
}

// Declined is a confirmed position-1 hook that is broken live but is not a repair.
type Declined struct {
	Ref
	Reason string
}

// Check compares the hooks that are first in their parent in confirmed with live and
// returns the ones to repair and the ones it declines, each sorted by Ref.String().
// A hook is looked for in its effective parent (EffectiveParent); a hook confirmed in
// DOCKER-USER is also looked for in the other of DOCKER-USER and FORWARD, where any copy is
// a stray. A hook is declined when its target chain or its effective parent does not exist
// live.
func Check(confirmed, live *rules.Ruleset) ([]Problem, []Declined) {
	if confirmed == nil || live == nil {
		return nil, nil
	}
	var ps []Problem
	var ds []Declined
	for _, t := range confirmed.Tables {
		for _, c := range t.Chains {
			if strings.HasPrefix(c.Name, rules.ManagedPrefix) || len(c.Rules) == 0 || !isHook(c.Name, c.Rules[0]) {
				continue
			}
			ref := Ref{Table: t.Name, Parent: c.Name, Target: c.Rules[0].Target.Name}
			if p, d := check(ref, c.Rules[0], live); p != nil {
				ps = append(ps, *p)
			} else if d != nil {
				ds = append(ds, *d)
			}
		}
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].String() < ps[j].String() })
	sort.Slice(ds, func(i, j int) bool { return ds[i].String() < ds[j].String() })
	return ps, ds
}

func check(ref Ref, hook *rules.Rule, live *rules.Ruleset) (*Problem, *Declined) {
	if live.Lookup(ref.Table, ref.Target) == nil {
		return nil, &Declined{Ref: ref, Reason: "target chain " + ref.Target + " does not exist live"}
	}
	eff := EffectiveParent(ref, live)
	ec := live.Lookup(ref.Table, eff)
	if ec == nil {
		return nil, &Declined{Ref: ref, Reason: "parent chain " + eff + " does not exist live"}
	}
	text := rules.RenderRule(hook)
	at := positions(ec, text)
	var stray []int
	if other := otherParent(ref, eff); other != "" {
		stray = positions(live.Lookup(ref.Table, other), text)
	}
	if len(at) == 1 && at[0] == 0 && len(stray) == 0 {
		return nil, nil
	}
	p := &Problem{Ref: ref, Effective: eff, Missing: len(at) == 0, Rule: hook.Clone()}
	if len(at) > 0 {
		p.Below = at[0]
	}
	if (len(at) == 0 || at[0] > 0) && len(ec.Rules) > 0 {
		p.Front = rules.RenderRule(ec.Rules[0])
	}
	for range at {
		p.Copies = append(p.Copies, eff)
	}
	for range stray {
		p.Copies = append(p.Copies, otherParent(ref, eff))
	}
	return p, nil
}

// EffectiveParent returns the chain ref's hook belongs in live: for a hook confirmed in
// filter DOCKER-USER, DOCKER-USER when it exists live, else FORWARD (the boot fallback);
// for every other hook, including one confirmed in FORWARD, its confirmed parent.
func EffectiveParent(ref Ref, live *rules.Ruleset) string {
	if !forwardHook(ref) {
		return ref.Parent
	}
	if live != nil && live.Lookup("filter", dockerUser) != nil {
		return dockerUser
	}
	return forward
}

// forwardHook reports whether ref is the FORWARD hook of a Docker host: confirmed in
// filter DOCKER-USER.
func forwardHook(ref Ref) bool {
	return ref.Table == "filter" && ref.Parent == dockerUser
}

// otherParent is, for a hook confirmed in DOCKER-USER, whichever of DOCKER-USER and FORWARD
// is not eff; "" for any other hook.
func otherParent(ref Ref, eff string) string {
	switch {
	case !forwardHook(ref):
		return ""
	case eff == forward:
		return dockerUser
	default:
		return forward
	}
}

// Expected returns confirmed as drift should expect it live: when DOCKER-USER does not exist
// live, a hook that is first in DOCKER-USER in confirmed is expected first in FORWARD instead
// (the boot fallback). It returns a modified clone, or confirmed itself when nothing moves.
func Expected(confirmed, live *rules.Ruleset) *rules.Ruleset {
	if confirmed == nil || live == nil || live.Lookup("filter", dockerUser) != nil {
		return confirmed
	}
	du, fw := confirmed.Lookup("filter", dockerUser), confirmed.Lookup("filter", forward)
	if du == nil || fw == nil || len(du.Rules) == 0 || !isHook(dockerUser, du.Rules[0]) {
		return confirmed
	}
	out := confirmed.Clone()
	du, fw = out.Lookup("filter", dockerUser), out.Lookup("filter", forward)
	hook := du.Rules[0]
	du.Rules = du.Rules[1:]
	fw.Rules = append([]*rules.Rule{hook}, fw.Rules...)
	return out
}

// Verify checks after, a snapshot taken once the repair for ps ran against before: each
// repaired hook is first, exactly once, in its effective parent and gone from every other
// chain it was deleted from, and every other rule of those chains kept its relative order.
// The error names the chain that differs.
func Verify(after, before *rules.Ruleset, ps []Problem) error {
	if len(ps) == 0 {
		return nil
	}
	if after == nil || before == nil {
		return fmt.Errorf("no snapshot to verify the repair against")
	}
	// Hook texts per touched chain, so the rest of each chain can be compared.
	type key struct{ table, chain string }
	hooksIn := map[key]map[string]bool{}
	var touched []key
	touch := func(k key, text string) {
		if hooksIn[k] == nil {
			hooksIn[k] = map[string]bool{}
			touched = append(touched, k)
		}
		hooksIn[k][text] = true
	}
	for _, p := range ps {
		text := rules.RenderRule(p.Rule)
		touch(key{p.Table, p.Effective}, text)
		for _, c := range p.Copies {
			touch(key{p.Table, c}, text)
		}
	}
	for _, p := range ps {
		name := p.Table + "/" + p.Effective
		c := after.Lookup(p.Table, p.Effective)
		if c == nil {
			return fmt.Errorf("%s: chain is gone after the repair", name)
		}
		if at := positions(c, rules.RenderRule(p.Rule)); len(at) != 1 || at[0] != 0 {
			return fmt.Errorf("%s: %s is not first exactly once after the repair", name, p.Target)
		}
		for _, other := range p.Copies {
			if other == p.Effective {
				continue
			}
			if n := len(positions(after.Lookup(p.Table, other), rules.RenderRule(p.Rule))); n > 0 {
				return fmt.Errorf("%s/%s: %d copies of the %s hook remain after the repair", p.Table, other, n, p.Target)
			}
		}
	}
	for _, k := range touched {
		b, a := others(before.Lookup(k.table, k.chain), hooksIn[k]), others(after.Lookup(k.table, k.chain), hooksIn[k])
		if strings.Join(b, "\n") != strings.Join(a, "\n") {
			return fmt.Errorf("%s/%s: rules other than the hook changed during the repair", k.table, k.chain)
		}
	}
	return nil
}

// others renders c's rules that are not one of hooks, in order.
func others(c *rules.Chain, hooks map[string]bool) []string {
	var out []string
	if c == nil {
		return out
	}
	for _, r := range c.Rules {
		if t := rules.RenderRule(r); !hooks[t] {
			out = append(out, t)
		}
	}
	return out
}

// positions returns the indexes of c's rules that render as text.
func positions(c *rules.Chain, text string) []int {
	var out []int
	if c == nil {
		return out
	}
	for i, r := range c.Rules {
		if rules.RenderRule(r) == text {
			out = append(out, i)
		}
	}
	return out
}

// isHook reports whether r is a jump into a rulewarden chain from outside one.
func isHook(chain string, r *rules.Rule) bool {
	return !strings.HasPrefix(chain, rules.ManagedPrefix) && r.Target != nil &&
		strings.HasPrefix(r.Target.Name, rules.ManagedPrefix)
}
