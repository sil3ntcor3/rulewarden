package rules

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// Issue is one validation problem. Path locates the field, for example
// "matches[1].options[0]" from ValidateRule, or "filter/INPUT/rules[3].source" and
// "filter/RW-WEB" from ValidateRuleset. Msg is a sentence suitable for showing next to
// the corresponding form field.
type Issue struct {
	Path string `json:"path"`
	Msg  string `json:"msg"`
}

func (i Issue) String() string { return i.Path + ": " + i.Msg }

// IssuesError wraps validation issues as an error.
type IssuesError struct {
	Issues []Issue
}

func (e *IssuesError) Error() string {
	if len(e.Issues) == 0 {
		return "validation failed"
	}
	if len(e.Issues) == 1 {
		return "validation failed: " + e.Issues[0].String()
	}
	return fmt.Sprintf("validation failed: %s (and %d more)", e.Issues[0], len(e.Issues)-1)
}

func joinPath(prefix, p string) string {
	switch {
	case prefix == "":
		return p
	case p == "":
		return prefix
	case p[0] == '[':
		return prefix + p
	}
	return prefix + "." + p
}

func prefixIssues(prefix string, in []Issue) []Issue {
	for i := range in {
		in[i].Path = joinPath(prefix, in[i].Path)
	}
	return in
}

// checkSafe enforces the security-critical rule that no word of a rule contains a line
// break, carriage return, NUL or double quote (or other control characters).
func checkSafe(s string, allowQuote bool) string {
	if !utf8.ValidString(s) {
		return "must be valid UTF-8"
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\n' || c == '\r' || c == 0:
			return "must not contain line breaks or NUL characters"
		case c < 0x20 || c == 0x7f:
			return "must not contain control characters"
		case c == '"' && !allowQuote:
			return "must not contain double quotes"
		}
	}
	return ""
}

// ValidateRule checks one rule of chain in table against the schema: every field and
// option value, protocol requirements, and the placement rules that can be decided from
// the chain alone (target restrictions by table and, for built-in chains, by hook; -i
// and -o direction). Jump targets, loops and hook reachability of user chains are
// checked by ValidateRuleset.
//
// Unmodelled rules are checked by re-parsing Raw: it must be a single safe line, and the
// target it uses must be allowed in this table and chain.
func ValidateRule(table, chain string, r *Rule) []Issue {
	return validateRule(table, chain, r, true)
}

// validateRule is ValidateRule; with strict=false (rules preserved byte-for-byte from the
// live ruleset) schema value checks are skipped, but line safety and placement are not.
func validateRule(table, chain string, r *Rule, strict bool) []Issue {
	if r == nil {
		return []Issue{{Path: "", Msg: "rule is missing"}}
	}
	if !r.Modelled {
		return validateUnmodelled(table, chain, r)
	}
	v := &ruleValidator{strict: strict}
	v.safety(r)
	if len(v.issues) > 0 {
		return v.issues
	}
	if strict {
		v.generic(r)
		v.matches(r)
		v.target(r)
	}
	// Placement is decided on the text that would actually be applied.
	eff := effective(r)
	if eff == nil {
		v.add("", "rule does not render to a valid rule line")
		return v.issues
	}
	v.direction(chain, eff)
	v.issues = append(v.issues, placementIssues(table, chain, eff)...)
	return v.issues
}

func validateUnmodelled(table, chain string, r *Rule) []Issue {
	if msg := checkSafe(r.Raw, true); msg != "" {
		return []Issue{{Path: "raw", Msg: "raw rule " + msg}}
	}
	eff, err := parseRuleSpec(r.Raw)
	if err != nil {
		return []Issue{{Path: "raw", Msg: "raw rule does not parse: " + err.Error()}}
	}
	v := &ruleValidator{}
	v.direction(chain, eff)
	v.issues = append(v.issues, placementIssues(table, chain, eff)...)
	return v.issues
}

type ruleValidator struct {
	strict bool
	issues []Issue
}

func (v *ruleValidator) add(path, format string, args ...any) {
	v.issues = append(v.issues, Issue{Path: path, Msg: fmt.Sprintf(format, args...)})
}

// safety walks every string of the rule.
func (v *ruleValidator) safety(r *Rule) {
	check := func(path, what, s string) {
		if msg := checkSafe(s, !v.strict); msg != "" {
			v.add(path, "%s %s", what, msg)
		}
	}
	for _, f := range genericFields(r) {
		if f.v != nil {
			check(f.path, f.flag+" value", f.v.Value)
		}
	}
	for i, m := range r.Matches {
		mp := fmt.Sprintf("matches[%d]", i)
		check(mp+".module", "module name", m.Module)
		for j, o := range m.Options {
			op := fmt.Sprintf("%s.options[%d]", mp, j)
			check(op, "option name", o.Name)
			for k, a := range o.Args {
				check(fmt.Sprintf("%s.args[%d]", op, k), o.Name+" argument", a)
			}
		}
	}
	if t := r.Target; t != nil {
		check("target", "target name", t.Name)
		for j, o := range t.Options {
			op := fmt.Sprintf("target.options[%d]", j)
			check(op, "option name", o.Name)
			for k, a := range o.Args {
				check(fmt.Sprintf("%s.args[%d]", op, k), o.Name+" argument", a)
			}
		}
	}
}

type genericField struct {
	path, flag string
	v          *Value
	check      func(string) error
}

func genericFields(r *Rule) []genericField {
	return []genericField{
		{"source", "-s", r.Source, checkCIDR},
		{"dest", "-d", r.Dest, checkCIDR},
		{"in_iface", "-i", r.InIface, checkIface},
		{"out_iface", "-o", r.OutIface, checkIface},
		{"protocol", "-p", r.Protocol, checkProto},
	}
}

func (v *ruleValidator) generic(r *Rule) {
	for _, f := range genericFields(r) {
		if f.v == nil {
			continue
		}
		if err := f.check(f.v.Value); err != nil {
			v.add(f.path, "%s: %v", f.flag, err)
			continue
		}
		switch f.flag {
		case "-s", "-d":
			if p, _ := parseCIDR(f.v.Value); p.Bits() == 0 && f.v.Negated {
				v.add(f.path, "%s ! %s would never match", f.flag, f.v.Value)
			}
		case "-p":
			if n, _ := parseProto(f.v.Value); n == 0 && f.v.Negated {
				v.add(f.path, "! -p all would never match")
			}
		}
	}
	if r.Fragment != nil && r.Fragment.Value != "" {
		v.add("fragment", "-f takes no value")
	}
}

func ctxOf(r *Rule) *ruleCtx {
	ctx := &ruleCtx{proto: -1}
	if r.Protocol != nil {
		if n, err := parseProto(r.Protocol.Value); err == nil {
			ctx.proto, ctx.protoNeg = n, r.Protocol.Negated
		}
	}
	return ctx
}

func (v *ruleValidator) matches(r *Rule) {
	ctx := ctxOf(r)
	seen := map[string]bool{}
	for i, m := range r.Matches {
		mp := fmt.Sprintf("matches[%d]", i)
		spec := matchSpecs[m.Module]
		if spec == nil {
			v.add(mp+".module", "match module %q is not supported", m.Module)
			continue
		}
		if (m.Module == "tcp" || m.Module == "udp" || m.Module == "icmp") && seen[m.Module] {
			v.add(mp+".module", "-m %s may appear only once; combine its options", m.Module)
		}
		seen[m.Module] = true
		v.options(mp, "-m "+m.Module, spec, m.Options, ctx)
	}
}

func (v *ruleValidator) target(r *Rule) {
	t := r.Target
	if t == nil {
		return
	}
	switch {
	case t.Name == "":
		v.add("target", "target name is empty")
	case targetSpecs[t.Name] != nil:
		if t.Goto {
			v.add("target", "-g needs a user chain, not %s", t.Name)
		}
		v.options("target", t.Name, targetSpecs[t.Name], t.Options, ctxOf(r))
	case foreignTargets[t.Name]:
		v.add("target", "target %s is not supported", t.Name)
	default:
		if msg := chainNameProblem(t.Name); msg != "" {
			v.add("target", "jump target %q: %s", t.Name, msg)
		}
		if len(t.Options) > 0 {
			v.add("target.options[0]", "a jump to chain %s takes no options", t.Name)
		}
	}
}

func (v *ruleValidator) options(prefix, what string, spec *extSpec, opts []Option, ctx *ruleCtx) {
	seen := map[string]bool{}
	for j, o := range opts {
		op := fmt.Sprintf("%s.options[%d]", prefix, j)
		os := spec.lookup(o.Name)
		if os == nil {
			v.add(op, "%s does not support option %q", what, o.Name)
			continue
		}
		if seen[os.name] {
			v.add(op, "%s given twice", os.name)
		}
		seen[os.name] = true
		if o.Negated && !os.negatable {
			v.add(op, "%s cannot be negated", os.name)
		}
		if len(o.Args) != os.nargs {
			v.add(op, "%s takes %d argument(s), got %d", os.name, os.nargs, len(o.Args))
			continue
		}
		for k, a := range o.Args {
			if os.check == nil {
				continue
			}
			if err := os.check(a); err != nil {
				path := op
				if os.nargs > 1 {
					path = fmt.Sprintf("%s.args[%d]", op, k)
				}
				v.add(path, "%s: %v", os.name, err)
			}
		}
	}
	if spec.check != nil {
		canon := make([]Option, len(opts))
		for i, o := range opts {
			canon[i] = o
			if os := spec.lookup(o.Name); os != nil {
				canon[i].Name = os.name
			}
		}
		for _, msg := range spec.check(ctx, canon) {
			v.add(prefix, "%s", msg)
		}
	}
}

// direction mirrors iptables' own check: -i is meaningless in OUTPUT/POSTROUTING and -o
// in INPUT/PREROUTING.
func (v *ruleValidator) direction(chain string, r *Rule) {
	switch chain {
	case "OUTPUT", "POSTROUTING":
		if r.InIface != nil {
			v.add("in_iface", "-i cannot be used in %s", chain)
		}
	case "INPUT", "PREROUTING":
		if r.OutIface != nil {
			v.add("out_iface", "-o cannot be used in %s", chain)
		}
	}
}

// targetPlacement lists the tables (and hooks; nil means any) each target is allowed in.
var targetPlacement = map[string]struct {
	tables []string
	hooks  []string
}{
	"DNAT":       {[]string{"nat"}, []string{"PREROUTING", "OUTPUT"}},
	"REDIRECT":   {[]string{"nat"}, []string{"PREROUTING", "OUTPUT"}},
	"SNAT":       {[]string{"nat"}, []string{"POSTROUTING", "INPUT"}},
	"MASQUERADE": {[]string{"nat"}, []string{"POSTROUTING"}},
	"REJECT":     {[]string{"filter"}, []string{"INPUT", "FORWARD", "OUTPUT"}},
	"CT":         {[]string{"raw"}, nil},
	"NOTRACK":    {[]string{"raw"}, nil},
}

// placementIssues checks what can be decided from the table and, for a built-in chain,
// its hook.
func placementIssues(table, chain string, r *Rule) []Issue {
	var out []Issue
	if t := r.Target; t != nil {
		if pl, ok := targetPlacement[t.Name]; ok && !slices.Contains(pl.tables, table) {
			out = append(out, Issue{Path: "target", Msg: fmt.Sprintf("%s is only allowed in the %s table", t.Name, strings.Join(pl.tables, ", "))})
		}
		if table == "nat" && t.Name == "DROP" {
			out = append(out, Issue{Path: "target", Msg: "the nat table is not for filtering; DROP is not allowed there"})
		}
	}
	if IsBuiltin(table, chain) {
		out = append(out, hookIssues([]string{chain}, r)...)
	}
	return out
}

// hookIssues checks a rule against the built-in hooks its chain is reachable from.
func hookIssues(hooks []string, r *Rule) []Issue {
	var out []Issue
	bad := func(allowed []string) []string {
		var b []string
		for _, h := range hooks {
			if !slices.Contains(allowed, h) {
				b = append(b, h)
			}
		}
		return b
	}
	report := func(path, what string, allowed []string) {
		if b := bad(allowed); len(b) > 0 {
			out = append(out, Issue{Path: path, Msg: fmt.Sprintf("%s is only allowed in %s, but this chain is reached from %s",
				what, strings.Join(allowed, ", "), strings.Join(b, ", "))})
		}
	}
	if t := r.Target; t != nil {
		if pl, ok := targetPlacement[t.Name]; ok && pl.hooks != nil {
			report("target", t.Name, pl.hooks)
		}
		if t.Name == "TCPMSS" && has(t.Options, "--clamp-mss-to-pmtu") {
			report("target", "TCPMSS --clamp-mss-to-pmtu", []string{"FORWARD", "OUTPUT", "POSTROUTING"})
		}
	}
	for i, m := range r.Matches {
		mp := fmt.Sprintf("matches[%d]", i)
		switch m.Module {
		case "mac":
			report(mp, "-m mac", []string{"PREROUTING", "INPUT", "FORWARD"})
		case "addrtype":
			if has(m.Options, "--limit-iface-in") {
				report(mp, "--limit-iface-in", []string{"PREROUTING", "INPUT", "FORWARD"})
			}
			if has(m.Options, "--limit-iface-out") {
				report(mp, "--limit-iface-out", []string{"POSTROUTING", "OUTPUT", "FORWARD"})
			}
		}
	}
	return out
}

// builtinChainNames are reserved: no user chain may use them in any table.
var builtinChainNames = map[string]bool{
	"INPUT": true, "OUTPUT": true, "FORWARD": true, "PREROUTING": true, "POSTROUTING": true,
}

// chainNameProblem returns why name is not a valid user chain name, or "".
func chainNameProblem(name string) string {
	switch {
	case name == "":
		return "chain name is empty"
	case len(name) > MaxChainNameLen:
		return fmt.Sprintf("chain name is %d characters; at most %d", len(name), MaxChainNameLen)
	case name[0] == '-' || name[0] == '!':
		return "chain name must not start with - or !"
	case builtinChainNames[name]:
		return name + " is a built-in chain name"
	case isTargetName(name):
		return name + " is a target name"
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; !isAlnum(c) && strings.IndexByte("_.:+-", c) < 0 {
			return fmt.Sprintf("chain name contains %q; allowed are letters, digits and _ . : + -", c)
		}
	}
	return ""
}

// ruleMode says how strictly validateRuleset checks the rules of a chain.
type ruleMode int

const (
	modeStrict  ruleMode = iota // full schema validation
	modeLenient                 // preserved from the live ruleset: safety and placement only
	modeSkip                    // untouched chain: no rule-level checks
)

// ValidateRuleset checks a whole ruleset: every rule (as ValidateRule), chain names and
// policies, that every jump or goto target exists in the same table, that there are no
// jump loops, and that targets in user chains are allowed in every built-in hook the
// chain is reachable from.
func ValidateRuleset(rs *Ruleset) []Issue {
	return validateRuleset(rs, func(string, string, int, *Rule) ruleMode { return modeStrict })
}

func validateRuleset(rs *Ruleset, mode func(table, chain string, i int, r *Rule) ruleMode) []Issue {
	if rs == nil {
		return []Issue{{Path: "", Msg: "ruleset is missing"}}
	}
	var out []Issue
	if err := rs.IPSets.Validate(); err != nil {
		out = append(out, Issue{"ipset", err.Error()})
	}
	if rs.Family != "" && rs.Family != FamilyIPv4 {
		out = append(out, Issue{Path: "family", Msg: fmt.Sprintf("family %q is not supported; only ipv4", rs.Family)})
	}
	seen := map[string]bool{}
	for _, t := range rs.Tables {
		if t == nil {
			continue
		}
		if seen[t.Name] {
			out = append(out, Issue{Path: t.Name, Msg: fmt.Sprintf("table %q appears twice", t.Name)})
			continue
		}
		seen[t.Name] = true
		if _, ok := BuiltinChains[t.Name]; !ok {
			out = append(out, Issue{Path: t.Name, Msg: fmt.Sprintf("unknown table %q", t.Name)})
			continue
		}
		out = append(out, validateTable(t, mode, rs.IPSets)...)
	}
	return out
}

func validateTable(t *Table, mode func(table, chain string, i int, r *Rule) ruleMode, sets IPSets) []Issue {
	var out []Issue
	chains := map[string]*Chain{}
	for _, c := range t.Chains {
		if c == nil {
			continue
		}
		cp := t.Name + "/" + c.Name
		if chains[c.Name] != nil {
			out = append(out, Issue{Path: cp, Msg: fmt.Sprintf("chain %q appears twice", c.Name)})
			continue
		}
		chains[c.Name] = c
		out = append(out, chainIssues(t.Name, c)...)
		for i, r := range c.Rules {
			rp := fmt.Sprintf("%s/rules[%d]", cp, i)
			switch mode(t.Name, c.Name, i, r) {
			case modeStrict:
				out = append(out, prefixIssues(rp, validateRule(t.Name, c.Name, r, true))...)
			case modeLenient:
				out = append(out, prefixIssues(rp, validateRule(t.Name, c.Name, r, false))...)
			}
		}
	}
	g := buildGraph(t, chains, sets)
	out = append(out, g.refIssues...)
	out = append(out, g.loops()...)
	// Hook restrictions for user chains, based on where they are reachable from.
	reach := g.reachability()
	for _, c := range t.Chains {
		if c == nil || IsBuiltin(t.Name, c.Name) || len(reach[c.Name]) == 0 {
			continue
		}
		for i, r := range c.Rules {
			if eff := effective(r); eff != nil {
				rp := fmt.Sprintf("%s/%s/rules[%d]", t.Name, c.Name, i)
				out = append(out, prefixIssues(rp, hookIssues(reach[c.Name], eff))...)
			}
		}
	}
	return out
}

func chainIssues(table string, c *Chain) []Issue {
	cp := table + "/" + c.Name
	var out []Issue
	if msg := checkSafe(c.Name, false); msg != "" {
		return []Issue{{Path: cp, Msg: "chain name " + msg}}
	}
	builtin := IsBuiltin(table, c.Name)
	switch {
	case builtin:
		if !c.Builtin {
			out = append(out, Issue{Path: cp, Msg: c.Name + " is a built-in chain of " + table})
		}
		if c.Policy != "ACCEPT" && c.Policy != "DROP" {
			out = append(out, Issue{Path: cp + ".policy", Msg: fmt.Sprintf("policy of built-in chain %s must be ACCEPT or DROP", c.Name)})
		}
	default:
		if c.Builtin {
			out = append(out, Issue{Path: cp, Msg: fmt.Sprintf("%s is not a built-in chain of %s", c.Name, table)})
		}
		if c.Policy != "" {
			out = append(out, Issue{Path: cp + ".policy", Msg: "user chains have no policy"})
		}
		if msg := chainNameProblem(c.Name); msg != "" {
			out = append(out, Issue{Path: cp, Msg: msg})
		}
	}
	return out
}

// effective returns the rule as it would be applied: its rendered text parsed again.
// Reference, loop and placement checks use it, so hand-built fields (an option named
// "-j", a stale Target on an unmodelled rule) cannot hide a jump or a target.
func effective(r *Rule) *Rule {
	if r == nil {
		return nil
	}
	eff, err := parseRuleSpec(RenderRule(r))
	if err != nil {
		return nil
	}
	return eff
}

// jumpTarget returns the user chain a rule jumps or goes to, if any.
func jumpTarget(r *Rule) (string, bool) {
	if r == nil || r.Target == nil || r.Target.Name == "" || isTargetName(r.Target.Name) {
		return "", false
	}
	return r.Target.Name, true
}

type graph struct {
	table     string
	order     []string
	edges     map[string][]string
	refIssues []Issue
}

func buildGraph(t *Table, chains map[string]*Chain, sets IPSets) *graph {
	g := &graph{table: t.Name, edges: map[string][]string{}}
	for _, c := range t.Chains {
		if c == nil || chains[c.Name] != c {
			continue
		}
		g.order = append(g.order, c.Name)
		for i, r := range c.Rules {
			eff := effective(r)
			for _, name := range SetReferences(eff) {
				if _, ok := sets[name]; ManagedSet(name) && !ok {
					path := fmt.Sprintf("%s/%s/rules[%d]", t.Name, c.Name, i)
					g.refIssues = append(g.refIssues, Issue{path, fmt.Sprintf("rule %d still references missing IP set %s", i+1, name)})
				}
			}
			name, ok := jumpTarget(eff)
			if !ok {
				continue
			}
			rp := fmt.Sprintf("%s/%s/rules[%d].target", t.Name, c.Name, i)
			switch dst := chains[name]; {
			case dst == nil:
				g.refIssues = append(g.refIssues, Issue{Path: rp, Msg: fmt.Sprintf("chain %s does not exist in table %s", name, t.Name)})
			case IsBuiltin(t.Name, name):
				g.refIssues = append(g.refIssues, Issue{Path: rp, Msg: fmt.Sprintf("cannot jump to built-in chain %s", name)})
			default:
				if !slices.Contains(g.edges[c.Name], name) {
					g.edges[c.Name] = append(g.edges[c.Name], name)
				}
			}
		}
	}
	return g
}

// loops reports each jump cycle once, at the chain where it was first entered.
func (g *graph) loops() []Issue {
	const (
		white = iota
		grey
		black
	)
	color := map[string]int{}
	var stack []string
	var out []Issue
	var visit func(n string)
	visit = func(n string) {
		color[n] = grey
		stack = append(stack, n)
		for _, m := range g.edges[n] {
			switch color[m] {
			case white:
				visit(m)
			case grey:
				i := slices.Index(stack, m)
				cycle := append(slices.Clone(stack[i:]), m)
				out = append(out, Issue{Path: g.table + "/" + m, Msg: "jump loop: " + strings.Join(cycle, " -> ")})
			}
		}
		stack = stack[:len(stack)-1]
		color[n] = black
	}
	for _, n := range g.order {
		if color[n] == white {
			visit(n)
		}
	}
	return out
}

// reachability maps each chain to the built-in chains (hooks) it is reachable from.
func (g *graph) reachability() map[string][]string {
	reach := map[string][]string{}
	for _, hook := range BuiltinChains[g.table] {
		seen := map[string]bool{hook: true}
		queue := []string{hook}
		for len(queue) > 0 {
			n := queue[0]
			queue = queue[1:]
			for _, m := range g.edges[n] {
				if !seen[m] {
					seen[m] = true
					reach[m] = append(reach[m], hook)
					queue = append(queue, m)
				}
			}
		}
	}
	return reach
}

// JumpTarget returns the user chain r jumps or goes to, as the rule would be applied, if any.
func JumpTarget(r *Rule) (string, bool) { return jumpTarget(effective(r)) }

// ChainNameProblem returns why name is not a valid user chain name, or "".
func ChainNameProblem(name string) string { return chainNameProblem(name) }
