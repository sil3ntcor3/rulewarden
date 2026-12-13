package rules

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Input limits enforced by Parse.
const (
	MaxInputBytes = 1 << 20 // 1 MiB
	MaxInputLines = 20000
)

// ParseError is a problem in iptables-save text. Line is 1-based; 0 means the input as
// a whole (for example, it is too large).
type ParseError struct {
	Line int
	Msg  string
}

func (e *ParseError) Error() string {
	if e.Line == 0 {
		return e.Msg
	}
	return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
}

func perr(line int, format string, args ...any) *ParseError {
	return &ParseError{Line: line, Msg: fmt.Sprintf(format, args...)}
}

// Parse parses iptables-save output, with or without -c counters, into a Ruleset.
//
// Every rule's Raw is set to its exact specification text. Rules that use match modules,
// options or targets outside the schema are parsed heuristically and marked
// Modelled=false. Parse checks structure only; use ValidateRuleset for semantics.
func Parse(text string) (*Ruleset, error) {
	if len(text) > MaxInputBytes {
		return nil, perr(0, "input is %d bytes; the limit is %d", len(text), MaxInputBytes)
	}
	lines := strings.Split(text, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > MaxInputLines {
		return nil, perr(0, "input has %d lines; the limit is %d", len(lines), MaxInputLines)
	}
	p := &docParser{rs: &Ruleset{Family: FamilyIPv4, Tables: []*Table{}}}
	for i, line := range lines {
		if err := p.line(i+1, line); err != nil {
			return nil, err
		}
	}
	if p.table != nil {
		return nil, perr(p.tableLine, "table %q is not terminated by COMMIT", p.table.Name)
	}
	if err := p.rs.IPSets.Validate(); err != nil {
		return nil, perr(0, "%v", err)
	}
	return p.rs, nil
}

type docParser struct {
	rs        *Ruleset
	table     *Table
	tableLine int
}

func (p *docParser) line(n int, line string) error {
	if !utf8.ValidString(line) {
		return perr(n, "invalid UTF-8")
	}
	if i := strings.IndexAny(line, "\r\x00"); i >= 0 {
		return perr(n, "control character %q is not allowed", line[i])
	}
	l := strings.Trim(line, " \t")
	if strings.HasPrefix(l, setMarker) {
		if p.rs.IPSets == nil {
			p.rs.IPSets = IPSets{}
		}
		if err := p.rs.IPSets.parseLine(strings.TrimPrefix(l, setMarker)); err != nil {
			return perr(n, "%v", err)
		}
		return nil
	}
	if l == "" || l[0] == '#' {
		return nil
	}
	switch {
	case l[0] == '*':
		return p.startTable(n, l[1:])
	case l == "COMMIT":
		if p.table == nil {
			return perr(n, "COMMIT outside a table")
		}
		p.table = nil
		return nil
	case l[0] == ':':
		return p.chainDecl(n, l[1:])
	case l[0] == '[' || strings.HasPrefix(l, "-"):
		return p.rule(n, l)
	}
	return perr(n, "unrecognised line %q", truncate(l, 40))
}

func (p *docParser) startTable(n int, name string) error {
	if p.table != nil {
		return perr(n, "table %q starts before table %q was committed", name, p.table.Name)
	}
	if _, ok := BuiltinChains[name]; !ok {
		return perr(n, "unknown table %q", truncate(name, 40))
	}
	if p.rs.Table(name) != nil {
		return perr(n, "table %q appears twice", name)
	}
	p.table = &Table{Name: name, Chains: []*Chain{}}
	p.tableLine = n
	p.rs.Tables = append(p.rs.Tables, p.table)
	return nil
}

func (p *docParser) chainDecl(n int, decl string) error {
	if p.table == nil {
		return perr(n, "chain declaration outside a table")
	}
	f := strings.Fields(decl)
	if len(f) < 2 || len(f) > 3 {
		return perr(n, "chain declaration must be \":NAME POLICY [packets:bytes]\"")
	}
	name, policy := f[0], f[1]
	if p.table.Chain(name) != nil {
		return perr(n, "chain %q declared twice", name)
	}
	c := &Chain{Name: name, Builtin: IsBuiltin(p.table.Name, name), Rules: []*Rule{}}
	switch {
	case c.Builtin && policy == "-":
		return perr(n, "built-in chain %q needs a policy", name)
	case !c.Builtin && policy != "-":
		return perr(n, "user chain %q cannot have policy %q", name, policy)
	case c.Builtin && !isPolicyWord(policy):
		// Only the syntax is checked here; ValidateRuleset decides which policies are allowed.
		return perr(n, "built-in chain %q has a malformed policy %q", name, policy)
	case c.Builtin:
		c.Policy = policy
	}
	if len(f) == 3 {
		ctr, err := parseCounters(f[2])
		if err != nil {
			return perr(n, "chain %q: %v", name, err)
		}
		c.Counters = ctr
	}
	p.table.Chains = append(p.table.Chains, c)
	return nil
}

func (p *docParser) rule(n int, l string) error {
	if p.table == nil {
		return perr(n, "rule outside a table")
	}
	var ctr Counters
	if l[0] == '[' {
		end := strings.IndexByte(l, ']')
		if end < 0 {
			return perr(n, "unterminated counters")
		}
		var err error
		if ctr, err = parseCounters(l[:end+1]); err != nil {
			return perr(n, "%v", err)
		}
		l = strings.TrimLeft(l[end+1:], " \t")
	}
	cmd, rest := cutWord(l)
	if cmd != "-A" && cmd != "--append" {
		return perr(n, "unsupported command %q; iptables-save output only contains -A", truncate(cmd, 20))
	}
	chain, spec := cutWord(rest)
	if chain == "" {
		return perr(n, "-A needs a chain name")
	}
	c := p.table.Chain(chain)
	if c == nil {
		return perr(n, "chain %q is not declared in table %q", truncate(chain, 40), p.table.Name)
	}
	r, err := parseRuleSpec(spec)
	if err != nil {
		return perr(n, "%v", err)
	}
	r.Counters = ctr
	c.Rules = append(c.Rules, r)
	return nil
}

// cutWord splits off the first space-separated word; rest has leading blanks removed.
func cutWord(s string) (word, rest string) {
	s = strings.TrimLeft(s, " \t")
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, ""
	}
	return s[:i], strings.TrimLeft(s[i:], " \t")
}

func parseCounters(s string) (Counters, error) {
	bad := fmt.Errorf("counters %q must look like [packets:bytes]", truncate(s, 40))
	if len(s) < 5 || s[0] != '[' || s[len(s)-1] != ']' {
		return Counters{}, bad
	}
	a, b, ok := strings.Cut(s[1:len(s)-1], ":")
	if !ok {
		return Counters{}, bad
	}
	pk, err1 := strconv.ParseUint(a, 10, 64)
	by, err2 := strconv.ParseUint(b, 10, 64)
	if err1 != nil || err2 != nil {
		return Counters{}, bad
	}
	return Counters{Packets: pk, Bytes: by}, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// ParseRule parses one rule specification (the text after "-A CHAIN"), as typed in the
// expert raw-line editor. It applies the same limits and safety checks as Parse.
func ParseRule(spec string) (*Rule, error) {
	if len(spec) > MaxInputBytes {
		return nil, errors.New("rule is too long")
	}
	if !utf8.ValidString(spec) {
		return nil, errors.New("rule is not valid UTF-8")
	}
	if strings.ContainsAny(spec, "\r\n\x00") {
		return nil, errors.New("rule must be a single line without control characters")
	}
	return parseRuleSpec(strings.Trim(spec, " \t"))
}

// genericFlags maps generic option spellings to the rule field they set.
var genericFlags = map[string]byte{
	"-s": 's', "--source": 's', "--src": 's',
	"-d": 'd', "--destination": 'd', "--dst": 'd',
	"-i": 'i', "--in-interface": 'i',
	"-o": 'o', "--out-interface": 'o',
	"-p": 'p', "--protocol": 'p',
	"-f": 'f', "--fragment": 'f',
}

var genericNames = map[byte]string{'s': "-s", 'd': "-d", 'i': "-i", 'o': "-o", 'p': "-p", 'f': "-f"}

// ruleParser groups tokens: generic options, then "-m module" groups whose options are
// counted using the schema, then the target. Unknown modules, options and targets are
// consumed heuristically up to the next -m/-j/-g and make the rule unmodelled.
type ruleParser struct {
	toks []token
	i    int
	r    *Rule

	opts      *[]Option // options list of the current match or target, nil if none
	spec      *extSpec  // schema of the current match or target, nil if unknown
	heuristic bool      // consuming tokens of something not in the schema
	neg       bool      // a "!" is pending
}

func parseRuleSpec(spec string) (*Rule, error) {
	toks, err := tokenize(spec)
	if err != nil {
		return nil, err
	}
	p := &ruleParser{toks: toks, r: &Rule{Raw: spec, Modelled: true}}
	if err := p.run(); err != nil {
		return nil, err
	}
	return p.r, nil
}

func (p *ruleParser) next() (token, bool) {
	if p.i >= len(p.toks) {
		return token{}, false
	}
	t := p.toks[p.i]
	p.i++
	return t, true
}

func isBang(t token) bool { return !t.quoted && t.text == "!" }

func isOptionLike(t token) bool { return !t.quoted && len(t.text) > 1 && t.text[0] == '-' }

func (p *ruleParser) run() error {
	for {
		t, ok := p.next()
		if !ok {
			break
		}
		if isBang(t) {
			if p.neg {
				return errors.New(`"!" given twice`)
			}
			p.neg = true
			continue
		}
		if !t.quoted {
			switch t.text {
			case "-m", "--match":
				if err := p.match(); err != nil {
					return err
				}
				continue
			case "-j", "--jump", "-g", "--goto":
				if err := p.target(t.text == "-g" || t.text == "--goto"); err != nil {
					return err
				}
				continue
			}
			if f, ok := genericFlags[t.text]; ok && !p.heuristic {
				if err := p.generic(f); err != nil {
					return err
				}
				continue
			}
		}
		if err := p.option(t); err != nil {
			return err
		}
	}
	if p.neg {
		return errors.New(`"!" must be followed by an option`)
	}
	return nil
}

func (p *ruleParser) generic(f byte) error {
	v := &Value{Negated: p.neg}
	p.neg = false
	if f != 'f' {
		t, ok := p.next()
		if ok && isBang(t) && !v.Negated {
			v.Negated = true
			t, ok = p.next()
		}
		if !ok {
			return fmt.Errorf("%s needs a value", genericNames[f])
		}
		v.Value = t.text
	}
	field := map[byte]**Value{
		's': &p.r.Source, 'd': &p.r.Dest, 'i': &p.r.InIface, 'o': &p.r.OutIface,
		'p': &p.r.Protocol, 'f': &p.r.Fragment,
	}[f]
	if *field != nil {
		return fmt.Errorf("%s given twice", genericNames[f])
	}
	*field = v
	return nil
}

func (p *ruleParser) match() error {
	if p.neg {
		return errors.New(`"!" cannot precede -m`)
	}
	t, ok := p.next()
	if !ok || t.text == "" {
		return errors.New("-m needs a module name")
	}
	p.r.Matches = append(p.r.Matches, Match{Module: t.text})
	p.opts = &p.r.Matches[len(p.r.Matches)-1].Options
	p.spec = matchSpecs[t.text]
	p.heuristic = p.spec == nil
	// Leave foreign sets (including tuple matches) byte-for-byte opaque.
	if t.text == "set" {
		i := p.i
		if i < len(p.toks) && isBang(p.toks[i]) {
			i++
		}
		if i+1 < len(p.toks) && p.toks[i].text == "--match-set" && !ManagedSet(p.toks[i+1].text) {
			p.heuristic = true
		}
	}
	if p.heuristic {
		p.r.Modelled = false
	}
	return nil
}

func (p *ruleParser) target(isGoto bool) error {
	if p.neg {
		return errors.New(`"!" cannot precede -j or -g`)
	}
	if p.r.Target != nil {
		return errors.New("rule has more than one target")
	}
	t, ok := p.next()
	if !ok || t.text == "" {
		return errors.New("-j/-g needs a target name")
	}
	p.r.Target = &Target{Name: t.text, Goto: isGoto}
	p.opts = &p.r.Target.Options
	p.spec = targetSpecs[t.text]
	p.heuristic = foreignTargets[t.text]
	if p.heuristic {
		p.r.Modelled = false
	}
	return nil
}

// option handles a token that is not a generic option, -m, -j or -g.
func (p *ruleParser) option(t token) error {
	if p.heuristic {
		return p.heuristicToken(t)
	}
	if !isOptionLike(t) {
		return fmt.Errorf("unexpected argument %q", truncate(t.text, 40))
	}
	o := p.spec.lookup(t.text)
	if o == nil {
		o = p.implicit(t.text)
	}
	if o == nil {
		if p.opts == nil {
			return fmt.Errorf("option %q must follow -m MODULE or -j TARGET", truncate(t.text, 40))
		}
		p.r.Modelled = false
		p.heuristic = true
		return p.heuristicToken(t)
	}
	op := Option{Name: o.name, Negated: p.neg}
	p.neg = false
	for k := 0; k < o.nargs; k++ {
		a, ok := p.next()
		if ok && k == 0 && isBang(a) && !op.Negated {
			op.Negated = true // intrapositioned "--opt ! value"
			a, ok = p.next()
		}
		if !ok {
			return fmt.Errorf("%s needs %d argument(s)", o.name, o.nargs)
		}
		op.Args = append(op.Args, a.text)
	}
	*p.opts = append(*p.opts, op)
	return nil
}

// implicit resolves an option against the module "-p tcp|udp|icmp" loads implicitly,
// switching the current group to that match (reusing an existing one, as iptables does).
func (p *ruleParser) implicit(name string) *optSpec {
	mod := implicitModule(p.r.Protocol)
	spec := matchSpecs[mod]
	o := spec.lookup(name)
	if o == nil {
		return nil
	}
	idx := -1
	for i, m := range p.r.Matches {
		if m.Module == mod {
			idx = i
		}
	}
	if idx < 0 {
		p.r.Matches = append(p.r.Matches, Match{Module: mod})
		idx = len(p.r.Matches) - 1
	}
	p.opts = &p.r.Matches[idx].Options
	p.spec = spec
	return o
}

// heuristicToken records a token of an unknown module or target: option-like tokens
// start a new option, anything else is an argument of the latest option.
func (p *ruleParser) heuristicToken(t token) error {
	if p.opts == nil {
		return fmt.Errorf("unexpected argument %q", truncate(t.text, 40))
	}
	opts := *p.opts
	if isOptionLike(t) {
		*p.opts = append(opts, Option{Name: t.text, Negated: p.neg})
		p.neg = false
		return nil
	}
	if len(opts) == 0 {
		opts = append(opts, Option{})
	}
	last := &opts[len(opts)-1]
	if p.neg {
		last.Negated = true
		p.neg = false
	}
	last.Args = append(last.Args, t.text)
	*p.opts = opts
	return nil
}

// isPolicyWord reports whether s looks like a target name (A-Z only), as iptables-save prints
// policies. Anything else could not be rendered back unchanged.
func isPolicyWord(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}
