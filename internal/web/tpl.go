package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// Templates (spec §4.5). A template is an ordered list of rule specifications for one table,
// with typed {{name}} placeholders. Using it fills the placeholders with validated values,
// parses and validates every rule like a hand-written one and adds the rules to a chain of the
// user's draft. Nothing is applied.

// tplParam is one typed parameter.
type tplParam struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Label   string `json:"label,omitempty"`
	Default string `json:"default,omitempty"`
}

// tplSchema is stored as the template's params_schema.
type tplSchema struct {
	Table  string     `json:"table"`
	Chain  string     `json:"chain"`            // the default target chain
	Policy string     `json:"policy,omitempty"` // suggested policy for builtinOf(Table, Chain)
	Params []tplParam `json:"params,omitempty"`
}

// ruleTemplate is a template as the web service uses it.
type ruleTemplate struct {
	ID          int64
	Name        string
	Description string
	Builtin     bool
	Schema      tplSchema
	Rules       []string // specs without "-A CHAIN", with {{name}} placeholders
}

var paramTypes = []string{"cidr", "port", "iface", "text"}

var (
	reParamName   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	rePlaceholder = regexp.MustCompile(`\{\{([a-z][a-z0-9_]{0,31})\}\}`)
	rePortParam   = regexp.MustCompile(`^([0-9]{1,5})(?::([0-9]{1,5}))?$`)
)

// sampleValues fill placeholders when a template definition is checked (RFC 5737).
var sampleValues = map[string]string{"cidr": "192.0.2.1", "port": "1", "iface": "eth0", "text": "sample"}

// checkParamValue validates v as a value of type typ. No valid value contains a quote, a
// backslash, whitespace other than spaces in text, or braces.
func checkParamValue(typ, v string) error {
	switch typ {
	case "cidr":
		if !reAddr.MatchString(v) {
			return errors.New("enter an IPv4 address or subnet, like 192.0.2.10 or 198.51.100.0/24")
		}
		if strings.Contains(v, "/") {
			if _, err := netip.ParsePrefix(v); err != nil {
				return errors.New("this is not a valid IPv4 subnet")
			}
		} else if _, err := netip.ParseAddr(v); err != nil {
			return errors.New("this is not a valid IPv4 address")
		}
	case "port":
		m := rePortParam.FindStringSubmatch(v)
		if m == nil {
			return errors.New("enter a port (1–65535) or a range like 8000:8100")
		}
		lo, _ := strconv.Atoi(m[1])
		hi := lo
		if m[2] != "" {
			hi, _ = strconv.Atoi(m[2])
		}
		if lo < 1 || hi > 65535 || lo > hi {
			return errors.New("ports are 1–65535, and a range goes from low to high")
		}
	case "iface":
		if !reIface.MatchString(v) {
			return errors.New("enter an interface name (up to 15 letters, digits, _ . + -)")
		}
	case "text":
		if !reComment.MatchString(v) {
			return errors.New("use up to 255 letters, digits, spaces and _ . , : / @ ( ) + -")
		}
	default:
		return fmt.Errorf("unknown parameter type %q", typ)
	}
	return nil
}

// builtinOf returns the built-in chain behind chain in table: chain itself when it is a
// built-in, the built-in X for rulewarden's RW-X, otherwise "".
func builtinOf(table, chain string) string {
	if rules.IsBuiltin(table, chain) {
		return chain
	}
	if b, ok := strings.CutPrefix(chain, rules.ManagedPrefix); ok && rules.IsBuiltin(table, b) {
		return b
	}
	return ""
}

// PolicyChain is the built-in chain the template's suggested policy is for: the one behind
// its default chain (INPUT for RW-INPUT).
func (t ruleTemplate) PolicyChain() string { return builtinOf(t.Schema.Table, t.Schema.Chain) }

// Longest text values: a comment keeps 255 characters, a LOG prefix 29 (the rules package's
// limits); a value used as both is held to the shorter.
const (
	maxTextValue      = 255
	maxLogPrefixValue = 29
)

// TextMax is the longest value the text parameter name may take: 29 when a rule uses it as a
// LOG prefix (--log-prefix {{name}}), 255 otherwise.
func (t ruleTemplate) TextMax(name string) int {
	ph := "{{" + name + "}}"
	for _, spec := range t.Rules {
		f := strings.Fields(spec)
		for i := 1; i < len(f); i++ {
			if f[i] == ph && f[i-1] == "--log-prefix" {
				return maxLogPrefixValue
			}
		}
	}
	return maxTextValue
}

// checkValue is checkParamValue plus the length limit TextMax sets for text parameters.
func (t ruleTemplate) checkValue(p tplParam, v string) error {
	if err := checkParamValue(p.Type, v); err != nil {
		return err
	}
	if p.Type == "text" {
		if m := t.TextMax(p.Name); m < maxTextValue && len(v) > m {
			return fmt.Errorf("a log prefix is at most %d characters; this is %d", m, len(v))
		}
	}
	return nil
}

func (t ruleTemplate) param(name string) (tplParam, bool) {
	for _, p := range t.Schema.Params {
		if p.Name == name {
			return p, true
		}
	}
	return tplParam{}, false
}

// substitute fills the placeholders of spec. Values must have been validated.
func (t ruleTemplate) substitute(spec string, values map[string]string) string {
	return rePlaceholder.ReplaceAllStringFunc(spec, func(m string) string {
		name := m[2 : len(m)-2]
		p, _ := t.param(name)
		if p.Type == "text" {
			return `"` + values[name] + `"`
		}
		return values[name]
	})
}

// render validates values (empty ones take the parameter's default) and returns the
// template's rules for chain. Value errors are on field "p_<name>", rule errors on
// "rule_<n>".
func (t ruleTemplate) render(values map[string]string, chain string) ([]*rules.Rule, []fieldErr) {
	var errs []fieldErr
	vals := map[string]string{}
	for _, p := range t.Schema.Params {
		v := values[p.Name]
		if v == "" {
			v = p.Default
		}
		if v == "" {
			errs = append(errs, fieldErr{"p_" + p.Name, labelOf(p) + ": enter a value"})
			continue
		}
		if err := t.checkValue(p, v); err != nil {
			errs = append(errs, fieldErr{"p_" + p.Name, labelOf(p) + ": " + err.Error()})
			continue
		}
		vals[p.Name] = v
	}
	if len(errs) > 0 {
		return nil, errs
	}
	var out []*rules.Rule
	for i, spec := range t.Rules {
		field := "rule_" + strconv.Itoa(i+1)
		r, err := rules.ParseRule(t.substitute(spec, vals))
		if err != nil {
			errs = append(errs, fieldErr{field, fmt.Sprintf("Rule %d: %v", i+1, err)})
			continue
		}
		for _, is := range rules.ValidateRule(t.Schema.Table, chain, r) {
			errs = append(errs, fieldErr{field, fmt.Sprintf("Rule %d: %s", i+1, is.Msg)})
		}
		out = append(out, r)
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return out, nil
}

func labelOf(p tplParam) string {
	if p.Label != "" {
		return p.Label
	}
	return p.Name
}

// check validates the template's definition: name, table, chain, policy, parameters, and
// every rule with sample values in place of the placeholders.
func (t ruleTemplate) check() []fieldErr {
	var errs []fieldErr
	add := func(field, format string, args ...any) {
		errs = append(errs, fieldErr{field, fmt.Sprintf(format, args...)})
	}
	if strings.TrimSpace(t.Name) == "" {
		add("name", "Enter a name")
	}
	s := t.Schema
	if !slices.Contains(rules.LiveTables, s.Table) {
		add("table", "Choose filter, nat, mangle or raw")
	}
	if !rules.IsBuiltin(s.Table, s.Chain) {
		if msg := rules.ChainNameProblem(s.Chain); msg != "" {
			add("chain", "Default chain: %s", msg)
		}
	}
	switch s.Policy {
	case "":
	case "ACCEPT", "DROP":
		if builtinOf(s.Table, s.Chain) == "" {
			add("policy", "A policy can only be suggested when the default chain is a built-in chain or rulewarden's chain for one (like RW-INPUT)")
		}
	default:
		add("policy", "The policy is ACCEPT or DROP")
	}
	used := map[string]bool{}
	for i, spec := range t.Rules {
		for _, loc := range rePlaceholder.FindAllStringSubmatchIndex(spec, -1) {
			name := spec[loc[2]:loc[3]]
			used[name] = true
			if p, ok := t.param(name); !ok {
				add("rule_"+strconv.Itoa(i+1), "Rule %d uses {{%s}}, which is not declared as a parameter", i+1, name)
			} else if p.Type == "text" && !wholeToken(spec, loc[0], loc[1]) {
				add("rule_"+strconv.Itoa(i+1), "Rule %d: {{%s}} must stand on its own, outside quotes; text values are quoted automatically", i+1, name)
			}
		}
		if rest := rePlaceholder.ReplaceAllString(spec, ""); strings.Contains(rest, "{{") || strings.Contains(rest, "}}") {
			add("rule_"+strconv.Itoa(i+1), "Rule %d has braces that are not a {{name}} placeholder", i+1)
		}
	}
	if len(t.Rules) == 0 {
		add("rules", "Add at least one rule")
	}
	seen := map[string]bool{}
	for _, p := range s.Params {
		switch {
		case !reParamName.MatchString(p.Name):
			add("params", "Parameter %q: names are lower-case letters, digits and _, starting with a letter", p.Name)
		case seen[p.Name]:
			add("params", "Parameter %q is declared twice", p.Name)
		case !slices.Contains(paramTypes, p.Type):
			add("params", "Parameter %q: the type is cidr, port, iface or text", p.Name)
		case !used[p.Name]:
			add("params", "Parameter %q is not used in any rule", p.Name)
		case p.Default != "":
			if err := t.checkValue(p, p.Default); err != nil {
				add("params", "Parameter %q: default: %v", p.Name, err)
			}
		}
		seen[p.Name] = true
	}
	if len(errs) > 0 {
		return errs
	}
	samples := map[string]string{}
	for _, p := range s.Params {
		samples[p.Name] = sampleValues[p.Type]
	}
	_, rerrs := t.render(samples, s.Chain)
	return rerrs
}

// wholeToken reports whether spec[start:end] is a whole argument: separated by spaces (or the
// ends of spec) and not inside a quoted string. A text value is quoted when substituted, so
// only then does it stay one argument whatever spaces it contains.
func wholeToken(spec string, start, end int) bool {
	return (start == 0 || spec[start-1] == ' ') && (end == len(spec) || spec[end] == ' ') &&
		strings.Count(spec[:start], `"`)%2 == 0
}

func templateFromStore(st store.Template) (ruleTemplate, error) {
	t := ruleTemplate{ID: st.ID, Name: st.Name, Description: st.Description, Builtin: st.Builtin}
	if err := json.Unmarshal(st.ParamsSchema, &t.Schema); err != nil {
		return ruleTemplate{}, fmt.Errorf("template %q: schema: %w", st.Name, err)
	}
	if err := json.Unmarshal(st.Rules, &t.Rules); err != nil {
		return ruleTemplate{}, fmt.Errorf("template %q: rules: %w", st.Name, err)
	}
	return t, nil
}

func (t ruleTemplate) toStore() (store.Template, error) {
	schema, err := json.Marshal(t.Schema)
	if err != nil {
		return store.Template{}, err
	}
	rs := t.Rules
	if rs == nil {
		rs = []string{}
	}
	body, err := json.Marshal(rs)
	if err != nil {
		return store.Template{}, err
	}
	return store.Template{ID: t.ID, Name: t.Name, Description: t.Description, Builtin: t.Builtin, ParamsSchema: schema, Rules: body}, nil
}

// tplTarget is where a template's rules go.
type tplTarget struct {
	Table, Chain string
	Pos          int    // 0 top, -1 bottom, N>0 before rule N (1-based)
	Policy       string // "" leaves the policy alone
}

// applyTemplate adds rs, in order, to the target chain of the draft cs. view is the classified
// draft ruleset (base with cs applied), used for owners. A missing rulewarden chain for a
// built-in (RW-INPUT) is created and hooked like the wizards do; any other chain must exist and
// be editable. It returns what else the draft gets, for the preview.
func applyTemplate(base *rules.Ruleset, cs *rules.ChangeSet, view *rules.Ruleset, editable func(rules.Owner) bool, tgt tplTarget, rs []*rules.Rule) ([]string, error) {
	b := builtinOf(tgt.Table, tgt.Chain)
	managed := b != "" && tgt.Chain == managedChain(b)
	if i := findChange(cs, tgt.Table, tgt.Chain); i >= 0 && cs.Changes[i].Op == rules.OpDelete {
		// Re-creating it would bring back its old rules: the user decides that, not a template.
		return nil, fmt.Errorf("%s/%s is deleted in your draft; undo the deletion in the draft first", tgt.Table, tgt.Chain)
	}
	if c := view.Lookup(tgt.Table, tgt.Chain); c != nil {
		if !editable(c.Owner) {
			return nil, fmt.Errorf("%s/%s is owned by %s and locked: an admin must unlock %s's rules first", tgt.Table, tgt.Chain, c.Owner.Name, c.Owner.Name)
		}
	} else if !managed {
		return nil, fmt.Errorf("chain %s/%s doesn't exist in your draft", tgt.Table, tgt.Chain)
	}
	if tgt.Policy != "" && b == "" {
		return nil, fmt.Errorf("a policy can only be set for a built-in chain, and %s isn't one or rulewarden's chain for one", tgt.Chain)
	}
	var notes []string
	if managed {
		n, err := ensureManaged(base, cs, tgt.Table, b)
		if err != nil {
			return nil, err
		}
		notes = n
	}
	pos := tgt.Pos
	if pos > 0 {
		n := len(DraftChain(base, cs, tgt.Table, tgt.Chain).Rules)
		if pos > n+1 {
			return nil, fmt.Errorf("can't insert before rule %d: %s has %s", pos, tgt.Chain, plural(n, "rule"))
		}
		pos--
	}
	for i, r := range rs {
		p := pos
		if p >= 0 {
			p += i
		}
		if err := InsertRule(base, cs, tgt.Table, tgt.Chain, p, r.Clone()); err != nil {
			return nil, err
		}
	}
	if tgt.Policy != "" {
		if err := SetPolicy(base, cs, tgt.Table, b, tgt.Policy); err != nil {
			return nil, err
		}
		notes = append(notes, "set the policy of "+tgt.Table+"/"+b+" to "+tgt.Policy)
	}
	return notes, nil
}
