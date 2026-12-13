package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
)

// RenderRule returns the rule specification (without "-A CHAIN") in the canonical form
// iptables-save prints: -s -d -i -o -p -f, then the matches in order (with the implicit
// "-m tcp", "-m udp" or "-m icmp" made explicit), then -j/-g with the target options.
// Values are normalised the way iptables stores them (host addresses get /32, --syn
// becomes --tcp-flags, ICMP names become numbers, and so on).
//
// Unmodelled rules render their Raw text verbatim. The result never contains a line
// break or NUL, even for a rule that failed validation; callers must still validate
// before applying anything.
func RenderRule(r *Rule) string {
	if r == nil {
		return ""
	}
	if !r.Modelled {
		return sanitize(r.Raw)
	}
	var w []string
	add := func(neg bool, words ...string) {
		if neg {
			w = append(w, "!")
		}
		w = append(w, words...)
	}
	addr := func(flag string, v *Value) {
		if v == nil {
			return
		}
		if p, err := parseCIDR(v.Value); err == nil && p.Bits() == 0 && !v.Negated {
			return // matches everything; iptables-save omits it
		}
		add(v.Negated, flag, renderArg(canonCIDR(v.Value)))
	}
	addr("-s", r.Source)
	addr("-d", r.Dest)
	if r.InIface != nil {
		add(r.InIface.Negated, "-i", renderArg(r.InIface.Value))
	}
	if r.OutIface != nil {
		add(r.OutIface.Negated, "-o", renderArg(r.OutIface.Value))
	}
	if p := r.Protocol; p != nil {
		if cp := canonProto(p.Value); p.Negated || cp != "all" {
			add(p.Negated, "-p", renderArg(cp))
		}
	}
	if r.Fragment != nil {
		add(r.Fragment.Negated, "-f")
	}
	for _, m := range r.Matches {
		add(false, "-m", renderArg(m.Module))
		w = append(w, renderOptions(matchSpecs[m.Module], m.Options)...)
	}
	if t := r.Target; t != nil {
		flag := "-j"
		if t.Goto {
			flag = "-g"
		}
		add(false, flag, renderArg(t.Name))
		w = append(w, renderOptions(targetSpecs[t.Name], t.Options)...)
	}
	return strings.Join(w, " ")
}

// canonicalOptions returns a canonical copy of opts: canonical names, normalised values,
// defaults applied, omitted defaults dropped, and iptables-save's option order.
func canonicalOptions(spec *extSpec, opts []Option) []Option {
	out := make([]Option, len(opts))
	for i, o := range opts {
		out[i] = Option{Name: o.Name, Negated: o.Negated, Args: slices.Clone(o.Args)}
		if os := spec.lookup(o.Name); os != nil {
			out[i].Name = os.name
		}
	}
	if spec == nil {
		return out
	}
	if spec.normalize != nil {
		out = spec.normalize(out)
	}
	kept := out[:0]
	for _, o := range out {
		os := spec.lookup(o.Name)
		if os != nil && os.canon != nil && len(o.Args) == os.nargs {
			for k, a := range o.Args {
				o.Args[k] = os.canon(a)
			}
		}
		if os != nil && os.omit != nil && os.omit(o) {
			continue
		}
		kept = append(kept, o)
	}
	slices.SortStableFunc(kept, func(a, b Option) int { return spec.order(a.Name) - spec.order(b.Name) })
	return kept
}

func renderOptions(spec *extSpec, opts []Option) []string {
	var w []string
	for _, o := range canonicalOptions(spec, opts) {
		if o.Negated {
			w = append(w, "!")
		}
		w = append(w, renderArg(o.Name))
		free := false
		if os := spec.lookup(o.Name); os != nil {
			free = os.freeText
		}
		for _, a := range o.Args {
			if free {
				w = append(w, saveString(a))
			} else {
				w = append(w, renderArg(a))
			}
		}
	}
	return w
}

// ruleLine renders "-A CHAIN spec".
func ruleLine(chain string, r *Rule) string {
	spec := RenderRule(r)
	if spec == "" {
		return "-A " + renderArg(chain)
	}
	return "-A " + renderArg(chain) + " " + spec
}

// chainPolicy is the policy word iptables-save prints for a chain: the policy for a
// built-in chain, "-" for a user chain.
func chainPolicy(table string, c *Chain) string {
	if (c.Builtin || IsBuiltin(table, c.Name)) && c.Policy != "" {
		return renderArg(c.Policy)
	}
	return "-"
}

// ChainText returns the canonical text of one chain of table: ":NAME POLICY" (or
// ":NAME -" for a user chain) followed by one "-A NAME spec" line per rule. Counters are
// never included, so the text only changes when the chain's behaviour does.
func ChainText(table string, c *Chain) string {
	if c == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(":" + renderArg(c.Name) + " " + chainPolicy(table, c) + "\n")
	for _, r := range c.Rules {
		b.WriteString(ruleLine(c.Name, r) + "\n")
	}
	return b.String()
}

// ChainHash returns the hex SHA-256 of ChainText(table, c). ChangeSets carry it as the
// base hash for the freshness check.
func ChainHash(table string, c *Chain) string {
	sum := sha256.Sum256([]byte(ChainText(table, c)))
	return hex.EncodeToString(sum[:])
}

// Render returns rs as an iptables-save style document without counters or comments:
// per table, "*table", every chain declaration, every rule, then "COMMIT".
func Render(rs *Ruleset) string {
	if rs == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(RenderIPSets(rs.IPSets))
	for _, t := range rs.Tables {
		b.WriteString("*" + renderArg(t.Name) + "\n")
		for _, c := range t.Chains {
			b.WriteString(":" + renderArg(c.Name) + " " + chainPolicy(t.Name, c) + "\n")
		}
		for _, c := range t.Chains {
			for _, r := range c.Rules {
				b.WriteString(ruleLine(c.Name, r) + "\n")
			}
		}
		b.WriteString("COMMIT\n")
	}
	return b.String()
}
