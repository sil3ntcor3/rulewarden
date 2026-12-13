package web

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// ruleForm is the rule editor (spec §3.4). Fields are validated strictly before a rule
// specification is composed, then the spec is parsed and schema-validated like any other rule.
type ruleForm struct {
	Mode           string // "form" or "raw"
	Raw            string
	Position       int // 1-based; 0 appends
	Index          int // 1-based index of the rule being edited; 0 for a new rule
	Proto          string
	Src, Dst       string
	SrcSet, DstSet string
	SrcNot         bool
	DstNot         bool
	In, Out        string
	InNot          bool
	OutNot         bool
	DPort          string
	SPort          string
	DPortNot       bool
	States         []string
	Comment        string
	Target         string // ACCEPT DROP REJECT LOG RETURN JUMP MASQUERADE DNAT SNAT REDIRECT
	JumpTo         string
	RejectWith     string
	LogPrefix      string
	ToDest         string
	ToSource       string
	ToPorts        string
}

type fieldErr struct{ Field, Msg string }

var (
	reAddr    = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$`)
	reRange   = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}-[0-9]{1,3}(\.[0-9]{1,3}){3}$`)
	reIface   = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,15}$`)
	rePorts   = regexp.MustCompile(`^[0-9]{1,5}(:[0-9]{1,5})?(,[0-9]{1,5}(:[0-9]{1,5})?)*$`)
	reComment = regexp.MustCompile(`^[A-Za-z0-9 _.,:/@()+-]{1,255}$`)
	reLogPfx  = regexp.MustCompile(`^[A-Za-z0-9 _.:\[\]-]{1,29}$`)
	reNatDest = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}(-[0-9]{1,3}(\.[0-9]{1,3}){3})?(:[0-9]{1,5}(-[0-9]{1,5})?)?$`)
	reToPorts = regexp.MustCompile(`^[0-9]{1,5}(-[0-9]{1,5})?$`)
	reProtoN  = regexp.MustCompile(`^[0-9]{1,3}$`)
)

var (
	validStates = []string{"NEW", "ESTABLISHED", "RELATED", "INVALID"}
	rejectWith  = []string{"icmp-port-unreachable", "icmp-host-unreachable", "icmp-net-unreachable", "icmp-proto-unreachable", "icmp-net-prohibited", "icmp-host-prohibited", "icmp-admin-prohibited", "tcp-reset"}
	formTargets = []string{"ACCEPT", "DROP", "REJECT", "LOG", "RETURN", "JUMP", "MASQUERADE", "SNAT", "DNAT", "REDIRECT"}
	formModules = map[string]bool{"tcp": true, "udp": true, "multiport": true, "conntrack": true, "comment": true, "iprange": true, "set": true}
)

func parseRuleForm(r *http.Request) ruleForm {
	f := ruleForm{
		Mode: r.PostFormValue("mode"), Raw: strings.TrimSpace(r.PostFormValue("raw")),
		Position: formInt(r, "position", 0), Index: formInt(r, "index", 0),
		Proto: r.PostFormValue("proto"),
		Src:   strings.TrimSpace(r.PostFormValue("src")), Dst: strings.TrimSpace(r.PostFormValue("dst")),
		SrcSet: r.PostFormValue("src_set"), DstSet: r.PostFormValue("dst_set"),
		SrcNot: r.PostFormValue("src_not") != "", DstNot: r.PostFormValue("dst_not") != "",
		In: strings.TrimSpace(r.PostFormValue("in")), Out: strings.TrimSpace(r.PostFormValue("out")),
		InNot: r.PostFormValue("in_not") != "", OutNot: r.PostFormValue("out_not") != "",
		DPort: strings.TrimSpace(r.PostFormValue("dport")), SPort: strings.TrimSpace(r.PostFormValue("sport")),
		DPortNot: r.PostFormValue("dport_not") != "",
		States:   r.PostForm["state"], Comment: strings.TrimSpace(r.PostFormValue("comment")),
		Target: r.PostFormValue("target"), JumpTo: strings.TrimSpace(r.PostFormValue("jump_to")),
		RejectWith: r.PostFormValue("reject_with"), LogPrefix: r.PostFormValue("log_prefix"),
		ToDest: strings.TrimSpace(r.PostFormValue("to_dest")), ToSource: strings.TrimSpace(r.PostFormValue("to_source")),
		ToPorts: strings.TrimSpace(r.PostFormValue("to_ports")),
	}
	if f.Mode != "raw" {
		f.Mode = "form"
	}
	return f
}

func neg(b bool) string {
	if b {
		return "! "
	}
	return ""
}

// spec composes the rule specification from validated fields.
func (f ruleForm) spec() (string, []fieldErr) {
	if f.Mode == "raw" {
		if f.Raw == "" {
			return "", []fieldErr{{"raw", "Enter a rule, for example -p tcp -m tcp --dport 443 -j ACCEPT"}}
		}
		return f.Raw, nil
	}
	var errs []fieldErr
	var p []string
	addr := func(field, flag, v string, not bool, rangeOpt string, ranges *[]string) {
		switch {
		case v == "":
		case reAddr.MatchString(v):
			p = append(p, neg(not)+flag+" "+v)
		case reRange.MatchString(v):
			*ranges = append(*ranges, neg(not)+rangeOpt+" "+v)
		default:
			errs = append(errs, fieldErr{field, "Use an IPv4 address, a CIDR such as 192.0.2.0/24, or a range a.b.c.d-e.f.g.h"})
		}
	}
	var ranges []string
	addr("src", "-s", f.Src, f.SrcNot, "--src-range", &ranges)
	addr("dst", "-d", f.Dst, f.DstNot, "--dst-range", &ranges)
	for _, x := range []struct {
		field, flag, v string
		not            bool
	}{{"in", "-i", f.In, f.InNot}, {"out", "-o", f.Out, f.OutNot}} {
		if x.v == "" {
			continue
		}
		if !reIface.MatchString(x.v) {
			errs = append(errs, fieldErr{x.field, "Interface names are up to 15 characters: letters, digits, _ . - and a trailing + wildcard"})
			continue
		}
		p = append(p, neg(x.not)+x.flag+" "+x.v)
	}
	proto := strings.ToLower(f.Proto)
	switch {
	case proto == "" || proto == "all":
		proto = ""
	case proto == "tcp" || proto == "udp" || proto == "icmp" || proto == "sctp":
	case reProtoN.MatchString(proto):
	default:
		errs = append(errs, fieldErr{"proto", "Choose tcp, udp, icmp, all or a protocol number"})
	}
	if proto != "" {
		p = append(p, "-p "+proto)
	}
	if len(ranges) > 0 {
		p = append(p, "-m iprange "+strings.Join(ranges, " "))
	}
	for _, x := range []struct {
		dir, name, addr string
		not             bool
	}{{"src", f.SrcSet, f.Src, f.SrcNot}, {"dst", f.DstSet, f.Dst, f.DstNot}} {
		if x.name == "" {
			continue
		}
		if !rules.ManagedSet(x.name) || x.addr != "" {
			errs = append(errs, fieldErr{x.dir, "Choose either an IP set or a single address or range"})
			continue
		}
		p = append(p, "-m set "+neg(x.not)+"--match-set "+x.name+" "+x.dir)
	}
	if f.DPort != "" || f.SPort != "" {
		if proto != "tcp" && proto != "udp" && proto != "sctp" {
			errs = append(errs, fieldErr{"dport", "Ports need protocol tcp, udp or sctp"})
		}
		multi := strings.Contains(f.DPort, ",") || strings.Contains(f.SPort, ",")
		var opts []string
		for _, x := range []struct {
			field, v, single, multi string
			not                     bool
		}{{"sport", f.SPort, "--sport", "--sports", false}, {"dport", f.DPort, "--dport", "--dports", f.DPortNot}} {
			if x.v == "" {
				continue
			}
			if !rePorts.MatchString(x.v) || strings.Count(x.v, ",") > 14 {
				errs = append(errs, fieldErr{x.field, "Use a port (443), a range (1000:2000) or up to 15 comma-separated ports"})
				continue
			}
			o := x.single
			if multi {
				o = x.multi
			}
			opts = append(opts, neg(x.not)+o+" "+x.v)
		}
		if len(opts) > 0 && proto != "" {
			mod := proto
			if multi {
				mod = "multiport"
			}
			p = append(p, "-m "+mod+" "+strings.Join(opts, " "))
		}
	}
	if len(f.States) > 0 {
		var st []string
		for _, s := range validStates {
			for _, x := range f.States {
				if x == s {
					st = append(st, s)
				}
			}
		}
		if len(st) != len(f.States) {
			errs = append(errs, fieldErr{"state", "Unknown connection state"})
		}
		if len(st) > 0 {
			p = append(p, "-m conntrack --ctstate "+strings.Join(st, ","))
		}
	}
	if f.Comment != "" {
		if !reComment.MatchString(f.Comment) {
			errs = append(errs, fieldErr{"comment", "Comments are up to 255 characters: letters, digits, space and _ . , : / @ ( ) + -"})
		} else {
			p = append(p, `-m comment --comment "`+f.Comment+`"`)
		}
	}
	switch f.Target {
	case "ACCEPT", "DROP", "RETURN", "MASQUERADE":
		t := "-j " + f.Target
		if f.Target == "MASQUERADE" && f.ToPorts != "" {
			if !reToPorts.MatchString(f.ToPorts) {
				errs = append(errs, fieldErr{"to_ports", "Use a port or a range 1024-65535"})
			} else {
				t += " --to-ports " + f.ToPorts
			}
		}
		p = append(p, t)
	case "REJECT":
		t := "-j REJECT"
		if f.RejectWith != "" {
			ok := false
			for _, x := range rejectWith {
				ok = ok || x == f.RejectWith
			}
			if !ok {
				errs = append(errs, fieldErr{"reject_with", "Unknown reject type"})
			} else {
				t += " --reject-with " + f.RejectWith
			}
		}
		p = append(p, t)
	case "LOG":
		t := "-j LOG"
		if f.LogPrefix != "" {
			if !reLogPfx.MatchString(f.LogPrefix) {
				errs = append(errs, fieldErr{"log_prefix", "Log prefixes are up to 29 characters: letters, digits, space and _ . : - [ ]"})
			} else {
				t += ` --log-prefix "` + f.LogPrefix + `"`
			}
		}
		p = append(p, t)
	case "JUMP":
		if !chainNameRE.MatchString(f.JumpTo) || len(f.JumpTo) > rules.MaxChainNameLen {
			errs = append(errs, fieldErr{"jump_to", "Choose a chain to jump to"})
		} else {
			p = append(p, "-j "+f.JumpTo)
		}
	case "DNAT":
		if !reNatDest.MatchString(f.ToDest) {
			errs = append(errs, fieldErr{"to_dest", "Use address[:port], for example 192.0.2.20:8080"})
		} else {
			p = append(p, "-j DNAT --to-destination "+f.ToDest)
		}
	case "SNAT":
		if !reNatDest.MatchString(f.ToSource) {
			errs = append(errs, fieldErr{"to_source", "Use address[:port], for example 203.0.113.5"})
		} else {
			p = append(p, "-j SNAT --to-source "+f.ToSource)
		}
	case "REDIRECT":
		if !reToPorts.MatchString(f.ToPorts) {
			errs = append(errs, fieldErr{"to_ports", "Use a port or range, for example 8080"})
		} else {
			p = append(p, "-j REDIRECT --to-ports "+f.ToPorts)
		}
	default:
		errs = append(errs, fieldErr{"target", "Choose an action"})
	}
	return strings.Join(p, " "), errs
}

// buildRule turns the form into a validated rule for table/chain.
func (f ruleForm) buildRule(table, chain string) (*rules.Rule, string, []fieldErr) {
	spec, errs := f.spec()
	if len(errs) > 0 {
		return nil, spec, errs
	}
	r, err := rules.ParseRule(spec)
	if err != nil {
		return nil, spec, []fieldErr{{"raw", err.Error()}}
	}
	for _, is := range rules.ValidateRule(table, chain, r) {
		errs = append(errs, fieldErr{"", is.Msg})
	}
	return r, rules.RenderRule(r), errs
}

// formFromRule fills the editor from an existing rule, falling back to raw mode for rules the
// form cannot represent exactly.
func formFromRule(r *rules.Rule) ruleForm {
	f := ruleForm{Mode: "raw", Raw: rules.RenderRule(r), Target: "ACCEPT"}
	if !r.Modelled || r.Fragment != nil || r.Target == nil {
		return f
	}
	g := ruleForm{Mode: "form", Raw: f.Raw}
	if r.Protocol != nil {
		if r.Protocol.Negated {
			return f
		}
		g.Proto = r.Protocol.Value
	}
	if r.Source != nil {
		g.Src, g.SrcNot = r.Source.Value, r.Source.Negated
	}
	if r.Dest != nil {
		g.Dst, g.DstNot = r.Dest.Value, r.Dest.Negated
	}
	if r.InIface != nil {
		g.In, g.InNot = r.InIface.Value, r.InIface.Negated
	}
	if r.OutIface != nil {
		g.Out, g.OutNot = r.OutIface.Value, r.OutIface.Negated
	}
	for _, m := range r.Matches {
		if !formModules[m.Module] {
			return f
		}
		for _, o := range m.Options {
			a := arg1(o)
			switch m.Module + o.Name {
			case "set--match-set":
				if len(o.Args) != 2 {
					return f
				}
				switch o.Args[1] {
				case "src":
					g.SrcSet, g.SrcNot = a, o.Negated
				case "dst":
					g.DstSet, g.DstNot = a, o.Negated
				default:
					return f
				}
			case "tcp--dport", "udp--dport", "multiport--dports":
				g.DPort, g.DPortNot = a, o.Negated
			case "tcp--sport", "udp--sport", "multiport--sports":
				if o.Negated {
					return f
				}
				g.SPort = a
			case "conntrack--ctstate":
				if o.Negated {
					return f
				}
				g.States = strings.Split(a, ",")
			case "comment--comment":
				g.Comment = a
			case "iprange--src-range":
				g.Src, g.SrcNot = a, o.Negated
			case "iprange--dst-range":
				g.Dst, g.DstNot = a, o.Negated
			default:
				return f
			}
		}
	}
	t := r.Target
	g.Target = t.Name
	for _, o := range t.Options {
		switch t.Name + o.Name {
		case "REJECT--reject-with":
			g.RejectWith = arg1(o)
		case "LOG--log-prefix":
			g.LogPrefix = arg1(o)
		case "DNAT--to-destination":
			g.ToDest = arg1(o)
		case "SNAT--to-source":
			g.ToSource = arg1(o)
		case "REDIRECT--to-ports", "MASQUERADE--to-ports":
			g.ToPorts = arg1(o)
		default:
			return f
		}
	}
	known := false
	for _, x := range formTargets {
		known = known || x == t.Name
	}
	if !known {
		if t.Goto || !chainNameRE.MatchString(t.Name) {
			return f
		}
		g.Target, g.JumpTo = "JUMP", t.Name
	}
	// The form must reproduce the rule exactly; otherwise edit it raw.
	if spec, errs := g.spec(); len(errs) == 0 {
		if r2, err := rules.ParseRule(spec); err == nil && rules.RenderRule(r2) == rules.RenderRule(r) {
			return g
		}
	}
	return f
}

func arg1(o rules.Option) string {
	if len(o.Args) == 0 {
		return ""
	}
	return o.Args[0]
}

// summary columns for the chain table.
type ruleSummary struct {
	Proto, Src, Dst, Match, Target, Comment string
}

func summarize(r *rules.Rule) ruleSummary {
	s := ruleSummary{Proto: "all", Src: "any", Dst: "any", Comment: r.Comment()}
	v := func(x *rules.Value) string {
		if x.Negated {
			return "! " + x.Value
		}
		return x.Value
	}
	if r.Protocol != nil {
		s.Proto = v(r.Protocol)
	}
	if r.Source != nil {
		s.Src = v(r.Source)
	}
	if r.Dest != nil {
		s.Dst = v(r.Dest)
	}
	var m []string
	if r.InIface != nil {
		m = append(m, "in "+v(r.InIface))
	}
	if r.OutIface != nil {
		m = append(m, "out "+v(r.OutIface))
	}
	for _, mm := range r.Matches {
		if mm.Module == "comment" {
			continue
		}
		for _, o := range mm.Options {
			if mm.Module == "set" && o.Name == "--match-set" && len(o.Args) == 2 && rules.ManagedSet(o.Args[0]) {
				label := neg(o.Negated) + "set " + strings.TrimPrefix(o.Args[0], rules.IPSetPrefix)
				if o.Args[1] == "src" && s.Src == "any" {
					s.Src = label
					continue
				}
				if o.Args[1] == "dst" && s.Dst == "any" {
					s.Dst = label
					continue
				}
			}
			n := strings.TrimPrefix(o.Name, "--")
			if o.Negated {
				n = "! " + n
			}
			m = append(m, strings.TrimSpace(n+" "+strings.Join(o.Args, " ")))
		}
		if len(mm.Options) == 0 {
			m = append(m, "-m "+mm.Module)
		}
	}
	if !r.Modelled && len(m) == 0 {
		m = append(m, "(unmodelled)")
	}
	s.Match = strings.Join(m, ", ")
	if r.Target != nil {
		s.Target = r.Target.Name
		if r.Target.Goto {
			s.Target = "goto " + r.Target.Name
		}
	} else if name, _ := rawTarget(r.Raw); name != "" {
		s.Target = name
	}
	return s
}

func rawTarget(raw string) (string, bool) {
	f := strings.Fields(raw)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "-j" || f[i] == "-g" {
			return f[i+1], f[i] == "-g"
		}
	}
	return "", false
}
