package web

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// Wizards (spec §4). Each wizard turns a short form into rules for rulewarden's own chains
// (RW-INPUT, RW-FORWARD, ...). Wizards never apply anything: the rules go to the draft. The
// rules are composed with the rule editor's form builder, so they are validated exactly like
// hand-written ones.

// wizardRule is one generated rule.
type wizardRule struct {
	Table   string
	Builtin string // the built-in chain whose rulewarden chain gets the rule (INPUT -> RW-INPUT)
	Top     bool   // insert at the top of the chain (blocks, ESTABLISHED) instead of appending
	Rule    *rules.Rule
	Line    string // "-A RW-INPUT ..." for the preview
}

// wizardResult is what a wizard generated.
type wizardResult struct {
	Rules    []wizardRule
	Errs     []fieldErr
	Warnings []string
	Info     []string
}

func (w *wizardResult) errf(field, format string, args ...any) {
	w.Errs = append(w.Errs, fieldErr{field, fmt.Sprintf(format, args...)})
}

// add builds a rule from f for table/RW-builtin and records it.
func (w *wizardResult) add(table, builtin string, top bool, f ruleForm) {
	f.Mode = "form"
	chain := managedChain(builtin)
	r, line, errs := f.buildRule(table, chain)
	if len(errs) > 0 {
		w.Errs = append(w.Errs, errs...)
		return
	}
	w.Rules = append(w.Rules, wizardRule{Table: table, Builtin: builtin, Top: top, Rule: r, Line: "-A " + chain + " " + line})
}

// managedChain is rulewarden's chain for a built-in chain.
func managedChain(builtin string) string { return rules.ManagedPrefix + builtin }

// wizardEnv is what the wizards need to know about the host and the request.
type wizardEnv struct {
	View     *rules.Ruleset // the draft's view of the ruleset (live plus the user's draft)
	Client   netip.Addr     // the requesting user's address
	SSHPorts []uint16
	UIPort   uint16
}

// service presets for the allow wizard (spec §4.1).
var services = map[string]struct {
	Protos []string
	Port   string
}{
	"ssh":       {[]string{"tcp"}, "22"},
	"http":      {[]string{"tcp"}, "80"},
	"https":     {[]string{"tcp"}, "443"},
	"dns":       {[]string{"tcp", "udp"}, "53"},
	"wireguard": {[]string{"udp"}, "51820"},
}

// wizardInput holds every wizard's fields (unused ones stay empty).
type wizardInput struct {
	Service, Proto, Ports, From, Addr, Iface, Comment string
	Established, Forward, Temporary, AckSelf          bool
	Subnet, OutIface                                  string
	ExtPort, DestIP, DestPort                         string
	Direction, Action                                 string
}

// allowWizard: allow a port or service (spec §4.1).
func allowWizard(in wizardInput, env wizardEnv) wizardResult {
	var w wizardResult
	protos, ports := []string{}, ""
	if svc, ok := services[in.Service]; ok {
		protos, ports = svc.Protos, svc.Port
	} else if in.Service == "custom" {
		switch in.Proto {
		case "tcp", "udp":
			protos = []string{in.Proto}
		case "both":
			protos = []string{"tcp", "udp"}
		default:
			w.errf("proto", "Choose tcp, udp or both")
		}
		ports = strings.TrimSpace(in.Ports)
		if ports == "" {
			w.errf("ports", "Enter a port, a range (8000:8100) or a list (80,443)")
		}
	} else {
		w.errf("service", "Choose a service")
	}
	src := ""
	if in.From != "any" {
		src = strings.TrimSpace(in.Addr)
		if src == "" {
			w.errf("addr", "Enter an address, a subnet or a range, or choose anyone")
		}
	}
	if len(w.Errs) > 0 {
		return w
	}
	if src == "" && touchesManagement(ports, env) {
		w.Warnings = append(w.Warnings, "This opens a management port (SSH or the rulewarden UI) to anyone. Consider allowing only your admin network.")
	}
	if in.Established {
		w.add("filter", "INPUT", true, ruleForm{States: []string{"RELATED", "ESTABLISHED"}, Target: "ACCEPT"})
	}
	for _, p := range protos {
		w.add("filter", "INPUT", false, ruleForm{Src: src, In: strings.TrimSpace(in.Iface), Proto: p, DPort: ports, Comment: strings.TrimSpace(in.Comment), Target: "ACCEPT"})
	}
	return w
}

// needsEstablished reports whether the allow wizard should offer the ESTABLISHED,RELATED
// accept: INPUT drops by default and neither INPUT nor RW-INPUT accepts established traffic.
func needsEstablished(view *rules.Ruleset) bool {
	in := view.Lookup("filter", "INPUT")
	if in == nil || in.Policy != "DROP" {
		return false
	}
	return !hasEstablished(in) && !hasEstablished(view.Lookup("filter", managedChain("INPUT")))
}

func hasEstablished(c *rules.Chain) bool {
	if c == nil {
		return false
	}
	for _, r := range c.Rules {
		if r.Target == nil || r.Target.Name != "ACCEPT" || r.Source != nil || r.InIface != nil || r.Protocol != nil {
			continue
		}
		for _, m := range r.Matches {
			for _, o := range m.Options {
				if (o.Name == "--ctstate" || o.Name == "--state") && len(o.Args) == 1 && !o.Negated &&
					strings.Contains(o.Args[0], "ESTABLISHED") {
					return true
				}
			}
		}
	}
	return false
}

// touchesManagement reports whether a port spec (22, 20:30, 22,443) includes SSH or the UI port.
func touchesManagement(ports string, env wizardEnv) bool {
	mgmt := append(slices.Clone(env.SSHPorts), env.UIPort)
	for _, part := range strings.Split(ports, ",") {
		lo, hi, _ := strings.Cut(part, ":")
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil {
			continue
		}
		if err2 != nil {
			b = a
		}
		for _, p := range mgmt {
			if p != 0 && int(p) >= a && int(p) <= b {
				return true
			}
		}
	}
	return false
}

// readIPForward returns the host's net.ipv4.ip_forward ("0", "1" or "" if unknown). Web
// shares the host's network namespace, so its /proc/sys/net is the host's.
var readIPForward = func() string {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// masqueradeWizard: share an uplink (spec §4.2).
func masqueradeWizard(in wizardInput, _ wizardEnv) wizardResult {
	var w wizardResult
	subnet, out := strings.TrimSpace(in.Subnet), strings.TrimSpace(in.OutIface)
	if _, err := netip.ParsePrefix(subnet); err != nil || !strings.Contains(subnet, "/") {
		w.errf("subnet", "Enter the internal subnet as a CIDR, for example 198.51.100.0/24")
	}
	if out == "" {
		w.errf("out_iface", "Enter the outbound interface, for example eth0")
	}
	if len(w.Errs) > 0 {
		return w
	}
	w.add("nat", "POSTROUTING", false, ruleForm{Src: subnet, Out: out, Comment: strings.TrimSpace(in.Comment), Target: "MASQUERADE"})
	if in.Forward {
		w.add("filter", "FORWARD", false, ruleForm{Src: subnet, Out: out, Target: "ACCEPT"})
		w.add("filter", "FORWARD", false, ruleForm{Dst: subnet, States: []string{"RELATED", "ESTABLISHED"}, Target: "ACCEPT"})
	}
	switch readIPForward() {
	case "1":
		w.Info = append(w.Info, "net.ipv4.ip_forward is 1 on this host: forwarding is on.")
	case "0":
		w.Warnings = append(w.Warnings, "net.ipv4.ip_forward is 0 on this host, so nothing is forwarded until it is set to 1. rulewarden never changes sysctls.")
	default:
		w.Info = append(w.Info, "Requires net.ipv4.ip_forward=1. rulewarden can't read the current value.")
	}
	return w
}

// portForwardWizard: DNAT an external port to an internal host (spec §4.3).
func portForwardWizard(in wizardInput, env wizardEnv) wizardResult {
	var w wizardResult
	proto := in.Proto
	if proto != "tcp" && proto != "udp" {
		w.errf("proto", "Choose tcp or udp")
	}
	ext := strings.TrimSpace(in.ExtPort)
	if n, err := strconv.Atoi(ext); err != nil || n < 1 || n > 65535 {
		w.errf("ext_port", "Enter the external port, 1–65535")
	}
	dest := strings.TrimSpace(in.DestIP)
	if a, err := netip.ParseAddr(dest); err != nil || !a.Is4() {
		w.errf("dest_ip", "Enter the internal host's IPv4 address")
	}
	dport := strings.TrimSpace(in.DestPort)
	if dport == "" {
		dport = ext
	} else if n, err := strconv.Atoi(dport); err != nil || n < 1 || n > 65535 {
		w.errf("dest_port", "Enter the internal port, 1–65535, or leave it empty for the same port")
	}
	src := ""
	if in.From != "any" {
		src = strings.TrimSpace(in.Addr)
		if src == "" {
			w.errf("addr", "Enter an address, a subnet or a range, or choose anyone")
		}
	}
	if len(w.Errs) > 0 {
		return w
	}
	comment := strings.TrimSpace(in.Comment)
	w.add("nat", "PREROUTING", false, ruleForm{Src: src, In: strings.TrimSpace(in.Iface), Proto: proto, DPort: ext, Comment: comment, Target: "DNAT", ToDest: dest + ":" + dport})
	if in.Established {
		w.add("filter", "FORWARD", true, ruleForm{States: []string{"RELATED", "ESTABLISHED"}, Target: "ACCEPT"})
	}
	w.add("filter", "FORWARD", false, ruleForm{Src: src, Dst: dest + "/32", Proto: proto, DPort: dport, States: []string{"NEW"}, Comment: comment, Target: "ACCEPT"})
	if dockerPublishes(env.View, proto, ext) {
		w.Warnings = append(w.Warnings, "Docker publishes "+ext+"/"+proto+" already. rulewarden's rule is evaluated first and will take over this port.")
	}
	if readIPForward() == "0" {
		w.Warnings = append(w.Warnings, "net.ipv4.ip_forward is 0 on this host, so nothing is forwarded until it is set to 1. rulewarden never changes sysctls.")
	}
	return w
}

// needsForwardEstablished reports whether RW-FORWARD lacks an ESTABLISHED,RELATED accept.
func needsForwardEstablished(view *rules.Ruleset) bool {
	return !hasEstablished(view.Lookup("filter", managedChain("FORWARD")))
}

// dockerPublishes reports whether Docker's nat chain DNATs proto/port.
func dockerPublishes(view *rules.Ruleset, proto, port string) bool {
	c := view.Lookup("nat", "DOCKER")
	if c == nil {
		return false
	}
	for _, r := range c.Rules {
		if r.Target == nil || r.Target.Name != "DNAT" || r.Protocol == nil || r.Protocol.Value != proto {
			continue
		}
		for _, m := range r.Matches {
			for _, o := range m.Options {
				if o.Name == "--dport" && len(o.Args) == 1 && o.Args[0] == port {
					return true
				}
			}
		}
	}
	return false
}

// blockWizard: block an address, subnet or range (spec §4.4).
func blockWizard(in wizardInput, env wizardEnv) wizardResult {
	var w wizardResult
	addr := strings.TrimSpace(in.Addr)
	contains, ok := addrContains(addr, env.Client)
	if !ok {
		w.errf("addr", "Enter an IPv4 address, a CIDR such as 203.0.113.0/24, or a range a.b.c.d-e.f.g.h")
	}
	var chains []string
	switch in.Direction {
	case "in":
		chains = []string{"INPUT"}
	case "out":
		chains = []string{"OUTPUT"}
	case "both":
		chains = []string{"INPUT", "OUTPUT"}
	case "forward":
		chains = []string{"FORWARD"}
	default:
		w.errf("direction", "Choose a direction")
	}
	if in.Action != "DROP" && in.Action != "REJECT" {
		w.errf("action", "Choose drop or reject")
	}
	if ok && contains && in.Direction != "forward" && !in.AckSelf {
		w.errf("ack_self", "%s includes your own address %s: this blocks your current connection. Tick the box below only if you mean it.", addr, env.Client)
	}
	if len(w.Errs) > 0 {
		return w
	}
	if contains && in.Direction != "forward" {
		w.Warnings = append(w.Warnings, "This blocks your own address "+env.Client.String()+". The apply will be treated as risky.")
	}
	comment := strings.TrimSpace(in.Comment)
	if in.Temporary {
		comment = strings.TrimSpace(comment + " (temporary)")
	}
	for _, c := range chains {
		f := ruleForm{Comment: comment, Target: in.Action}
		if c == "OUTPUT" {
			f.Dst = addr
		} else {
			f.Src = addr
		}
		w.add("filter", c, true, f)
	}
	return w
}

// addrContains parses an address, CIDR or range and reports whether it contains a.
func addrContains(s string, a netip.Addr) (contains, ok bool) {
	if lo, hi, isRange := strings.Cut(s, "-"); isRange {
		l, err1 := netip.ParseAddr(lo)
		h, err2 := netip.ParseAddr(hi)
		if err1 != nil || err2 != nil || !l.Is4() || !h.Is4() || h.Less(l) {
			return false, false
		}
		return a.IsValid() && !a.Less(l) && !h.Less(a), true
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			return false, false
		}
		return a.IsValid() && p.Masked().Contains(a), true
	}
	x, err := netip.ParseAddr(s)
	if err != nil || !x.Is4() {
		return false, false
	}
	return x == a, true
}

// ensureManaged makes sure rulewarden's chain for builtin exists in the draft and is hooked
// at the top of its parent: the built-in chain itself, or DOCKER-USER for FORWARD on a Docker
// host (CLAUDE.md invariant 2). It returns what it did, for the preview.
func ensureManaged(base *rules.Ruleset, cs *rules.ChangeSet, table, builtin string) ([]string, error) {
	rw := managedChain(builtin)
	var notes []string
	if DraftChain(base, cs, table, rw) == nil {
		if err := CreateChain(base, cs, table, rw); err != nil {
			return nil, err
		}
		notes = append(notes, "create chain "+table+"/"+rw)
	}
	parent := builtin
	if table == "filter" && builtin == "FORWARD" && DraftChain(base, cs, table, "DOCKER-USER") != nil {
		parent = "DOCKER-USER"
	}
	for _, p := range []string{parent, builtin} {
		if c := DraftChain(base, cs, table, p); c != nil {
			for _, r := range c.Rules {
				if r.Target != nil && r.Target.Name == rw {
					return notes, nil
				}
			}
		}
	}
	hook, err := rules.ParseRule("-j " + rw)
	if err != nil {
		return nil, err
	}
	if err := InsertRule(base, cs, table, parent, 0, hook); err != nil {
		return nil, err
	}
	return append(notes, "add the hook -A "+parent+" -j "+rw+" at the top of "+table+"/"+parent), nil
}

// applyWizard adds the generated rules to cs. Rules marked Top keep their order at the top.
func applyWizard(base *rules.Ruleset, cs *rules.ChangeSet, res wizardResult) ([]string, error) {
	var notes []string
	top := map[string]int{}
	for _, wr := range res.Rules {
		n, err := ensureManaged(base, cs, wr.Table, wr.Builtin)
		if err != nil {
			return nil, err
		}
		notes = append(notes, n...)
		rw := managedChain(wr.Builtin)
		pos := -1
		if wr.Top {
			k := wr.Table + "/" + rw
			pos = top[k]
			top[k]++
		}
		if err := InsertRule(base, cs, wr.Table, rw, pos, wr.Rule.Clone()); err != nil {
			return nil, err
		}
	}
	return notes, nil
}
