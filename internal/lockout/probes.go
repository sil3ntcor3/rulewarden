package lockout

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// Env describes the session the apply is requested from.
type Env struct {
	ClientIP netip.Addr // the requesting user's source address
	LocalIP  netip.Addr // the host address the request arrived on; invalid if unknown
	InIface  string     // the interface the client's packets arrive on; "" if unknown
	SSHPorts []uint16   // default {22}
	UIPort   uint16
}

// Probe is one row of the lockout or Docker impact table.
type Probe struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Live      Result `json:"live"`
	After     Result `json:"after"`
	Regressed bool   `json:"regressed"` // ACCEPT before, DROP/REJECT/UNKNOWN after
}

// Report is the full analysis of a draft.
type Report struct {
	Lockout        []Probe `json:"lockout"`
	DockerRelevant bool    `json:"docker_relevant"`
	Docker         []Probe `json:"docker,omitempty"`
	Risky          bool    `json:"risky"`
}

// External placeholder addresses (RFC 5737) used when the real one is unknown.
var (
	someClient   = netip.MustParseAddr("203.0.113.50")
	someInternet = netip.MustParseAddr("198.51.100.1")
)

const ephemeral = 50000

// Analyze evaluates the lockout probes, and the Docker impact probes when touched (a list of
// "table/chain" keys changed by the draft) includes a chain Docker's traffic passes through.
func Analyze(live, draft *rules.Ruleset, env Env, touched []string) Report {
	var rep Report
	in := clientIface(env, live)
	add := func(list *[]Probe, id, label string, f func(rs *rules.Ruleset) Result) {
		p := Probe{ID: id, Label: label, Live: f(live), After: f(draft)}
		p.Regressed = p.Live.Verdict == Accept && p.After.Verdict != Accept
		rep.Risky = rep.Risky || p.Regressed
		*list = append(*list, p)
	}
	client := env.ClientIP
	if !client.IsValid() {
		client = someClient
	}
	ssh := env.SSHPorts
	if len(ssh) == 0 {
		ssh = []uint16{22}
	}
	newConn := func(port uint16) Packet {
		return Packet{Src: client, Dst: env.LocalIP, DstLocal: true, SrcLocal: client.IsLoopback(),
			Proto: "tcp", SPort: ephemeral, DPort: port, SYN: true, State: "NEW", In: in, Out: Iface{Known: true}}
	}
	for _, port := range ssh {
		add(&rep.Lockout, fmt.Sprintf("ssh-%d", port), fmt.Sprintf("SSH %d/tcp from your IP %s", port, client),
			func(rs *rules.Ruleset) Result { return EvalInput(rs, newConn(port)) })
	}
	if env.UIPort != 0 {
		add(&rep.Lockout, "ui", fmt.Sprintf("UI %d/tcp from your IP", env.UIPort),
			func(rs *rules.Ruleset) Result { return EvalInput(rs, newConn(env.UIPort)) })
	}
	est := newConn(ssh[0])
	est.SYN, est.State = false, "ESTABLISHED"
	add(&rep.Lockout, "established", "Established return traffic from your IP",
		func(rs *rules.Ruleset) Result { return EvalInput(rs, est) })

	rep.DockerRelevant = live.Lookup("nat", "DOCKER") != nil && dockerRelevant(touched)
	if !rep.DockerRelevant {
		return rep
	}
	bridges := Bridges(live)
	for _, pp := range PublishedPorts(live) {
		pp := pp
		label := fmt.Sprintf("%d/%s → %s", pp.HostPort, pp.Proto, pp.To)
		if pp.HostIP.IsValid() {
			label = pp.HostIP.String() + ":" + label
		}
		add(&rep.Docker, fmt.Sprintf("port-%s-%d", pp.Proto, pp.HostPort), label,
			func(rs *rules.Ruleset) Result { return EvalPublished(rs, pp, client, env.LocalIP, bridges) })
	}
	for _, b := range bridges {
		b := b
		add(&rep.Docker, "egress-"+b.Iface, fmt.Sprintf("Container egress from %s (%s)", b.Iface, b.Subnet),
			func(rs *rules.Ruleset) Result { return EvalEgress(rs, b, env.LocalIP, bridges) })
	}
	return rep
}

func dockerRelevant(touched []string) bool {
	for _, k := range touched {
		t, c, _ := strings.Cut(k, "/")
		switch {
		case t == "ipset":
			return true
		case t == "filter" && (c == "FORWARD" || strings.HasPrefix(c, "DOCKER")):
			return true
		case t == "nat" && (c == "PREROUTING" || c == "OUTPUT" || c == "POSTROUTING" || strings.HasPrefix(c, "DOCKER")):
			return true
		case t == "raw" && c == "PREROUTING":
			return true
		case t == "mangle" && (c == "PREROUTING" || c == "FORWARD" || c == "POSTROUTING"):
			return true
		}
	}
	return false
}

// clientIface returns what we know about the interface the client's packets arrive on.
func clientIface(env Env, live *rules.Ruleset) Iface {
	if env.InIface != "" {
		return Iface{Name: env.InIface, Known: true}
	}
	if env.ClientIP.IsLoopback() {
		return Iface{Name: "lo", Known: true}
	}
	return Iface{Not: notExternal(Bridges(live))}
}

func notExternal(bs []Bridge) []string {
	n := []string{"lo", "docker0"}
	for _, b := range bs {
		n = append(n, b.Iface)
	}
	return n
}

// EvalInput evaluates a packet addressed to the host itself.
func EvalInput(rs *rules.Ruleset, p Packet) Result {
	e := &evaluator{rs: rs}
	bs := []branch{{pkt: p}}
	bs = e.hook(bs, "raw", "PREROUTING")
	bs = e.hook(bs, "mangle", "PREROUTING")
	if p.State == "NEW" {
		bs = e.hook(bs, "nat", "PREROUTING")
		for i := range bs {
			if bs[i].verdict == "" && bs[i].dnatTo != "" && !bs[i].pkt.DstLocal && !strings.HasPrefix(bs[i].dnatTo, "local port") {
				bs[i].verdict, bs[i].reason = Unknown, "redirected by DNAT to "+bs[i].dnatTo
			} else if bs[i].verdict == "" && bs[i].pkt.DPort != p.DPort {
				bs[i].verdict, bs[i].reason = Unknown, fmt.Sprintf("redirected to port %d", bs[i].pkt.DPort)
			}
		}
	}
	bs = e.hook(bs, "mangle", "INPUT")
	bs = e.hook(bs, "filter", "INPUT")
	return collapse(bs)
}

// PublishedPort is a Docker port mapping found in nat DOCKER.
type PublishedPort struct {
	Proto    string
	HostIP   netip.Addr // invalid: all host addresses
	HostPort uint16
	To       string // container ip:port
	Bridge   string // the bridge the rule excludes with "! -i", if any
}

// PublishedPorts lists the DNAT rules in nat DOCKER, skipping loopback-only bindings.
func PublishedPorts(rs *rules.Ruleset) []PublishedPort {
	c := rs.Lookup("nat", "DOCKER")
	if c == nil {
		return nil
	}
	var out []PublishedPort
	for _, r := range c.Rules {
		name, _, opts := targetOf(r)
		if name != "DNAT" || r.Protocol == nil {
			continue
		}
		pp := PublishedPort{Proto: r.Protocol.Value}
		if r.Dest != nil && !r.Dest.Negated {
			if p, ok := parsePrefix(r.Dest.Value); ok && p.IsSingleIP() {
				pp.HostIP = p.Addr()
			}
		}
		if pp.HostIP.IsLoopback() {
			continue
		}
		if r.InIface != nil && r.InIface.Negated {
			pp.Bridge = r.InIface.Value
		}
		for _, m := range r.Matches {
			if m.Module != pp.Proto {
				continue
			}
			if o, ok := opt(m, "--dport", "--destination-port"); ok {
				pp.HostPort, _ = firstPort(strings.SplitN(arg(o), ":", 2)[0])
			}
		}
		for _, o := range opts {
			if o.Name == "--to-destination" {
				pp.To = arg(o)
			}
		}
		if pp.HostPort == 0 || pp.To == "" {
			continue
		}
		out = append(out, pp)
	}
	return out
}

// Bridge is a Docker bridge network with outbound NAT.
type Bridge struct {
	Iface  string
	Subnet netip.Prefix
}

// Bridges finds Docker bridge networks from their nat POSTROUTING masquerade rules
// ("-s SUBNET ! -o IFACE -j MASQUERADE").
func Bridges(rs *rules.Ruleset) []Bridge {
	c := rs.Lookup("nat", "POSTROUTING")
	if c == nil {
		return nil
	}
	var out []Bridge
	seen := map[string]bool{}
	for _, r := range c.Rules {
		name, _, _ := targetOf(r)
		if name != "MASQUERADE" || r.Source == nil || r.Source.Negated || r.OutIface == nil || !r.OutIface.Negated {
			continue
		}
		p, ok := parsePrefix(r.Source.Value)
		if !ok || p.Bits() == 0 || seen[r.OutIface.Value] {
			continue
		}
		seen[r.OutIface.Value] = true
		out = append(out, Bridge{Iface: r.OutIface.Value, Subnet: p})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Iface < out[j].Iface })
	return out
}

func bridgeFor(a netip.Addr, bs []Bridge) (string, bool) {
	for _, b := range bs {
		if a.IsValid() && b.Subnet.Contains(a) {
			return b.Iface, true
		}
	}
	return "", false
}

// EvalPublished follows a new connection to a published port through nat PREROUTING (DNAT)
// and filter FORWARD.
func EvalPublished(rs *rules.Ruleset, pp PublishedPort, client, local netip.Addr, bridges []Bridge) Result {
	dst := local
	if pp.HostIP.IsValid() {
		dst = pp.HostIP
	}
	var not []netip.Prefix
	for _, b := range bridges {
		not = append(not, b.Subnet) // the client targets the host, not a container address
	}
	p := Packet{Src: client, Dst: dst, DstNot: not, DstLocal: true, Proto: pp.Proto, SPort: ephemeral, DPort: pp.HostPort,
		SYN: pp.Proto == "tcp", State: "NEW", In: Iface{Not: notExternal(bridges)}, Out: Iface{Not: []string{"lo"}}}
	e := &evaluator{rs: rs}
	bs := []branch{{pkt: p}}
	bs = e.hook(bs, "raw", "PREROUTING")
	bs = e.hook(bs, "mangle", "PREROUTING")
	bs = e.hook(bs, "nat", "PREROUTING")
	for i := range bs {
		b := &bs[i]
		if b.verdict != "" {
			continue
		}
		if b.dnatTo == "" || b.pkt.DstLocal {
			b.verdict, b.reason = Drop, "no longer DNATed to the container"
			continue
		}
		if br, ok := bridgeFor(b.pkt.Dst, bridges); ok {
			b.pkt.Out = Iface{Name: br, Known: true}
		} else {
			b.pkt.Out = Iface{}
		}
	}
	bs = e.hook(bs, "mangle", "FORWARD")
	bs = e.hook(bs, "filter", "FORWARD")
	r := collapse(bs)
	if r.Verdict == Accept {
		r.Reason = "forwarded"
	}
	return r
}

// EvalEgress checks that a container on bridge b can open an outbound connection: FORWARD
// accepts it, nat POSTROUTING masquerades it, and the reply is forwarded back.
func EvalEgress(rs *rules.Ruleset, b Bridge, local netip.Addr, bridges []Bridge) Result {
	src := b.Subnet.Addr().Next().Next()
	out := Packet{Src: src, Dst: someInternet, Proto: "tcp", SPort: ephemeral, DPort: 443, SYN: true, State: "NEW",
		In: Iface{Name: b.Iface, Known: true}, Out: Iface{Not: notExternal(bridges)}}
	e := &evaluator{rs: rs}
	bs := []branch{{pkt: out}}
	for _, h := range [][2]string{{"raw", "PREROUTING"}, {"mangle", "PREROUTING"}, {"nat", "PREROUTING"},
		{"mangle", "FORWARD"}, {"filter", "FORWARD"}, {"mangle", "POSTROUTING"}} {
		bs = e.hook(bs, h[0], h[1])
	}
	// nat POSTROUTING: record whether the packet was masqueraded.
	var nb []branch
	for _, br := range bs {
		if br.verdict != "" {
			nb = append(nb, br)
			continue
		}
		for _, o := range e.hook([]branch{br}, "nat", "POSTROUTING") {
			if o.verdict == "" && !o.masq {
				o.verdict, o.reason = Drop, "not masqueraded in nat POSTROUTING"
			}
			nb = append(nb, o)
		}
	}
	if r := collapse(nb); r.Verdict != Accept {
		return r
	}
	// The reply arrives addressed to the host (masqueraded). Conntrack reverses the NAT at the
	// nat PREROUTING priority, so raw and mangle PREROUTING still see the host address.
	var not []netip.Prefix
	for _, br := range bridges {
		not = append(not, br.Subnet)
	}
	ret := Packet{Src: someInternet, Dst: local, DstNot: not, DstLocal: true, Proto: "tcp", SPort: 443, DPort: ephemeral,
		State: "ESTABLISHED", In: Iface{Not: notExternal(bridges)}, Out: Iface{Name: b.Iface, Known: true}}
	e = &evaluator{rs: rs}
	bs = []branch{{pkt: ret}}
	bs = e.hook(bs, "raw", "PREROUTING")
	bs = e.hook(bs, "mangle", "PREROUTING")
	for i := range bs {
		bs[i].pkt.Dst, bs[i].pkt.DstNot, bs[i].pkt.DstLocal = src, nil, false
	}
	bs = e.hook(bs, "mangle", "FORWARD")
	bs = e.hook(bs, "filter", "FORWARD")
	r := collapse(bs)
	if r.Verdict != Accept && r.Verdict != Unknown {
		r.Reason = strings.TrimSpace("reply traffic blocked " + r.Reason)
	} else if r.Verdict == Accept {
		r.Reason = "forwarded and masqueraded"
	}
	return r
}

// collapse merges the branches of one evaluation into a single result.
func collapse(bs []branch) Result {
	if len(bs) == 0 {
		return Result{Verdict: Unknown, Reason: "no evaluation"}
	}
	final := func(b branch) Verdict {
		if b.verdict == "" {
			return Accept
		}
		return b.verdict
	}
	first := bs[0]
	same := true
	for _, b := range bs[1:] {
		if final(b) != final(first) {
			same = false
			break
		}
	}
	if same && final(first) != Unknown {
		r := Result{Verdict: final(first), Where: first.where} // for ACCEPT: the last hook's accepting rule or policy
		if first.reason != retMarker {
			r.Reason = first.reason
		}
		return r
	}
	// Disagreement or an explicit UNKNOWN: explain.
	seen := map[string]bool{}
	var why []string
	for _, b := range bs {
		if b.verdict == Unknown && b.reason != "" && !seen[b.reason] {
			seen[b.reason] = true
			why = append(why, b.reason)
		}
		for _, a := range b.assumed {
			a = strings.TrimSuffix(strings.TrimSuffix(a, " assumed to match"), " assumed not to match")
			if !seen[a] {
				seen[a] = true
				why = append(why, a+" not modelled")
			}
		}
	}
	return Result{Verdict: Unknown, Reason: strings.Join(why, "; ")}
}
