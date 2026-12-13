// Package lockout evaluates probe packets against a ruleset so that the UI can say what an
// apply will do to SSH, the UI itself, established sessions and Docker's published ports
// (docs/architecture.md §5.4).
//
// The evaluator is deliberately conservative. A match it cannot model makes the evaluation
// fork: both outcomes are followed, and if they disagree the verdict is UNKNOWN, naming the
// match. It never sees native nftables tables.
package lockout

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// Verdict is the fate of a probe packet.
type Verdict string

const (
	Accept  Verdict = "ACCEPT"
	Drop    Verdict = "DROP"
	Reject  Verdict = "REJECT"
	Unknown Verdict = "UNKNOWN"
)

// Iface describes the interface a packet uses. When Known is false the name is unknown, but it
// is none of Not (for example "lo" and the Docker bridges for traffic from a remote client).
// Known with an empty Name means "no interface" (the output interface on the INPUT path).
type Iface struct {
	Name  string
	Known bool
	Not   []string
}

// Packet is a probe packet.
type Packet struct {
	Src, Dst   netip.Addr     // invalid means unknown
	DstNot     []netip.Prefix // when Dst is unknown: networks it is known not to be in
	SrcLocal   bool           // addrtype LOCAL for the source
	DstLocal   bool           // addrtype LOCAL for the destination
	Proto      string         // tcp, udp or icmp
	SPort      uint16
	DPort      uint16
	SYN        bool   // TCP SYN without ACK (a new connection); otherwise ACK set
	State      string // NEW, ESTABLISHED or RELATED
	DNAT, SNAT bool   // conntrack status flags (virtual ctstates DNAT/SNAT)
	In, Out    Iface
}

// Where locates the rule (or policy) that decided a verdict.
type Where struct {
	Table, Chain string
	Rule         int // 1-based; 0 means the chain policy
}

func (w Where) String() string {
	if w.Chain == "" {
		return ""
	}
	if w.Rule == 0 {
		return fmt.Sprintf("%s policy (%s)", w.Chain, w.Table)
	}
	return fmt.Sprintf("rule %d in %s (%s)", w.Rule, w.Chain, w.Table)
}

// Result is the outcome of evaluating one probe.
type Result struct {
	Verdict Verdict
	Where   Where
	Reason  string // for UNKNOWN: which matches could not be modelled; otherwise optional detail
}

func (r Result) String() string {
	s := string(r.Verdict)
	if w := r.Where.String(); w != "" {
		s += " (" + w + ")"
	}
	if r.Reason != "" {
		s += ": " + r.Reason
	}
	return s
}

type tri int8

const (
	no tri = iota
	yes
	unk
)

func boolTri(b bool) tri {
	if b {
		return yes
	}
	return no
}

func (t tri) neg(n bool) tri {
	if !n || t == unk {
		return t
	}
	if t == yes {
		return no
	}
	return yes
}

func and(a, b tri) tri {
	if a == no || b == no {
		return no
	}
	if a == unk || b == unk {
		return unk
	}
	return yes
}

// maxBranches caps the number of forks one probe may produce.
const maxBranches = 64

// branch is one path through the ruleset.
type branch struct {
	pkt     Packet
	verdict Verdict // "" while still traversing; Accept/Drop/Reject/Unknown when decided
	where   Where
	assumed []string // unknown matches taken as true or false on this path
	reason  string
	// nat results
	dnatTo string // set when a nat rule rewrote the destination
	masq   bool   // nat POSTROUTING: source NAT applied
}

type evaluator struct {
	rs       *rules.Ruleset
	branches int
	overflow bool
}

// hook evaluates one built-in chain of one table for every input branch. A branch that leaves
// the hook with ACCEPT has verdict "" again so that the next hook runs.
func (e *evaluator) hook(in []branch, table, chain string) []branch {
	var out []branch
	for _, b := range in {
		if b.verdict != "" {
			out = append(out, b)
			continue
		}
		c := e.rs.Lookup(table, chain)
		if c == nil {
			out = append(out, b)
			continue
		}
		for _, r := range e.chain(b, table, c, 0) {
			if r.verdict == "" { // fell off the end of a built-in chain: policy
				pol := Verdict(c.Policy)
				if pol == "" {
					pol = Accept
				}
				r.verdict = pol
				r.where = Where{Table: table, Chain: chain}
			}
			if r.verdict == Accept {
				r.verdict = "" // continue with the next hook
			}
			out = append(out, r)
		}
	}
	return out
}

const maxDepth = 32

// chain runs the rules of c for b. Branches returned with verdict "" fell off the end or hit
// RETURN; the caller continues after the jump.
func (e *evaluator) chain(b branch, table string, c *rules.Chain, depth int) []branch {
	if depth > maxDepth {
		b.verdict, b.reason = Unknown, "jump depth limit"
		return []branch{b}
	}
	cur := []branch{b}
	var done []branch
	for i, r := range c.Rules {
		var next []branch
		for _, br := range cur {
			res, why := matchRule(r, &br.pkt, e.rs.IPSets)
			if res == unk && e.branches+1 > maxBranches {
				e.overflow = true
				br.verdict, br.reason = Unknown, "too many unmodelled matches"
				done = append(done, br)
				continue
			}
			if res == no || res == unk {
				nb := br
				if res == unk {
					e.branches++
					nb.assumed = append(append([]string(nil), br.assumed...),
						fmt.Sprintf("%s (rule %d in %s) assumed not to match", why, i+1, c.Name))
				}
				next = append(next, nb)
			}
			if res == yes || res == unk {
				yb := br
				if res == unk {
					yb.assumed = append(append([]string(nil), br.assumed...),
						fmt.Sprintf("%s (rule %d in %s) assumed to match", why, i+1, c.Name))
				}
				for _, o := range e.target(yb, table, c, i, r, depth) {
					if o.verdict == "" && !o.retFromGoto() {
						next = append(next, o.clearRet())
					} else {
						done = append(done, o)
					}
				}
			}
		}
		cur = next
		if len(cur) == 0 {
			break
		}
	}
	return append(done, cur...)
}

// retMarker is stored in reason while a RETURN unwinds through a goto.
const retMarker = "\x00goto-return"

func (b branch) retFromGoto() bool { return b.verdict == "" && b.reason == retMarker }
func (b branch) clearRet() branch {
	if b.reason == retMarker {
		b.reason = ""
	}
	return b
}

var nonTerminating = map[string]bool{
	"LOG": true, "NFLOG": true, "ULOG": true, "MARK": true, "CONNMARK": true, "TRACE": true,
	"CT": true, "NOTRACK": true, "TOS": true, "TTL": true, "DSCP": true, "TCPMSS": true,
	"CHECKSUM": true, "AUDIT": true, "SET": true, "CLASSIFY": true, "SECMARK": true,
	"CONNSECMARK": true, "IDLETIMER": true, "LED": true, "HMARK": true, "ECN": true,
}

// target applies the target of a matching rule.
func (e *evaluator) target(b branch, table string, c *rules.Chain, idx int, r *rules.Rule, depth int) []branch {
	where := Where{Table: table, Chain: c.Name, Rule: idx + 1}
	name, isGoto, opts := targetOf(r)
	switch {
	case name == "":
		return []branch{b} // no target: counters only
	case name == "ACCEPT":
		b.verdict, b.where = Accept, where
		return []branch{b}
	case name == "DROP":
		b.verdict, b.where = Drop, where
		return []branch{b}
	case name == "REJECT":
		b.verdict, b.where = Reject, where
		return []branch{b}
	case name == "RETURN":
		if c.Builtin { // RETURN from a built-in chain: the policy decides
			b.verdict, b.where = Verdict(policyOf(c)), Where{Table: table, Chain: c.Name}
			return []branch{b}
		}
		b.reason = retMarker // stop this chain; the caller resumes after its jump
		return []branch{b}
	case nonTerminating[name]:
		return []branch{b}
	case name == "DNAT" || name == "REDIRECT":
		return []branch{dnat(b, where, name, opts)}
	case name == "MASQUERADE" || name == "SNAT":
		b.masq, b.verdict, b.where = true, Accept, where
		b.pkt.SNAT = true
		return []branch{b}
	}
	sub := e.rs.Lookup(table, name)
	if sub == nil || sub.Builtin {
		b.verdict, b.where, b.reason = Unknown, where, "target "+name+" not modelled"
		return []branch{b}
	}
	var out []branch
	for _, o := range e.chain(b, table, sub, depth+1) {
		if o.verdict != "" {
			out = append(out, o)
			continue
		}
		o = o.clearRet()
		if isGoto {
			// Falling off a goto chain returns to this chain's caller.
			if c.Builtin {
				o.verdict, o.where = Verdict(policyOf(c)), Where{Table: table, Chain: c.Name}
			} else {
				o.reason = retMarker
			}
		}
		out = append(out, o)
	}
	return out
}

func policyOf(c *rules.Chain) string {
	if c.Policy == "" {
		return string(Accept)
	}
	return c.Policy
}

// dnat rewrites the destination. The new destination is not a local address unless it is a
// loopback address or REDIRECT is used.
func dnat(b branch, where Where, name string, opts []rules.Option) branch {
	b.verdict, b.where = Accept, where
	b.pkt.DNAT = true
	if name == "REDIRECT" {
		for _, o := range opts {
			if o.Name == "--to-ports" && len(o.Args) == 1 {
				if p, ok := firstPort(o.Args[0]); ok {
					b.pkt.DPort = p
				}
			}
		}
		b.dnatTo = fmt.Sprintf("local port %d", b.pkt.DPort)
		return b
	}
	for _, o := range opts {
		if o.Name != "--to-destination" || len(o.Args) != 1 {
			continue
		}
		dst := o.Args[0]
		b.dnatTo = dst
		host, port := dst, ""
		if h, p, ok := strings.Cut(dst, ":"); ok {
			host, port = h, p
		}
		if h, _, ok := strings.Cut(host, "-"); ok { // address range: take the first
			host = h
		}
		if a, err := netip.ParseAddr(host); err == nil {
			b.pkt.Dst = a
			b.pkt.DstLocal = a.IsLoopback()
		} else if host != "" {
			b.pkt.Dst, b.pkt.DstNot = netip.Addr{}, nil
		}
		if p, ok := firstPort(port); ok {
			b.pkt.DPort = p
		}
	}
	return b
}

func firstPort(s string) (uint16, bool) {
	if s == "" {
		return 0, false
	}
	if a, _, ok := strings.Cut(s, "-"); ok {
		s = a
	}
	n, err := strconv.ParseUint(s, 10, 16)
	return uint16(n), err == nil
}

// targetOf returns a rule's target, falling back to the raw text of an unmodelled rule.
func targetOf(r *rules.Rule) (name string, isGoto bool, opts []rules.Option) {
	if r.Target != nil {
		return r.Target.Name, r.Target.Goto, r.Target.Options
	}
	if r.Raw != "" {
		f := strings.Fields(r.Raw)
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "-j" || f[i] == "-g" || f[i] == "--jump" || f[i] == "--goto" {
				return f[i+1], f[i] == "-g" || f[i] == "--goto", nil
			}
		}
	}
	return "", false, nil
}

// matchRule decides whether r matches p. For unk it also names the unmodelled part.
func matchRule(r *rules.Rule, p *Packet, sets rules.IPSets) (tri, string) {
	if !r.Modelled {
		// Base fields may still rule the packet out.
		res := baseMatch(r, p)
		if res == no {
			return no, ""
		}
		why := "unmodelled rule"
		if r.Raw != "" {
			f := strings.Fields(r.Raw)
			var mods []string
			for i := 0; i+1 < len(f); i++ {
				if f[i] == "-m" || f[i] == "--match" {
					mods = append(mods, "-m "+f[i+1])
				}
			}
			if len(mods) > 0 {
				why += " (" + strings.Join(mods, " ") + ")"
			}
		}
		return unk, why
	}
	res := baseMatch(r, p)
	if res == no {
		return no, ""
	}
	why := ""
	if res == unk {
		why = "address or interface"
	}
	for _, m := range r.Matches {
		mr, mw := matchModule(m, r, p, sets)
		if mr == no {
			return no, ""
		}
		if mr == unk && why == "" {
			why = mw
		}
		res = and(res, mr)
	}
	return res, why
}

func baseMatch(r *rules.Rule, p *Packet) tri {
	res := yes
	if r.Source != nil {
		res = and(res, addrIn(p.Src, r.Source.Value).neg(r.Source.Negated))
	}
	if r.Dest != nil {
		res = and(res, addrIn(p.Dst, r.Dest.Value, p.DstNot...).neg(r.Dest.Negated))
	}
	if r.InIface != nil {
		res = and(res, ifaceMatch(p.In, r.InIface.Value).neg(r.InIface.Negated))
	}
	if r.OutIface != nil {
		res = and(res, ifaceMatch(p.Out, r.OutIface.Value).neg(r.OutIface.Negated))
	}
	if r.Protocol != nil {
		res = and(res, protoMatch(p.Proto, r.Protocol.Value).neg(r.Protocol.Negated))
	}
	if r.Fragment != nil {
		res = and(res, no.neg(r.Fragment.Negated)) // probes are never fragments
	}
	return res
}

func parsePrefix(s string) (netip.Prefix, bool) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	// Dotted netmask form a.b.c.d/255.255.255.0.
	a, m, _ := strings.Cut(s, "/")
	addr, err1 := netip.ParseAddr(a)
	mask, err2 := netip.ParseAddr(m)
	if err1 != nil || err2 != nil || !mask.Is4() {
		return netip.Prefix{}, false
	}
	b := mask.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	bits := 0
	for v&0x80000000 != 0 {
		bits++
		v <<= 1
	}
	if v != 0 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, bits).Masked(), true
}

func addrIn(a netip.Addr, spec string, not ...netip.Prefix) tri {
	var any bool
	res := no
	for _, part := range strings.Split(spec, ",") { // iptables-save never joins, but be safe
		p, ok := parsePrefix(part)
		if !ok {
			return unk
		}
		if p.Bits() == 0 {
			any = true
		}
		if !a.IsValid() {
			if !within(p, not) {
				res = unk
			}
			continue
		}
		if p.Contains(a) {
			return yes
		}
	}
	if any {
		return yes
	}
	return res
}

// within reports whether p lies entirely inside one of nets.
func within(p netip.Prefix, nets []netip.Prefix) bool {
	for _, n := range nets {
		if n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func ifaceNameMatch(name, pat string) bool {
	if strings.HasSuffix(pat, "+") {
		return strings.HasPrefix(name, strings.TrimSuffix(pat, "+"))
	}
	return name == pat
}

func ifaceMatch(i Iface, pat string) tri {
	if pat == "+" {
		return boolTri(!(i.Known && i.Name == ""))
	}
	if i.Known {
		return boolTri(i.Name != "" && ifaceNameMatch(i.Name, pat))
	}
	if !strings.HasSuffix(pat, "+") {
		for _, n := range i.Not {
			if n == pat {
				return no
			}
		}
	}
	return unk
}

var protoNums = map[string]string{"6": "tcp", "17": "udp", "1": "icmp"}

func protoMatch(have, want string) tri {
	want = strings.ToLower(want)
	if n, ok := protoNums[want]; ok {
		want = n
	}
	if want == "all" || want == "0" {
		return yes
	}
	return boolTri(want == have)
}

func opt(m rules.Match, names ...string) (rules.Option, bool) {
	for _, o := range m.Options {
		for _, n := range names {
			if o.Name == n {
				return o, true
			}
		}
	}
	return rules.Option{}, false
}

func arg(o rules.Option) string {
	if len(o.Args) == 0 {
		return ""
	}
	return o.Args[0]
}

// portIn reports whether port p is in a "a", "a:b" or comma-separated list of those.
func portIn(p uint16, spec string) tri {
	for _, part := range strings.Split(spec, ",") {
		lo, hi, isRange := strings.Cut(part, ":")
		l, err := strconv.ParseUint(defaultStr(lo, "0"), 10, 16)
		if err != nil {
			return unk // service names are resolved by iptables-save; anything else is odd
		}
		h := l
		if isRange {
			if h, err = strconv.ParseUint(defaultStr(hi, "65535"), 10, 16); err != nil {
				return unk
			}
		}
		if uint64(p) >= l && uint64(p) <= h {
			return yes
		}
	}
	return no
}

func defaultStr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func (p *Packet) tcpFlags() map[string]bool {
	if p.SYN {
		return map[string]bool{"SYN": true}
	}
	return map[string]bool{"ACK": true}
}

func flagsMatch(p *Packet, mask, comp string) tri {
	set := p.tcpFlags()
	list := func(s string) []string {
		if s == "ALL" {
			return []string{"SYN", "ACK", "FIN", "RST", "URG", "PSH"}
		}
		if s == "NONE" {
			return nil
		}
		return strings.Split(s, ",")
	}
	want := map[string]bool{}
	for _, f := range list(comp) {
		want[f] = true
	}
	for _, f := range list(mask) {
		if set[f] != want[f] {
			return no
		}
	}
	return yes
}

var stateNames = map[string]bool{"NEW": true, "ESTABLISHED": true, "RELATED": true, "INVALID": true, "UNTRACKED": true, "DNAT": true, "SNAT": true}

func stateMatch(p *Packet, spec string) tri {
	for _, s := range strings.Split(spec, ",") {
		if !stateNames[s] {
			return unk
		}
		switch s {
		case "DNAT":
			if p.DNAT {
				return yes
			}
		case "SNAT":
			if p.SNAT {
				return yes
			}
		default:
			if s == p.State {
				return yes
			}
		}
	}
	return no
}

func addrtypeMatch(local bool, spec string) tri {
	res := no
	for _, t := range strings.Split(spec, ",") {
		switch t {
		case "LOCAL":
			if local {
				return yes
			}
		case "UNICAST":
			return yes // probes are unicast
		case "BROADCAST", "MULTICAST", "ANYCAST", "BLACKHOLE", "UNREACHABLE", "PROHIBIT", "NAT", "XRESOLVE", "THROW", "UNSPEC":
		default:
			res = unk
		}
	}
	return res
}

// matchModule evaluates one -m group. Options not listed here make the group unknown.
func matchModule(m rules.Match, r *rules.Rule, p *Packet, sets rules.IPSets) (tri, string) {
	label := "-m " + m.Module
	res := yes
	each := func(f func(o rules.Option) tri) {
		for _, o := range m.Options {
			res = and(res, f(o).neg(o.Negated))
		}
	}
	switch m.Module {
	case "set":
		if len(m.Options) != 1 {
			return unk, label
		}
		each(func(o rules.Option) tri {
			if o.Name != "--match-set" || len(o.Args) != 2 {
				return unk
			}
			name, dir := o.Args[0], o.Args[1]
			label += " " + name
			s, ok := sets[name]
			if !ok || (dir != "src" && dir != "dst") {
				return unk
			}
			members := s.Members
			if s.Type == rules.SetList {
				members = nil
				for _, child := range s.Members {
					if sets[child].Type != rules.AddressSet {
						return unk
					}
					members = append(members, sets[child].Members...)
				}
			}
			result := no
			for _, v := range members {
				t := addrIn(p.Src, v)
				if dir == "dst" {
					t = addrIn(p.Dst, v, p.DstNot...)
				}
				if t == yes {
					return yes
				}
				if t == unk {
					result = unk
				}
			}
			return result
		})
	case "comment":
		return yes, ""
	case "tcp", "udp":
		if p.Proto != m.Module {
			return no, ""
		}
		each(func(o rules.Option) tri {
			switch o.Name {
			case "--dport", "--destination-port":
				return portIn(p.DPort, arg(o))
			case "--sport", "--source-port":
				return portIn(p.SPort, arg(o))
			case "--syn":
				return boolTri(p.SYN)
			case "--tcp-flags":
				if len(o.Args) != 2 {
					return unk
				}
				return flagsMatch(p, o.Args[0], o.Args[1])
			}
			return unk
		})
	case "multiport":
		if p.Proto != "tcp" && p.Proto != "udp" {
			return no, ""
		}
		each(func(o rules.Option) tri {
			switch o.Name {
			case "--dports", "--destination-ports":
				return portIn(p.DPort, arg(o))
			case "--sports", "--source-ports":
				return portIn(p.SPort, arg(o))
			case "--ports":
				a, b := portIn(p.DPort, arg(o)), portIn(p.SPort, arg(o))
				if a == yes || b == yes {
					return yes
				}
				if a == unk || b == unk {
					return unk
				}
				return no
			}
			return unk
		})
	case "conntrack":
		each(func(o rules.Option) tri {
			if o.Name == "--ctstate" {
				return stateMatch(p, arg(o))
			}
			return unk
		})
	case "state":
		each(func(o rules.Option) tri {
			if o.Name == "--state" {
				return stateMatch(p, arg(o))
			}
			return unk
		})
	case "addrtype":
		each(func(o rules.Option) tri {
			switch o.Name {
			case "--dst-type":
				return addrtypeMatch(p.DstLocal, arg(o))
			case "--src-type":
				return addrtypeMatch(p.SrcLocal, arg(o))
			}
			return unk
		})
	case "iprange":
		each(func(o rules.Option) tri {
			var a netip.Addr
			switch o.Name {
			case "--src-range":
				a = p.Src
			case "--dst-range":
				a = p.Dst
			default:
				return unk
			}
			lo, hi, ok := strings.Cut(arg(o), "-")
			l, e1 := netip.ParseAddr(lo)
			h, e2 := netip.ParseAddr(hi)
			if !ok || e1 != nil || e2 != nil || !a.IsValid() {
				return unk
			}
			return boolTri(a.Compare(l) >= 0 && a.Compare(h) <= 0)
		})
	case "icmp":
		if p.Proto != "icmp" {
			return no, ""
		}
		return unk, label
	case "pkttype":
		each(func(o rules.Option) tri {
			if o.Name == "--pkt-type" {
				return boolTri(strings.EqualFold(arg(o), "unicast"))
			}
			return unk
		})
	case "policy":
		each(func(o rules.Option) tri {
			switch o.Name {
			case "--dir":
				return yes
			case "--pol":
				return boolTri(arg(o) == "none")
			}
			return unk
		})
	default:
		return unk, label
	}
	if res == unk {
		return unk, label
	}
	return res, ""
}
