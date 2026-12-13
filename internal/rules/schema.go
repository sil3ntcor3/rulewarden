package rules

import (
	"fmt"
	"slices"
)

// optSpec describes one option of a match module or target extension.
type optSpec struct {
	name      string
	aliases   []string
	nargs     int  // 0, 1 or 2
	negatable bool // accepts "! --opt"
	freeText  bool // quoted the way iptables-save quotes strings (comment, log prefix)
	check     func(string) error
	canon     func(string) string
	// omit reports whether the canonical form drops the option (it is the default).
	omit func(o Option) bool
}

// extSpec describes a match module or target extension. opts are in the order
// iptables-save prints them.
type extSpec struct {
	name string
	opts []*optSpec
	// normalize rewrites options to their canonical names before per-option
	// canonicalisation, e.g. --syn to --tcp-flags. It may add defaults.
	normalize func([]Option) []Option
	// check reports rule-level problems (missing options, protocol requirements).
	check func(ctx *ruleCtx, opts []Option) []string
	index map[string]*optSpec
}

func (e *extSpec) lookup(name string) *optSpec {
	if e == nil {
		return nil
	}
	return e.index[name]
}

func (e *extSpec) order(name string) int {
	for i, o := range e.opts {
		if o.name == name {
			return i
		}
	}
	return len(e.opts)
}

// ruleCtx carries the generic part of a rule that module checks depend on.
type ruleCtx struct {
	proto    int  // protocol number, -1 if unset or invalid
	protoNeg bool // "! -p"
}

func (c *ruleCtx) protoIs(ps ...int) bool {
	return c.proto >= 0 && !c.protoNeg && slices.Contains(ps, c.proto)
}

// verdicts are the standard targets that take no options.
var verdicts = map[string]bool{"ACCEPT": true, "DROP": true, "RETURN": true, "QUEUE": true}

// foreignTargets are target extensions rulewarden does not model. Rules using them are
// kept verbatim (Modelled=false) and their names cannot be used as chain names.
var foreignTargets = map[string]bool{
	"AUDIT": true, "CHECKSUM": true, "CLASSIFY": true, "CLUSTERIP": true, "CONNMARK": true,
	"CONNSECMARK": true, "DSCP": true, "ECN": true, "HL": true, "HMARK": true, "IDLETIMER": true,
	"LED": true, "NETMAP": true, "NFLOG": true, "NFQUEUE": true, "RATEEST": true, "SECMARK": true,
	"SET": true, "SYNPROXY": true, "TEE": true, "TOS": true, "TPROXY": true, "TRACE": true, "TTL": true,
	"ULOG": true, "MIRROR": true, "SAME": true,
}

// isTargetName reports whether name is a verdict or target extension (and so not a chain).
func isTargetName(name string) bool {
	return verdicts[name] || targetSpecs[name] != nil || foreignTargets[name]
}

func opt(name string, nargs int, neg bool, check func(string) error, canon func(string) string) *optSpec {
	return &optSpec{name: name, nargs: nargs, negatable: neg, check: check, canon: canon}
}

func flag(name string, neg bool) *optSpec { return &optSpec{name: name, negatable: neg} }

func (o *optSpec) alias(a ...string) *optSpec { o.aliases = append(o.aliases, a...); return o }
func (o *optSpec) text() *optSpec             { o.freeText = true; return o }
func (o *optSpec) omitWhen(f func(Option) bool) *optSpec {
	o.omit = f
	return o
}

func checkSet(k keywordSet) func(string) error { return k.check }

// fullPortRange drops a non-negated 0:65535 port match, as iptables-save does.
func fullPortRange(o Option) bool {
	return !o.Negated && len(o.Args) == 1 && o.Args[0] == "0:65535"
}

func requireProto(ctx *ruleCtx, what string, ps ...int) []string {
	if ctx.protoIs(ps...) {
		return nil
	}
	names := make([]string, len(ps))
	for i, p := range ps {
		names[i] = "-p " + canonProtoNum(p)
	}
	return []string{fmt.Sprintf("%s requires %s", what, joinOr(names))}
}

func canonProtoNum(p int) string {
	if n, ok := protoSaveName[p]; ok {
		return n
	}
	if p == protoDCCP {
		return "dccp"
	}
	return fmt.Sprint(p)
}

func joinOr(s []string) string {
	switch len(s) {
	case 0:
		return ""
	case 1:
		return s[0]
	}
	out := ""
	for i, x := range s {
		switch {
		case i == 0:
			out = x
		case i == len(s)-1:
			out += " or " + x
		default:
			out += ", " + x
		}
	}
	return out
}

func has(opts []Option, name string) bool {
	return slices.ContainsFunc(opts, func(o Option) bool { return o.Name == name })
}

func countOf(opts []Option, names ...string) int {
	n := 0
	for _, o := range opts {
		if slices.Contains(names, o.Name) {
			n++
		}
	}
	return n
}

func requireOpt(opts []Option, what, name string) []string {
	if has(opts, name) {
		return nil
	}
	return []string{fmt.Sprintf("%s requires %s", what, name)}
}

func exactlyOne(opts []Option, what string, names ...string) []string {
	if countOf(opts, names...) == 1 {
		return nil
	}
	return []string{fmt.Sprintf("%s needs exactly one of %s", what, joinOr(names))}
}

// natPortsNeedProto reports a missing -p when a NAT target maps ports.
func natPortsNeedProto(ctx *ruleCtx, what string, hasPorts bool) []string {
	if !hasPorts {
		return nil
	}
	return requireProto(ctx, what+" with ports", protoTCP, protoUDP, protoSCTP, protoDCCP)
}

// matchSpecs is the allowlist of match modules.
var matchSpecs = buildSpecs(
	&extSpec{name: "set", opts: []*optSpec{opt("--match-set", 2, true, nil, nil)}, check: checkSetMatch},
	&extSpec{
		name: "tcp",
		opts: []*optSpec{
			opt("--sport", 1, true, checkColonRange, canonColonRange).alias("--source-port").omitWhen(fullPortRange),
			opt("--dport", 1, true, checkColonRange, canonColonRange).alias("--destination-port").omitWhen(fullPortRange),
			opt("--tcp-option", 1, true, checkTCPOption, nil),
			{name: "--tcp-flags", nargs: 2, negatable: true, check: checkTCPFlags, canon: canonTCPFlags,
				omit: func(o Option) bool { return !o.Negated && len(o.Args) == 2 && o.Args[0] == "NONE" }},
			flag("--syn", true),
		},
		normalize: func(opts []Option) []Option {
			for i, o := range opts {
				if o.Name == "--syn" {
					opts[i] = Option{Name: "--tcp-flags", Negated: o.Negated, Args: []string{"FIN,SYN,RST,ACK", "SYN"}}
				}
			}
			return opts
		},
		check: func(ctx *ruleCtx, opts []Option) []string {
			var out []string
			if countOf(opts, "--syn", "--tcp-flags") > 1 {
				out = append(out, "--syn and --tcp-flags cannot be combined")
			}
			return append(out, requireProto(ctx, "-m tcp", protoTCP)...)
		},
	},
	&extSpec{
		name: "udp",
		opts: []*optSpec{
			opt("--sport", 1, true, checkColonRange, canonColonRange).alias("--source-port").omitWhen(fullPortRange),
			opt("--dport", 1, true, checkColonRange, canonColonRange).alias("--destination-port").omitWhen(fullPortRange),
		},
		check: func(ctx *ruleCtx, _ []Option) []string { return requireProto(ctx, "-m udp", protoUDP) },
	},
	&extSpec{
		name: "icmp",
		opts: []*optSpec{opt("--icmp-type", 1, true, checkICMPType, canonICMPType)},
		check: func(ctx *ruleCtx, opts []Option) []string {
			return append(requireProto(ctx, "-m icmp", protoICMP), requireOpt(opts, "-m icmp", "--icmp-type")...)
		},
	},
	&extSpec{
		name: "multiport",
		opts: []*optSpec{
			opt("--sports", 1, true, checkMultiport, nil).alias("--source-ports"),
			opt("--dports", 1, true, checkMultiport, nil).alias("--destination-ports"),
			opt("--ports", 1, true, checkMultiport, nil),
		},
		check: func(ctx *ruleCtx, opts []Option) []string {
			out := exactlyOne(opts, "-m multiport", "--sports", "--dports", "--ports")
			return append(out, requireProto(ctx, "-m multiport", protoTCP, protoUDP, protoUDPLite, protoSCTP, protoDCCP)...)
		},
	},
	&extSpec{
		name: "conntrack",
		opts: []*optSpec{
			opt("--ctstate", 1, true, checkSet(ctStateSet), ctStateSet.canon),
			opt("--ctproto", 1, true, checkCtProto, canonCtProto),
			opt("--ctorigsrc", 1, true, checkCIDR, canonCtAddr),
			opt("--ctorigdst", 1, true, checkCIDR, canonCtAddr),
			opt("--ctreplsrc", 1, true, checkCIDR, canonCtAddr),
			opt("--ctrepldst", 1, true, checkCIDR, canonCtAddr),
			opt("--ctorigsrcport", 1, true, checkColonRange, canonColonRange),
			opt("--ctorigdstport", 1, true, checkColonRange, canonColonRange),
			opt("--ctreplsrcport", 1, true, checkColonRange, canonColonRange),
			opt("--ctrepldstport", 1, true, checkColonRange, canonColonRange),
			opt("--ctstatus", 1, true, checkSet(ctStatusSet), ctStatusSet.canon),
			opt("--ctdir", 1, false, ctDirKeyword.check, ctDirKeyword.canon),
		},
		check: func(_ *ruleCtx, opts []Option) []string {
			if len(opts) == 0 {
				return []string{"-m conntrack needs at least one option"}
			}
			return nil
		},
	},
	&extSpec{
		name:  "state",
		opts:  []*optSpec{opt("--state", 1, true, checkSet(stateSet), stateSet.canon)},
		check: func(_ *ruleCtx, opts []Option) []string { return requireOpt(opts, "-m state", "--state") },
	},
	&extSpec{
		name:  "comment",
		opts:  []*optSpec{opt("--comment", 1, false, checkComment, nil).text()},
		check: func(_ *ruleCtx, opts []Option) []string { return requireOpt(opts, "-m comment", "--comment") },
	},
	&extSpec{
		name: "iprange",
		opts: []*optSpec{
			opt("--src-range", 1, true, checkAddrRange, canonAddrRange),
			opt("--dst-range", 1, true, checkAddrRange, canonAddrRange),
		},
		check: func(_ *ruleCtx, opts []Option) []string {
			if len(opts) == 0 {
				return []string{"-m iprange needs --src-range or --dst-range"}
			}
			return nil
		},
	},
	&extSpec{
		name: "limit",
		opts: []*optSpec{
			opt("--limit", 1, false, checkRate, canonRate),
			opt("--limit-burst", 1, false, checkBurst, nil).omitWhen(func(o Option) bool {
				return len(o.Args) == 1 && o.Args[0] == "5"
			}),
		},
		normalize: func(opts []Option) []Option {
			if !has(opts, "--limit") {
				opts = append([]Option{{Name: "--limit", Args: []string{"3/hour"}}}, opts...)
			}
			return opts
		},
	},
	&extSpec{
		name:  "mac",
		opts:  []*optSpec{opt("--mac-source", 1, true, checkMAC, canonMAC)},
		check: func(_ *ruleCtx, opts []Option) []string { return requireOpt(opts, "-m mac", "--mac-source") },
	},
	&extSpec{
		name: "addrtype",
		opts: []*optSpec{
			opt("--src-type", 1, true, checkSet(addrTypeSet), addrTypeSet.canon),
			opt("--dst-type", 1, true, checkSet(addrTypeSet), addrTypeSet.canon),
			flag("--limit-iface-in", false),
			flag("--limit-iface-out", false),
		},
		check: func(_ *ruleCtx, opts []Option) []string {
			var out []string
			if !has(opts, "--src-type") && !has(opts, "--dst-type") {
				out = append(out, "-m addrtype needs --src-type or --dst-type")
			}
			if has(opts, "--limit-iface-in") && has(opts, "--limit-iface-out") {
				out = append(out, "--limit-iface-in and --limit-iface-out cannot be combined")
			}
			return out
		},
	},
	&extSpec{
		name:  "mark",
		opts:  []*optSpec{opt("--mark", 1, true, checkMarkMask, canonMatchMark)},
		check: func(_ *ruleCtx, opts []Option) []string { return requireOpt(opts, "-m mark", "--mark") },
	},
	&extSpec{
		name:  "pkttype",
		opts:  []*optSpec{opt("--pkt-type", 1, true, pktTypeKeyword.check, pktTypeKeyword.canon)},
		check: func(_ *ruleCtx, opts []Option) []string { return requireOpt(opts, "-m pkttype", "--pkt-type") },
	},
	&extSpec{
		name: "physdev",
		opts: []*optSpec{
			flag("--physdev-is-in", true),
			opt("--physdev-in", 1, true, checkIface, nil),
			flag("--physdev-is-out", true),
			opt("--physdev-out", 1, true, checkIface, nil),
			flag("--physdev-is-bridged", true),
		},
		check: func(_ *ruleCtx, opts []Option) []string {
			if len(opts) == 0 {
				return []string{"-m physdev needs at least one option"}
			}
			return nil
		},
	},
)

// targetSpecs is the allowlist of target extensions (verdicts included, with no options).
var targetSpecs = buildSpecs(
	&extSpec{name: "ACCEPT"},
	&extSpec{name: "DROP"},
	&extSpec{name: "RETURN"},
	&extSpec{name: "QUEUE"},
	&extSpec{
		name: "REJECT",
		opts: []*optSpec{opt("--reject-with", 1, false, rejectKeyword.check, rejectKeyword.canon)},
		normalize: func(opts []Option) []Option {
			if !has(opts, "--reject-with") {
				opts = append(opts, Option{Name: "--reject-with", Args: []string{"icmp-port-unreachable"}})
			}
			return opts
		},
		check: func(ctx *ruleCtx, opts []Option) []string {
			for _, o := range opts {
				if o.Name == "--reject-with" && len(o.Args) == 1 && rejectKeyword.canon(o.Args[0]) == "tcp-reset" {
					return requireProto(ctx, "--reject-with tcp-reset", protoTCP)
				}
			}
			return nil
		},
	},
	&extSpec{
		name: "LOG",
		opts: []*optSpec{
			opt("--log-prefix", 1, false, checkLogPrefix, nil).text().omitWhen(func(o Option) bool {
				return len(o.Args) == 1 && o.Args[0] == ""
			}),
			opt("--log-level", 1, false, checkLogLevel, canonLogLevel).omitWhen(func(o Option) bool {
				return len(o.Args) == 1 && o.Args[0] == "4"
			}),
			flag("--log-tcp-sequence", false),
			flag("--log-tcp-options", false),
			flag("--log-ip-options", false),
			flag("--log-uid", false),
		},
	},
	&extSpec{
		name: "DNAT",
		opts: []*optSpec{opt("--to-destination", 1, false, checkNATSpec, canonNATSpec)},
		check: func(ctx *ruleCtx, opts []Option) []string {
			return natCheck(ctx, opts, "DNAT", "--to-destination")
		},
	},
	&extSpec{
		name: "SNAT",
		opts: []*optSpec{opt("--to-source", 1, false, checkNATSpec, canonNATSpec)},
		check: func(ctx *ruleCtx, opts []Option) []string {
			return natCheck(ctx, opts, "SNAT", "--to-source")
		},
	},
	&extSpec{
		name: "MASQUERADE",
		opts: []*optSpec{opt("--to-ports", 1, false, checkDashRange, canonDashRange), flag("--random", false)},
		check: func(ctx *ruleCtx, opts []Option) []string {
			return natPortsNeedProto(ctx, "MASQUERADE", has(opts, "--to-ports"))
		},
	},
	&extSpec{
		name: "REDIRECT",
		opts: []*optSpec{opt("--to-ports", 1, false, checkDashRange, canonDashRange), flag("--random", false)},
		check: func(ctx *ruleCtx, opts []Option) []string {
			return natPortsNeedProto(ctx, "REDIRECT", has(opts, "--to-ports"))
		},
	},
	&extSpec{
		name: "MARK",
		opts: []*optSpec{
			opt("--set-xmark", 1, false, checkMarkMask, canonXMark),
			opt("--set-mark", 1, false, checkMarkMask, nil),
		},
		normalize: func(opts []Option) []Option {
			for i, o := range opts {
				if o.Name != "--set-mark" || len(o.Args) != 1 {
					continue
				}
				// iptables stores --set-mark v/m as --set-xmark v/(v|m).
				if v, m, _, err := parseMarkMask(o.Args[0]); err == nil {
					opts[i] = Option{Name: "--set-xmark", Args: []string{fmt.Sprintf("0x%x/0x%x", v, v|m)}}
				}
			}
			return opts
		},
		check: func(_ *ruleCtx, opts []Option) []string {
			return exactlyOne(opts, "MARK", "--set-mark", "--set-xmark")
		},
	},
	&extSpec{name: "CT", opts: []*optSpec{flag("--notrack", false)}},
	&extSpec{name: "NOTRACK"},
	&extSpec{
		name: "TCPMSS",
		opts: []*optSpec{opt("--set-mss", 1, false, checkMSS, nil), flag("--clamp-mss-to-pmtu", false)},
		check: func(ctx *ruleCtx, opts []Option) []string {
			out := exactlyOne(opts, "TCPMSS", "--set-mss", "--clamp-mss-to-pmtu")
			return append(out, requireProto(ctx, "TCPMSS", protoTCP)...)
		},
	},
)

func natCheck(ctx *ruleCtx, opts []Option, what, optName string) []string {
	out := requireOpt(opts, what, optName)
	for _, o := range opts {
		if o.Name == optName && len(o.Args) == 1 {
			if hasPort, err := parseNATSpec(o.Args[0]); err == nil {
				out = append(out, natPortsNeedProto(ctx, what, hasPort)...)
			}
		}
	}
	return out
}

func buildSpecs(specs ...*extSpec) map[string]*extSpec {
	m := make(map[string]*extSpec, len(specs))
	for _, s := range specs {
		s.index = map[string]*optSpec{}
		for _, o := range s.opts {
			s.index[o.name] = o
			for _, a := range o.aliases {
				s.index[a] = o
			}
		}
		m[s.name] = s
	}
	return m
}

// implicitModule returns the module that "-p tcp|udp|icmp" loads implicitly.
func implicitModule(p *Value) string {
	if p == nil || p.Negated {
		return ""
	}
	n, err := parseProto(p.Value)
	if err != nil {
		return ""
	}
	switch n {
	case protoTCP:
		return "tcp"
	case protoUDP:
		return "udp"
	case protoICMP:
		return "icmp"
	}
	return ""
}
