package rules

import (
	"strings"
	"testing"
)

func mustRule(t testing.TB, spec string) *Rule {
	t.Helper()
	r, err := ParseRule(spec)
	if err != nil {
		t.Fatalf("ParseRule(%q): %v", spec, err)
	}
	return r
}

func TestValidateRuleAccepts(t *testing.T) {
	cases := []struct{ table, chain, spec string }{
		{"filter", "INPUT", "-s 192.0.2.0/24 -d 198.51.100.7 -i eth0 -p tcp -m tcp --sport 1024:65535 --dport 22 -j ACCEPT"},
		{"filter", "INPUT", "-i docker0+ -p udp -m udp --dport 53 -j ACCEPT"},
		{"filter", "INPUT", "-p tcp -m tcp --tcp-flags SYN,RST SYN --tcp-option 2 -j DROP"},
		{"filter", "INPUT", "-p tcp --syn -j DROP"},
		{"filter", "INPUT", "-p icmp --icmp-type 3/4 -j ACCEPT"},
		{"filter", "INPUT", "-p tcp -m multiport --dports 1:2,3,4,5,6,7,8,9,10,11,12,13,14,15 -j ACCEPT"},
		{"filter", "INPUT", "-p sctp -m multiport --ports 1,2 -j ACCEPT"},
		{"filter", "INPUT", "-m conntrack --ctstate RELATED,ESTABLISHED --ctproto tcp --ctorigsrc 192.0.2.0/24 --ctrepldst 198.51.100.1 --ctreplsrcport 5 --ctrepldstport 1:2 --ctstatus ASSURED --ctdir REPLY -j ACCEPT"},
		{"filter", "INPUT", "-m state --state NEW -j ACCEPT"},
		{"filter", "INPUT", "-m comment --comment \"Allow web (443) from 203.0.113.0/24: ok+=@,-\" -j ACCEPT"},
		{"filter", "INPUT", "-m iprange --src-range 192.0.2.1-192.0.2.9 -j ACCEPT"},
		{"filter", "INPUT", "-m limit --limit 10/minute --limit-burst 20 -j LOG --log-prefix \"rw: \" --log-level info --log-uid"},
		{"filter", "INPUT", "-m mac --mac-source 00:11:22:33:44:55 -j DROP"},
		{"filter", "FORWARD", "-m addrtype --dst-type LOCAL --limit-iface-out -j DROP"},
		{"filter", "INPUT", "-m mark ! --mark 0x10/0xf0 -j DROP"},
		{"filter", "INPUT", "-m pkttype --pkt-type broadcast -j DROP"},
		{"filter", "FORWARD", "-m physdev --physdev-in veth+ --physdev-is-bridged -j ACCEPT"},
		{"filter", "INPUT", "-p tcp -j REJECT --reject-with tcp-reset"},
		{"filter", "FORWARD", "-j REJECT --reject-with icmp-admin-prohibited"},
		{"filter", "INPUT", "-j QUEUE"},
		{"filter", "INPUT", "-j RETURN"},
		{"filter", "INPUT", "-g RW-INPUT"},
		{"filter", "INPUT", "! -p tcp -j DROP"},
		{"filter", "INPUT", "-p 132 -j DROP"},
		{"filter", "INPUT", "-f -j DROP"},
		{"filter", "OUTPUT", "-o eth0 -j ACCEPT"},
		{"filter", "INPUT", "-i lo"},
		{"nat", "PREROUTING", "-d 192.0.2.10/32 ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80"},
		{"nat", "OUTPUT", "-p tcp -j REDIRECT --to-ports 3128"},
		{"nat", "POSTROUTING", "-s 172.17.0.0/16 ! -o docker0 -j MASQUERADE"},
		{"nat", "POSTROUTING", "-p udp -j MASQUERADE --to-ports 1000-2000 --random"},
		{"nat", "INPUT", "-j SNAT --to-source 192.0.2.1-192.0.2.3"},
		{"nat", "PREROUTING", "-j LOG"},
		{"mangle", "PREROUTING", "-j MARK --set-mark 0x1/0xff"},
		{"mangle", "FORWARD", "-p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"},
		{"mangle", "PREROUTING", "-p tcp -j TCPMSS --set-mss 1400"},
		{"raw", "PREROUTING", "-p udp -m udp --dport 53 -j CT --notrack"},
		{"raw", "OUTPUT", "-j NOTRACK"},
		{"filter", "RW-WEB", "-j DROP"},
	}
	for _, tc := range cases {
		r := mustRule(t, tc.spec)
		if !r.Modelled {
			t.Errorf("%q not modelled", tc.spec)
		}
		if iss := ValidateRule(tc.table, tc.chain, r); len(iss) > 0 {
			t.Errorf("ValidateRule(%s, %s, %q) = %v", tc.table, tc.chain, tc.spec, iss)
		}
	}
}

func TestValidateRuleRejects(t *testing.T) {
	cases := []struct{ table, chain, spec, path, msg string }{
		{"filter", "INPUT", "-s 192.0.2.300 -j DROP", "source", "not an IPv4"},
		{"filter", "INPUT", "-s 2001:db8::1 -j DROP", "source", "not an IPv4"},
		{"filter", "INPUT", "-s localhost -j DROP", "source", "not an IPv4"},
		{"filter", "INPUT", "-d 192.0.2.1/33 -j DROP", "dest", "prefix length"},
		{"filter", "INPUT", "-d 192.0.2.0/255.0.255.0 -j DROP", "dest", "not contiguous"},
		{"filter", "INPUT", "! -s 0.0.0.0/0 -j DROP", "source", "never match"},
		{"filter", "INPUT", "-i eth0+x -j DROP", "in_iface", "last character"},
		{"filter", "INPUT", "-i + -j DROP", "in_iface", "every interface"},
		{"filter", "INPUT", "-i abcdefghijklmnop -j DROP", "in_iface", "1-15"},
		{"filter", "INPUT", "-i eth/0 -j DROP", "in_iface", "contains"},
		{"filter", "INPUT", "-o eth0 -j DROP", "out_iface", "cannot be used in INPUT"},
		{"nat", "POSTROUTING", "-i eth0 -j MASQUERADE", "in_iface", "cannot be used in POSTROUTING"},
		{"filter", "INPUT", "-p ipv9 -j DROP", "protocol", "unknown protocol"},
		{"filter", "INPUT", "-p 256 -j DROP", "protocol", "unknown protocol"},
		{"filter", "INPUT", "! -p all -j DROP", "protocol", "never match"},
		{"filter", "INPUT", "-p tcp -m tcp --dport 65536 -j DROP", "matches[0].options[0]", "0-65535"},
		{"filter", "INPUT", "-p tcp -m tcp --dport 022 -j DROP", "matches[0].options[0]", "not a port"},
		{"filter", "INPUT", "-p tcp -m tcp --dport ssh -j DROP", "matches[0].options[0]", "not a port"},
		{"filter", "INPUT", "-p tcp -m tcp --dport 20:10 -j DROP", "matches[0].options[0]", "reversed"},
		{"filter", "INPUT", "-p tcp -m tcp --dport : -j DROP", "matches[0].options[0]", "not a port"},
		{"filter", "INPUT", "-p tcp -m tcp --tcp-flags SYN,FOO SYN -j DROP", "matches[0].options[0].args[0]", "unknown TCP flag"},
		{"filter", "INPUT", "-p tcp -m tcp --tcp-option 0 -j DROP", "matches[0].options[0]", "1-255"},
		{"filter", "INPUT", "-p tcp -m tcp --syn --tcp-flags SYN SYN -j DROP", "matches[0]", "cannot be combined"},
		{"filter", "INPUT", "-m tcp --dport 22 -j DROP", "matches[0]", "requires -p tcp"},
		{"filter", "INPUT", "! -p tcp -m tcp --dport 22 -j DROP", "matches[0]", "requires -p tcp"},
		{"filter", "INPUT", "-p tcp -m udp --dport 22 -j DROP", "matches[0]", "requires -p udp"},
		{"filter", "INPUT", "-p tcp -m tcp --dport 1 -m tcp --sport 2 -j DROP", "matches[1].module", "only once"},
		{"filter", "INPUT", "-p icmp -m icmp --icmp-type echo -j DROP", "matches[0].options[0]", "unknown ICMP type"},
		{"filter", "INPUT", "-p icmp -m icmp --icmp-type 256 -j DROP", "matches[0].options[0]", "unknown ICMP type"},
		{"filter", "INPUT", "-p icmp -m icmp --icmp-type 3/256 -j DROP", "matches[0].options[0]", "ICMP code"},
		{"filter", "INPUT", "-p icmp -m icmp -j DROP", "matches[0]", "requires --icmp-type"},
		{"filter", "INPUT", "-m multiport --dports 1 -j DROP", "matches[0]", "requires -p tcp, -p udp"},
		{"filter", "INPUT", "-p tcp -m multiport --dports 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 -j DROP", "matches[0].options[0]", "too many ports"},
		{"filter", "INPUT", "-p tcp -m multiport --dports 1:2,3,4,5,6,7,8,9,10,11,12,13,14,15 -j DROP", "", ""},
		{"filter", "INPUT", "-p tcp -m multiport --dports 22:22 -j DROP", "matches[0].options[0]", "first port below"},
		{"filter", "INPUT", "-p tcp -m multiport --dports 080 -j DROP", "matches[0].options[0]", "not a port"},
		{"filter", "INPUT", "-p tcp -m multiport --dports a:2 -j DROP", "matches[0].options[0]", "not a port"},
		{"filter", "INPUT", "-p tcp -m multiport --dports 1:b -j DROP", "matches[0].options[0]", "not a port"},
		{"filter", "INPUT", "-p tcp -m multiport --dports \"\" -j DROP", "matches[0].options[0]", "empty"},
		{"filter", "INPUT", "-p tcp -m multiport --dports 1 --sports 2 -j DROP", "matches[0]", "exactly one"},
		{"filter", "INPUT", "-m conntrack --ctstate NEW,BOGUS -j DROP", "matches[0].options[0]", "unknown conntrack state"},
		{"filter", "INPUT", "-m conntrack --ctproto all -j DROP", "matches[0].options[0]", "never match"},
		{"filter", "INPUT", "-m conntrack --ctproto bogus -j DROP", "matches[0].options[0]", "unknown protocol"},
		{"filter", "INPUT", "-m conntrack ! --ctdir REPLY -j DROP", "matches[0].options[0]", "cannot be negated"},
		{"filter", "INPUT", "-m conntrack --ctdir sideways -j DROP", "matches[0].options[0]", "unknown direction"},
		{"filter", "INPUT", "-m conntrack --ctstatus FOO -j DROP", "matches[0].options[0]", "unknown conntrack status"},
		{"filter", "INPUT", "-m conntrack -j DROP", "matches[0]", "at least one"},
		{"filter", "INPUT", "-m state --state SNAT -j DROP", "matches[0].options[0]", "unknown state"},
		{"filter", "INPUT", "-m state -j DROP", "matches[0]", "requires --state"},
		{"filter", "INPUT", "-m comment --comment \"it's\" -j DROP", "matches[0].options[0]", "contains"},
		{"filter", "INPUT", "-m comment --comment " + strings.Repeat("a", 256) + " -j DROP", "matches[0].options[0]", "at most 255"},
		{"filter", "INPUT", "-m comment -j DROP", "matches[0]", "requires --comment"},
		{"filter", "INPUT", "-m comment --comment x --comment y -j DROP", "matches[0].options[1]", "given twice"},
		{"filter", "INPUT", "-m comment ! --comment x -j DROP", "matches[0].options[0]", "cannot be negated"},
		{"filter", "INPUT", "-m iprange --src-range 192.0.2.9-192.0.2.1 -j DROP", "matches[0].options[0]", "reversed"},
		{"filter", "INPUT", "-m iprange --dst-range 192.0.2.1-x -j DROP", "matches[0].options[0]", "not an IPv4"},
		{"filter", "INPUT", "-m iprange -j DROP", "matches[0]", "needs --src-range"},
		{"filter", "INPUT", "-m limit --limit 3/minutes -j DROP", "matches[0].options[0]", "unit"},
		{"filter", "INPUT", "-m limit --limit 20000/sec -j DROP", "matches[0].options[0]", "too fast"},
		{"filter", "INPUT", "-m limit --limit 0/sec -j DROP", "matches[0].options[0]", "positive"},
		{"filter", "INPUT", "-m limit --limit 1/ -j DROP", "matches[0].options[0]", "unit"},
		{"filter", "INPUT", "-m limit --limit-burst 0 -j DROP", "matches[0].options[0]", "1-10000"},
		{"filter", "INPUT", "-m limit --limit-burst 10001 -j DROP", "matches[0].options[0]", "1-10000"},
		{"filter", "INPUT", "-m mac --mac-source 00:11:22:33:44 -j DROP", "matches[0].options[0]", "not a MAC"},
		{"filter", "INPUT", "-m mac --mac-source 00:11:22:33:44:zz -j DROP", "matches[0].options[0]", "not a MAC"},
		{"filter", "INPUT", "-m mac --mac-source 00:11:22:33:44:555 -j DROP", "matches[0].options[0]", "not a MAC"},
		{"filter", "INPUT", "-m mac -j DROP", "matches[0]", "requires --mac-source"},
		{"filter", "OUTPUT", "-m mac --mac-source 00:11:22:33:44:55 -j DROP", "matches[0]", "-m mac is only allowed in"},
		{"filter", "INPUT", "-m addrtype --limit-iface-in -j DROP", "matches[0]", "needs --src-type or --dst-type"},
		{"filter", "FORWARD", "-m addrtype --src-type LOCAL --limit-iface-in --limit-iface-out -j DROP", "matches[0]", "cannot be combined"},
		{"filter", "OUTPUT", "-m addrtype --src-type LOCAL --limit-iface-in -j DROP", "matches[0]", "--limit-iface-in is only allowed"},
		{"filter", "INPUT", "-m addrtype --src-type LOCAL --limit-iface-out -j DROP", "matches[0]", "--limit-iface-out is only allowed"},
		{"filter", "INPUT", "-m addrtype --src-type HOME -j DROP", "matches[0].options[0]", "unknown address type"},
		{"filter", "INPUT", "-m mark --mark 0x100000000 -j DROP", "matches[0].options[0]", "32-bit"},
		{"filter", "INPUT", "-m mark --mark 010 -j DROP", "matches[0].options[0]", "32-bit"},
		{"filter", "INPUT", "-m mark --mark 1/x -j DROP", "matches[0].options[0]", "mask"},
		{"filter", "INPUT", "-m mark -j DROP", "matches[0]", "requires --mark"},
		{"filter", "INPUT", "-m pkttype --pkt-type anycast -j DROP", "matches[0].options[0]", "unknown packet type"},
		{"filter", "INPUT", "-m pkttype -j DROP", "matches[0]", "requires --pkt-type"},
		{"filter", "INPUT", "-m physdev -j DROP", "matches[0]", "at least one"},
		{"filter", "INPUT", "-m physdev --physdev-in a+b -j DROP", "matches[0].options[0]", "last character"},
		{"filter", "INPUT", "-m bogus -j DROP", "raw", ""},
		{"filter", "INPUT", "-j REJECT --reject-with tcp-reset", "target", "requires -p tcp"},
		{"filter", "INPUT", "-j REJECT --reject-with icmp-bogus", "target.options[0]", "unknown reject type"},
		{"mangle", "INPUT", "-j REJECT", "target", "only allowed in the filter table"},
		{"raw", "OUTPUT", "-j REJECT", "target", "only allowed in the filter table"},
		{"nat", "PREROUTING", "-j REJECT", "target", "only allowed in the filter table"},
		{"nat", "PREROUTING", "-j DROP", "target", "not for filtering"},
		{"filter", "INPUT", "-j LOG --log-prefix 123456789012345678901234567890", "target.options[0]", "at most 29"},
		{"filter", "INPUT", "-j LOG --log-prefix \"tab\there\"", "target.options[0].args[0]", "control characters"},
		{"filter", "INPUT", "-j LOG --log-prefix \"caf\u00e9\"", "target.options[0]", "printable ASCII"},
		{"filter", "INPUT", "-j LOG --log-level WARNING", "target.options[0]", "unknown log level"},
		{"filter", "INPUT", "-j LOG --log-level 8", "target.options[0]", "unknown log level"},
		{"filter", "INPUT", "-j LOG --log-uid --log-uid", "target.options[1]", "given twice"},
		{"nat", "PREROUTING", "-j DNAT", "target", "requires --to-destination"},
		{"nat", "PREROUTING", "-j DNAT --to-destination 192.0.2.1:80", "target", "requires -p tcp"},
		{"nat", "PREROUTING", "-p tcp -j DNAT --to-destination 192.0.2.1:80-79", "target.options[0]", "reversed"},
		{"nat", "PREROUTING", "-p tcp -j DNAT --to-destination 192.0.2.5-192.0.2.1", "target.options[0]", "reversed"},
		{"nat", "PREROUTING", "-p tcp -j DNAT --to-destination host:80", "target.options[0]", "not an IPv4"},
		{"nat", "PREROUTING", "-p tcp -j DNAT --to-destination 192.0.2.1:x", "target.options[0]", "not a port"},
		{"nat", "PREROUTING", "-p tcp -j DNAT --to-destination 192.0.2.1:1-x", "target.options[0]", "not a port"},
		{"nat", "PREROUTING", "-p tcp -j DNAT --to-destination \"\"", "target.options[0]", "required"},
		{"nat", "INPUT", "-j DNAT --to-destination 192.0.2.1", "target", "only allowed in PREROUTING, OUTPUT"},
		{"filter", "INPUT", "-j DNAT --to-destination 192.0.2.1", "target", "only allowed in the nat table"},
		{"nat", "PREROUTING", "-j SNAT --to-source 192.0.2.1", "target", "only allowed in POSTROUTING, INPUT"},
		{"nat", "INPUT", "-j MASQUERADE", "target", "only allowed in POSTROUTING"},
		{"nat", "POSTROUTING", "-j MASQUERADE --to-ports 1000", "target", "requires -p tcp"},
		{"nat", "POSTROUTING", "-p tcp -j MASQUERADE --to-ports 1000:2000", "target.options[0]", "not a port"},
		{"nat", "PREROUTING", "-p tcp -j REDIRECT --to-ports 80:81", "target.options[0]", "not a port"},
		{"nat", "INPUT", "-j REDIRECT", "target", "only allowed in PREROUTING, OUTPUT"},
		{"mangle", "PREROUTING", "-j MARK", "target", "exactly one"},
		{"mangle", "PREROUTING", "-j MARK --set-mark 1 --set-xmark 2", "target", "exactly one"},
		{"mangle", "PREROUTING", "-j MARK --set-mark x", "target.options[0]", "32-bit"},
		{"mangle", "PREROUTING", "-j CT --notrack", "target", "only allowed in the raw table"},
		{"filter", "INPUT", "-j NOTRACK", "target", "only allowed in the raw table"},
		{"mangle", "FORWARD", "-j TCPMSS --set-mss 1400", "target", "requires -p tcp"},
		{"mangle", "FORWARD", "-p tcp -j TCPMSS --set-mss 65516", "target.options[0]", "0-65515"},
		{"mangle", "FORWARD", "-p tcp -j TCPMSS", "target", "exactly one"},
		{"mangle", "PREROUTING", "-p tcp -j TCPMSS --clamp-mss-to-pmtu", "target", "only allowed in FORWARD, OUTPUT, POSTROUTING"},
		{"filter", "INPUT", "-j ACCEPT --foo", "raw", ""},
		{"filter", "INPUT", "-g ACCEPT", "target", "-g needs a user chain"},
		{"filter", "INPUT", "-j INPUT", "target", "built-in chain name"},
		{"filter", "INPUT", "-j -bad", "target", "must not start"},
		{"filter", "INPUT", "-j " + strings.Repeat("A", 29), "target", "at most 28"},
		{"filter", "INPUT", "-j RW/X", "target", "contains"},
		{"filter", "INPUT", "-j TRACE", "raw", ""},
	}
	for _, tc := range cases {
		r := mustRule(t, tc.spec)
		iss := ValidateRule(tc.table, tc.chain, r)
		if tc.path == "" || tc.path == "raw" && tc.msg == "" {
			// Unmodelled rules are allowed by ValidateRule (ApplyChangeSet restricts them).
			if len(iss) > 0 {
				t.Errorf("ValidateRule(%s %s %q) = %v, want none", tc.table, tc.chain, tc.spec, iss)
			}
			continue
		}
		found := false
		for _, i := range iss {
			if i.Path == tc.path && strings.Contains(i.Msg, tc.msg) {
				found = true
			}
		}
		if !found {
			t.Errorf("ValidateRule(%s %s %q) = %v, want %s: ...%s...", tc.table, tc.chain, tc.spec, iss, tc.path, tc.msg)
		}
	}
}

// A free-text value the renderer would have to backslash-escape is rejected, so that a
// validated rule always renders without escapes (iptables-save escapes ", \ and ').
func TestValidateFreeTextRejectsEscapedCharacters(t *testing.T) {
	cases := []struct{ spec, msg string }{
		{`-j LOG --log-prefix "'"`, "quotes or backslashes"},
		{`-j LOG --log-prefix "it\'s: "`, "quotes or backslashes"},
		{`-j LOG --log-prefix "\\"`, "quotes or backslashes"},
		{`-j LOG --log-prefix "a\\b"`, "quotes or backslashes"},
		{`-m comment --comment "'" -j ACCEPT`, `contains '\''`},
		{`-m comment --comment "\\" -j ACCEPT`, `contains '\\'`},
	}
	for _, tc := range cases {
		r := mustRule(t, tc.spec)
		iss := ValidateRule("filter", "RW-X", r)
		found := false
		for _, i := range iss {
			found = found || strings.Contains(i.Msg, tc.msg)
		}
		if !found {
			t.Errorf("ValidateRule(%q) = %v, want ...%s... (renders as %q)", tc.spec, iss, tc.msg, RenderRule(r))
		}
	}
	// Other printable ASCII stays allowed and renders without an escape.
	r := mustRule(t, `-j LOG --log-prefix "[drop #1] (ssh)=!?: "`)
	if iss := ValidateRule("filter", "RW-X", r); len(iss) > 0 {
		t.Fatalf("punctuation prefix rejected: %v", iss)
	}
	if out := RenderRule(r); strings.Contains(out, `\`) {
		t.Fatalf("punctuation prefix renders an escape: %q", out)
	}
}

func TestValidateRuleHandBuilt(t *testing.T) {
	opt := func(name string, args ...string) Option { return Option{Name: name, Args: args} }
	cases := []struct {
		name string
		r    *Rule
		path string
		msg  string
	}{
		{"nil", nil, "", "missing"},
		{"newline in comment", &Rule{Modelled: true, Matches: []Match{{Module: "comment", Options: []Option{opt("--comment", "a\nb")}}}},
			"matches[0].options[0].args[0]", "line breaks"},
		{"quote in comment", &Rule{Modelled: true, Matches: []Match{{Module: "comment", Options: []Option{opt("--comment", `a"b`)}}}},
			"matches[0].options[0].args[0]", "double quotes"},
		{"NUL in source", &Rule{Modelled: true, Source: &Value{Value: "192.0.2.1\x00"}}, "source", "NUL"},
		{"CR in target", &Rule{Modelled: true, Target: &Target{Name: "ACCEPT\r"}}, "target", "line breaks"},
		{"control in module", &Rule{Modelled: true, Matches: []Match{{Module: "tcp\x01"}}}, "matches[0].module", "control"},
		{"bad utf8 option", &Rule{Modelled: true, Target: &Target{Name: "LOG", Options: []Option{opt("--log-prefix\xff")}}}, "target.options[0]", "UTF-8"},
		{"quote in target arg", &Rule{Modelled: true, Target: &Target{Name: "LOG", Options: []Option{opt("--log-prefix", `"`)}}}, "target.options[0].args[0]", "double quotes"},
		{"unknown module", &Rule{Modelled: true, Matches: []Match{{Module: "recent"}}}, "matches[0].module", "not supported"},
		{"unknown option", &Rule{Modelled: true, Matches: []Match{{Module: "comment", Options: []Option{opt("--bogus")}}}}, "matches[0].options[0]", "does not support"},
		{"wrong arg count", &Rule{Modelled: true, Matches: []Match{{Module: "comment", Options: []Option{opt("--comment")}}}}, "matches[0].options[0]", "takes 1 argument"},
		{"fragment value", &Rule{Modelled: true, Fragment: &Value{Value: "x"}}, "fragment", "no value"},
		{"empty target", &Rule{Modelled: true, Target: &Target{}}, "target", "empty"},
		{"foreign target modelled", &Rule{Modelled: true, Target: &Target{Name: "TPROXY"}}, "target", "not supported"},
		{"jump with options", &Rule{Modelled: true, Target: &Target{Name: "RW-X", Options: []Option{opt("--x")}}}, "target.options[0]", "no options"},
		{"unmodelled with newline", &Rule{Raw: "-j ACCEPT\n-j DROP"}, "raw", "line breaks"},
		{"unmodelled unparsable", &Rule{Raw: `-m foo --x "abc`}, "raw", "does not parse"},
		{"unmodelled bad placement", &Rule{Raw: "-j DNAT --to-destination 192.0.2.1 --random-fully"}, "target", "only allowed in the nat table"},
		{"unmodelled direction", &Rule{Raw: "-o eth0 -m recent --set"}, "out_iface", "cannot be used in INPUT"},
	}
	for _, tc := range cases {
		iss := ValidateRule("filter", "INPUT", tc.r)
		found := false
		for _, i := range iss {
			if i.Path == tc.path && strings.Contains(i.Msg, tc.msg) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: got %v, want %s: %s", tc.name, iss, tc.path, tc.msg)
		}
	}
}

func TestChainNameProblem(t *testing.T) {
	ok := []string{"RW-INPUT", "DOCKER-ISOLATION-STAGE-1", "ufw-user-input", "a.b:c+d_e", strings.Repeat("A", 28)}
	for _, n := range ok {
		if msg := chainNameProblem(n); msg != "" {
			t.Errorf("%q: %s", n, msg)
		}
	}
	bad := map[string]string{
		"":                      "empty",
		strings.Repeat("A", 29): "at most 28",
		"-X":                    "must not start",
		"!X":                    "must not start",
		"INPUT":                 "built-in",
		"PREROUTING":            "built-in",
		"ACCEPT":                "target name",
		"DNAT":                  "target name",
		"TRACE":                 "target name",
		"RW X":                  "contains",
		"RW@X":                  "contains",
	}
	for n, want := range bad {
		if msg := chainNameProblem(n); !strings.Contains(msg, want) {
			t.Errorf("%q: %q, want %q", n, msg, want)
		}
	}
}

func rsFrom(t testing.TB, doc string) *Ruleset {
	t.Helper()
	rs, err := Parse(doc)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return rs
}

func hasIssue(iss []Issue, path, msg string) bool {
	for _, i := range iss {
		if i.Path == path && strings.Contains(i.Msg, msg) {
			return true
		}
	}
	return false
}

func TestValidateRuleset(t *testing.T) {
	cases := []struct {
		name string
		doc  string
		path string
		msg  string
	}{
		{"valid", "*filter\n:INPUT DROP\n:RW-A -\n-A INPUT -j RW-A\n-A RW-A -j RETURN\nCOMMIT\n", "", ""},
		{"missing target", "*filter\n:INPUT ACCEPT\n-A INPUT -j RW-NOPE\nCOMMIT\n", "filter/INPUT/rules[0].target", "does not exist"},
		{"goto missing", "*filter\n:INPUT ACCEPT\n-A INPUT -g RW-NOPE\nCOMMIT\n", "filter/INPUT/rules[0].target", "does not exist"},
		{"other table", "*nat\n:PREROUTING ACCEPT\n:RW-A -\nCOMMIT\n*filter\n:INPUT ACCEPT\n-A INPUT -j RW-A\nCOMMIT\n", "filter/INPUT/rules[0].target", "does not exist in table filter"},
		{"self loop", "*filter\n:RW-A -\n-A RW-A -j RW-A\nCOMMIT\n", "filter/RW-A", "RW-A -> RW-A"},
		{"loop", "*filter\n:INPUT ACCEPT\n:RW-A -\n:RW-B -\n:RW-C -\n-A INPUT -j RW-A\n-A RW-A -j RW-B\n-A RW-B -g RW-C\n-A RW-C -j RW-A\nCOMMIT\n", "filter/RW-A", "RW-A -> RW-B -> RW-C -> RW-A"},
		{"unmodelled loop", "*filter\n:RW-A -\n:RW-B -\n-A RW-A -m recent --set -j RW-B\n-A RW-B -j RW-A\nCOMMIT\n", "filter/RW-A", "jump loop"},
		{"bad chain name", "*filter\n:RW@X -\nCOMMIT\n", "filter/RW@X", "contains"},
		{"long chain name", "*filter\n:" + strings.Repeat("X", 29) + " -\nCOMMIT\n", "filter/" + strings.Repeat("X", 29), "at most 28"},
		{"chain named like target", "*filter\n:DROPX -\n:LOG -\nCOMMIT\n", "filter/LOG", "target name"},
		{"chain named like builtin of other table", "*filter\n:PREROUTING -\nCOMMIT\n", "filter/PREROUTING", "built-in chain name"},
		{"bad policy", "*filter\n:INPUT QUEUE\nCOMMIT\n", "filter/INPUT.policy", "ACCEPT or DROP"},
		{"rule issue", "*filter\n:INPUT ACCEPT\n-A INPUT -s 192.0.2.999 -j DROP\nCOMMIT\n", "filter/INPUT/rules[0].source", "IPv4"},
		{"DNAT reached from INPUT", "*nat\n:PREROUTING ACCEPT\n:INPUT ACCEPT\n:RW-D -\n-A PREROUTING -j RW-D\n-A INPUT -j RW-D\n-A RW-D -p tcp -j DNAT --to-destination 192.0.2.1:80\nCOMMIT\n",
			"nat/RW-D/rules[0].target", "reached from INPUT"},
		{"DNAT via two hops", "*nat\n:POSTROUTING ACCEPT\n:RW-A -\n:RW-B -\n-A POSTROUTING -j RW-A\n-A RW-A -j RW-B\n-A RW-B -j DNAT --to-destination 192.0.2.1\nCOMMIT\n",
			"nat/RW-B/rules[0].target", "reached from POSTROUTING"},
		{"unmodelled DNAT", "*nat\n:POSTROUTING ACCEPT\n:RW-A -\n-A POSTROUTING -j RW-A\n-A RW-A -j DNAT --to-destination 192.0.2.1 --random-fully\nCOMMIT\n",
			"nat/RW-A/rules[0].target", "reached from POSTROUTING"},
		{"REJECT from filter user chain reached from FORWARD ok", "*filter\n:FORWARD ACCEPT\n:RW-A -\n-A FORWARD -j RW-A\n-A RW-A -j REJECT\nCOMMIT\n", "", ""},
		{"mac in OUTPUT chain", "*filter\n:OUTPUT ACCEPT\n:RW-A -\n-A OUTPUT -j RW-A\n-A RW-A -m mac --mac-source 00:11:22:33:44:55 -j DROP\nCOMMIT\n",
			"filter/RW-A/rules[0].matches[0]", "reached from OUTPUT"},
		{"unreferenced chain is not hook-checked", "*nat\n:RW-D -\n-A RW-D -j DNAT --to-destination 192.0.2.1\nCOMMIT\n", "", ""},
		{"jump to builtin", "*filter\n:INPUT ACCEPT\n:RW-A -\n-A RW-A -j INPUT\nCOMMIT\n", "filter/RW-A/rules[0].target", "built-in"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			iss := ValidateRuleset(rsFrom(t, tc.doc))
			if tc.path == "" {
				if len(iss) > 0 {
					t.Errorf("unexpected issues %v", iss)
				}
				return
			}
			if !hasIssue(iss, tc.path, tc.msg) {
				t.Errorf("got %v, want %s: %s", iss, tc.path, tc.msg)
			}
		})
	}
}

func TestValidateRulesetStructure(t *testing.T) {
	rs := &Ruleset{
		Family: "ipv6",
		Tables: []*Table{
			{Name: "filter", Chains: []*Chain{
				{Name: "INPUT", Policy: "ACCEPT"},
				{Name: "RW-A", Builtin: true, Policy: "ACCEPT"},
				{Name: "RW-A"},
				{Name: "RW\nB"},
				nil,
			}},
			{Name: "filter"},
			{Name: "broute"},
			nil,
		},
	}
	iss := ValidateRuleset(rs)
	for _, want := range []struct{ path, msg string }{
		{"family", "not supported"},
		{"filter/INPUT", "is a built-in chain"},
		{"filter/RW-A", "is not a built-in chain"},
		{"filter/RW-A.policy", "no policy"},
		{"filter/RW-A", "appears twice"},
		{"filter/RW\nB", "line breaks"},
		{"filter", "table \"filter\" appears twice"},
		{"broute", "unknown table"},
	} {
		if !hasIssue(iss, want.path, want.msg) {
			t.Errorf("missing %s: %s in %v", want.path, want.msg, iss)
		}
	}
	if iss := ValidateRuleset(nil); len(iss) != 1 {
		t.Error("nil ruleset")
	}
	e := &IssuesError{Issues: iss}
	if !strings.Contains(e.Error(), "more") {
		t.Errorf("IssuesError: %s", e.Error())
	}
	if (&IssuesError{}).Error() == "" || !strings.Contains((&IssuesError{Issues: iss[:1]}).Error(), iss[0].Msg) {
		t.Error("IssuesError text")
	}
}

func TestValidateUsesRenderedText(t *testing.T) {
	// A hand-built option named "-j" renders as a real target: placement must see it,
	// even in lenient mode (used for rules preserved from the live ruleset).
	r := &Rule{Modelled: true, Protocol: &Value{Value: "tcp"},
		Matches: []Match{{Module: "tcp", Options: []Option{{Name: "-j", Args: []string{"DNAT"}}}}}}
	if iss := validateRule("nat", "POSTROUTING", r, false); !hasIssue(iss, "target", "only allowed in PREROUTING, OUTPUT") {
		t.Errorf("got %v", iss)
	}
	odd := &Rule{Modelled: true, Matches: []Match{{Module: "comment", Options: []Option{{Name: "!"}}}}}
	if iss := validateRule("filter", "INPUT", odd, false); !hasIssue(iss, "", "does not render") {
		t.Errorf("got %v", iss)
	}
	// The same trick cannot hide a jump to a missing chain.
	rs := rsFrom(t, "*filter\n:INPUT ACCEPT\nCOMMIT\n")
	rs.Tables[0].Chains[0].Rules = []*Rule{{Modelled: true,
		Matches: []Match{{Module: "comment", Options: []Option{{Name: "--comment", Args: []string{"x"}}, {Name: "-j", Args: []string{"RW-GONE"}}}}}}}
	if iss := ValidateRuleset(rs); !hasIssue(iss, "filter/INPUT/rules[0].target", "RW-GONE does not exist") {
		t.Errorf("got %v", iss)
	}
}
