package rules

import (
	"os"
	"strings"
	"testing"
)

func readFixture(t testing.TB) string {
	t.Helper()
	b, err := os.ReadFile("testdata/docker29-nft.rules")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// canonicalLines strips comment lines and chain counters from iptables-save output.
func canonicalLines(text string) []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
			continue
		case strings.HasPrefix(l, ":"):
			if i := strings.LastIndex(l, " ["); i > 0 {
				l = l[:i]
			}
		case strings.HasPrefix(l, "["):
			l = l[strings.IndexByte(l, ']')+2:]
		}
		out = append(out, l)
	}
	return out
}

func TestFixtureRoundTrip(t *testing.T) {
	text := readFixture(t)
	rs, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	want := canonicalLines(text)
	got := canonicalLines(Render(rs))
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("round trip differs:\n got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, tb := range rs.Tables {
		for _, c := range tb.Chains {
			for i, r := range c.Rules {
				if !r.Modelled {
					t.Errorf("%s/%s rule %d not modelled: %s", tb.Name, c.Name, i, r.Raw)
				}
				if got := RenderRule(r); got != r.Raw {
					t.Errorf("%s/%s rule %d: RenderRule = %q, Raw = %q", tb.Name, c.Name, i, got, r.Raw)
				}
			}
		}
	}
	if iss := ValidateRuleset(rs); len(iss) > 0 {
		t.Errorf("fixture does not validate: %v", iss)
	}
}

func TestFixtureRoundTripWithCounters(t *testing.T) {
	// Same document as iptables-save -c would print it.
	var b strings.Builder
	for _, l := range strings.Split(readFixture(t), "\n") {
		if strings.HasPrefix(l, "-A ") {
			l = "[12:3456] " + l
		}
		b.WriteString(l + "\n")
	}
	rs, err := Parse(b.String())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := canonicalLines(Render(rs)), canonicalLines(readFixture(t)); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatal("round trip with counters differs")
	}
	r := rs.Lookup("filter", "FORWARD").Rules[0]
	if r.Counters != (Counters{Packets: 12, Bytes: 3456}) {
		t.Errorf("counters = %+v", r.Counters)
	}
	if c := rs.Lookup("raw", "PREROUTING").Counters; c != (Counters{Packets: 1000001, Bytes: 2000000002}) {
		t.Errorf("chain counters = %+v", c)
	}
}

// canonCases pairs rule specs as a user may type them with what iptables-save v1.8.11
// (nf_tables) printed after restoring them (observed in a throwaway netns).
var canonCases = []struct{ table, chain, in, want string }{
	{"filter", "INPUT", "-s 192.0.2.5 -d 198.51.100.0/24 -i eth0 -p tcp --dport 22 -j ACCEPT", "-s 192.0.2.5/32 -d 198.51.100.0/24 -i eth0 -p tcp -m tcp --dport 22 -j ACCEPT"},
	{"filter", "INPUT", "! -s 192.0.2.7/24 -p tcp ! --sport 1:1024 --syn -j DROP", "! -s 192.0.2.0/24 -p tcp -m tcp ! --sport 1:1024 --tcp-flags FIN,SYN,RST,ACK SYN -j DROP"},
	{"filter", "INPUT", "-p tcp --tcp-flags SYN,ACK SYN -j DROP", "-p tcp -m tcp --tcp-flags SYN,ACK SYN -j DROP"},
	{"filter", "INPUT", "-p tcp -m tcp ! --tcp-flags ALL NONE --tcp-option 5 -j DROP", "-p tcp -m tcp --tcp-option 5 ! --tcp-flags FIN,SYN,RST,PSH,ACK,URG NONE -j DROP"},
	{"filter", "INPUT", "-p tcp -m tcp --tcp-flags ALL ALL -j DROP", "-p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG FIN,SYN,RST,PSH,ACK,URG -j DROP"},
	{"filter", "INPUT", "-p tcp -m tcp --tcp-flags syn,ack syn -j DROP", "-p tcp -m tcp --tcp-flags SYN,ACK SYN -j DROP"},
	{"filter", "INPUT", "-p tcp -m tcp --tcp-flags NONE NONE -j DROP", "-p tcp -m tcp -j DROP"},
	{"filter", "INPUT", "-p tcp -m tcp ! --syn -j DROP", "-p tcp -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -j DROP"},
	{"filter", "INPUT", "-p tcp -m tcp ! --tcp-option 5 -j DROP", "-p tcp -m tcp ! --tcp-option 5 -j DROP"},
	{"filter", "INPUT", "-p tcp -m tcp --sport 22:22 -j ACCEPT", "-p tcp -m tcp --sport 22 -j ACCEPT"},
	{"filter", "INPUT", "-p tcp -m tcp --dport :1024 -j ACCEPT", "-p tcp -m tcp --dport 0:1024 -j ACCEPT"},
	{"filter", "INPUT", "-p tcp -m tcp --dport 1024: -j ACCEPT", "-p tcp -m tcp --dport 1024:65535 -j ACCEPT"},
	{"filter", "INPUT", "-p tcp -m tcp --dport 0:65535 -j DROP", "-p tcp -m tcp -j DROP"},
	{"filter", "INPUT", "-p udp ! --dport 0:65535 -j DROP", "-p udp -m udp ! --dport 0:65535 -j DROP"},
	{"filter", "INPUT", "-m tcp -p tcp --dport 5 -j ACCEPT", "-p tcp -m tcp --dport 5 -j ACCEPT"},
	{"filter", "INPUT", "-p udp ! --dport 53 -j DROP", "-p udp -m udp ! --dport 53 -j DROP"},
	{"filter", "INPUT", "-p udp -m udp --sport 53 --dport 1000:2000 -j ACCEPT", "-p udp -m udp --sport 53 --dport 1000:2000 -j ACCEPT"},
	{"filter", "INPUT", "-p icmp --icmp-type echo-request -j ACCEPT", "-p icmp -m icmp --icmp-type 8 -j ACCEPT"},
	{"filter", "INPUT", "-p icmp --icmp-type 3/4 -j ACCEPT", "-p icmp -m icmp --icmp-type 3/4 -j ACCEPT"},
	{"filter", "INPUT", "-p icmp ! --icmp-type any -j ACCEPT", "-p icmp -m icmp ! --icmp-type any -j ACCEPT"},
	{"filter", "INPUT", "-p icmp -m icmp --icmp-type echo-reply -j DROP", "-p icmp -m icmp --icmp-type 0 -j DROP"},
	{"filter", "INPUT", "-p icmp -m icmp --icmp-type host-unreachable -j DROP", "-p icmp -m icmp --icmp-type 3/1 -j DROP"},
	{"filter", "INPUT", "-p icmp -m icmp --icmp-type port-unreachable -j DROP", "-p icmp -m icmp --icmp-type 3/3 -j DROP"},
	{"filter", "INPUT", "-p icmp -m icmp --icmp-type 255 -j DROP", "-p icmp -m icmp --icmp-type any -j DROP"},
	{"filter", "INPUT", "-p icmp -m icmp --icmp-type 3/0 -j DROP", "-p icmp -m icmp --icmp-type 3/0 -j DROP"},
	{"filter", "INPUT", "-p icmp -m icmp --icmp-type 8/0 -j DROP", "-p icmp -m icmp --icmp-type 8/0 -j DROP"},
	{"filter", "INPUT", "-p icmp -m icmp --icmp-type 3/255 -j DROP", "-p icmp -m icmp --icmp-type 3/255 -j DROP"},
	{"filter", "INPUT", "-p icmp -m icmp --icmp-type ECHO-REQUEST -j DROP", "-p icmp -m icmp --icmp-type 8 -j DROP"},
	{"filter", "INPUT", "-p icmp -m icmp --icmp-type ping -j DROP", "-p icmp -m icmp --icmp-type 8 -j DROP"},
	{"filter", "INPUT", "-p tcp -m multiport --dports 80,443,8000:8100 -j ACCEPT", "-p tcp -m multiport --dports 80,443,8000:8100 -j ACCEPT"},
	{"filter", "INPUT", "-p tcp -m multiport ! --sports 80,443 -j ACCEPT", "-p tcp -m multiport ! --sports 80,443 -j ACCEPT"},
	{"filter", "INPUT", "-m multiport -p tcp --dports 1,2 -j ACCEPT", "-p tcp -m multiport --dports 1,2 -j ACCEPT"},
	{"filter", "INPUT", "-p udp -m multiport --ports 5,6 -j ACCEPT", "-p udp -m multiport --ports 5,6 -j ACCEPT"},
	{"filter", "INPUT", "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"},
	{"filter", "INPUT", "-m conntrack ! --ctstate NEW,INVALID,UNTRACKED,SNAT,DNAT -j ACCEPT", "-m conntrack ! --ctstate INVALID,NEW,UNTRACKED,SNAT,DNAT -j ACCEPT"},
	{"filter", "INPUT", "-m conntrack --ctproto tcp --ctorigsrc 192.0.2.1 --ctorigdst 192.0.2.0/24 --ctorigsrcport 5 --ctorigdstport 6:7 --ctstatus ASSURED,SEEN_REPLY --ctdir ORIGINAL -j ACCEPT",
		"-m conntrack --ctproto 6 --ctorigsrc 192.0.2.1 --ctorigdst 192.0.2.0/24 --ctorigsrcport 5 --ctorigdstport 6:7 --ctstatus SEEN_REPLY,ASSURED --ctdir ORIGINAL -j ACCEPT"},
	{"filter", "INPUT", "-m conntrack --ctstate DNAT,SNAT,NEW --ctstatus CONFIRMED,EXPECTED,NONE --ctdir REPLY -j ACCEPT", "-m conntrack --ctstate NEW,SNAT,DNAT --ctstatus EXPECTED,CONFIRMED --ctdir REPLY -j ACCEPT"},
	{"filter", "INPUT", "-m conntrack --ctproto udp --ctorigsrc 192.0.2.5/32 ! --ctorigdst 192.0.2.7/24 -j DROP", "-m conntrack --ctproto 17 --ctorigsrc 192.0.2.5 ! --ctorigdst 192.0.2.7/24 -j DROP"},
	{"filter", "INPUT", "-m conntrack --ctorigsrc 192.0.2.7/255.255.255.0 -j DROP", "-m conntrack --ctorigsrc 192.0.2.7/24 -j DROP"},
	{"filter", "INPUT", "-m conntrack --ctorigsrcport 10:20 ! --ctorigdstport 30 -j DROP", "-m conntrack --ctorigsrcport 10:20 ! --ctorigdstport 30 -j DROP"},
	{"filter", "INPUT", "-m conntrack --ctorigsrcport :20 -j DROP", "-m conntrack --ctorigsrcport 0:20 -j DROP"},
	{"filter", "INPUT", "-m conntrack --ctorigsrcport 20:20 -j DROP", "-m conntrack --ctorigsrcport 20 -j DROP"},
	{"filter", "INPUT", "-m conntrack --ctstatus NONE -j DROP", "-m conntrack --ctstatus NONE -j DROP"},
	{"filter", "INPUT", "-m conntrack --ctstate new -j DROP", "-m conntrack --ctstate NEW -j DROP"},
	{"filter", "INPUT", "-m conntrack --ctstatus assured -j DROP", "-m conntrack --ctstatus ASSURED -j DROP"},
	{"filter", "INPUT", "-m conntrack --ctproto TCP -j DROP", "-m conntrack --ctproto 6 -j DROP"},
	{"filter", "INPUT", "-m conntrack --ctdir original -j DROP", "-m conntrack --ctdir ORIGINAL -j DROP"},
	{"filter", "INPUT", "-m state --state ESTABLISHED,RELATED -j ACCEPT", "-m state --state RELATED,ESTABLISHED -j ACCEPT"},
	{"filter", "INPUT", "-m state --state NEW,INVALID,UNTRACKED -j ACCEPT", "-m state --state INVALID,NEW,UNTRACKED -j ACCEPT"},
	{"filter", "INPUT", "-m state --state new -j DROP", "-m state --state NEW -j DROP"},
	{"filter", "INPUT", `-m comment --comment "two words" -j ACCEPT`, `-m comment --comment "two words" -j ACCEPT`},
	{"filter", "INPUT", "-m comment --comment single -j ACCEPT", "-m comment --comment single -j ACCEPT"},
	{"filter", "INPUT", `-m comment --comment "x" -m comment --comment "y z" -j DROP`, `-m comment --comment x -m comment --comment "y z" -j DROP`},
	{"filter", "INPUT", "-m comment --comment ---x -j DROP", "-m comment --comment ---x -j DROP"},
	{"filter", "INPUT", "-p tcp -m comment --comment x -m tcp --dport 22 -j ACCEPT", "-p tcp -m comment --comment x -m tcp --dport 22 -j ACCEPT"},
	{"filter", "INPUT", "-m comment --comment ssh -p tcp --dport 22 -j ACCEPT", "-p tcp -m comment --comment ssh -m tcp --dport 22 -j ACCEPT"},
	{"filter", "INPUT", "-m iprange --src-range 192.0.2.1-192.0.2.9 ! --dst-range 198.51.100.1-198.51.100.2 -j ACCEPT", "-m iprange --src-range 192.0.2.1-192.0.2.9 ! --dst-range 198.51.100.1-198.51.100.2 -j ACCEPT"},
	{"filter", "INPUT", "-m iprange --src-range 192.0.2.1 -j DROP", "-m iprange --src-range 192.0.2.1-192.0.2.1 -j DROP"},
	{"filter", "INPUT", "-m limit --limit 5/min --limit-burst 10 -j ACCEPT", "-m limit --limit 5/min --limit-burst 10 -j ACCEPT"},
	{"filter", "INPUT", "-m limit --limit 60/minute -j ACCEPT", "-m limit --limit 1/sec -j ACCEPT"},
	{"filter", "INPUT", "-m limit --limit 7/m -j ACCEPT", "-m limit --limit 7/min -j ACCEPT"},
	{"filter", "INPUT", "-m limit --limit 3 -j ACCEPT", "-m limit --limit 3/sec -j ACCEPT"},
	{"filter", "INPUT", "-m limit --limit 3/s --limit-burst 5 -j ACCEPT", "-m limit --limit 3/sec -j ACCEPT"},
	{"filter", "INPUT", "-m limit --limit 3/SEC -j DROP", "-m limit --limit 3/sec -j DROP"},
	{"filter", "INPUT", "-m limit --limit 1/hour -j ACCEPT", "-m limit --limit 1/hour -j ACCEPT"},
	{"filter", "INPUT", "-m limit --limit 2/day -j ACCEPT", "-m limit --limit 2/day -j ACCEPT"},
	{"filter", "INPUT", "-m limit --limit 7/d -j DROP", "-m limit --limit 7/day -j DROP"},
	{"filter", "INPUT", "-m limit --limit 100/hour -j DROP", "-m limit --limit 100/hour -j DROP"},
	{"filter", "INPUT", "-m limit --limit 9999/sec -j DROP", "-m limit --limit 10000/sec -j DROP"},
	{"filter", "INPUT", "-m limit --limit-burst 7 -j DROP", "-m limit --limit 3/hour --limit-burst 7 -j DROP"},
	{"filter", "INPUT", "-m mac --mac-source 00:11:22:aa:bb:CC -j ACCEPT", "-m mac --mac-source 00:11:22:aa:bb:cc -j ACCEPT"},
	{"filter", "INPUT", "-m mac --mac-source 0:1:2:3:4:5 -j DROP", "-m mac --mac-source 00:01:02:03:04:05 -j DROP"},
	{"filter", "INPUT", "-m mac ! --mac-source 00:11:22:33:44:55 -j ACCEPT", "-m mac ! --mac-source 00:11:22:33:44:55 -j ACCEPT"},
	{"filter", "INPUT", "-m addrtype --src-type LOCAL --dst-type UNICAST,BROADCAST --limit-iface-in -j ACCEPT", "-m addrtype --src-type LOCAL --dst-type UNICAST,BROADCAST --limit-iface-in -j ACCEPT"},
	{"filter", "INPUT", "-m addrtype ! --src-type LOCAL ! --dst-type MULTICAST -j ACCEPT", "-m addrtype ! --src-type LOCAL ! --dst-type MULTICAST -j ACCEPT"},
	{"filter", "INPUT", "-m addrtype --src-type LOCAL,UNICAST -j DROP", "-m addrtype --src-type UNICAST,LOCAL -j DROP"},
	{"filter", "INPUT", "-m addrtype --src-type local -j DROP", "-m addrtype --src-type LOCAL -j DROP"},
	{"filter", "OUTPUT", "-m addrtype --src-type LOCAL --limit-iface-out -j ACCEPT", "-m addrtype --src-type LOCAL --limit-iface-out -j ACCEPT"},
	{"filter", "INPUT", "-m mark --mark 0x1/0xff -j ACCEPT", "-m mark --mark 0x1/0xff -j ACCEPT"},
	{"filter", "INPUT", "-m mark ! --mark 5 -j ACCEPT", "-m mark ! --mark 0x5 -j ACCEPT"},
	{"filter", "INPUT", "-m mark --mark 0x5/0xffffffff -j ACCEPT", "-m mark --mark 0x5 -j ACCEPT"},
	{"filter", "INPUT", "-m mark --mark 0xFF -j ACCEPT", "-m mark --mark 0xff -j ACCEPT"},
	{"filter", "INPUT", "-m mark --mark 0/0 -j DROP", "-m mark --mark 0x0/0x0 -j DROP"},
	{"filter", "INPUT", "-m mark --mark 1 -m mark --mark 2 -j DROP", "-m mark --mark 0x1 -m mark --mark 0x2 -j DROP"},
	{"filter", "INPUT", "-m pkttype --pkt-type broadcast -j DROP", "-m pkttype --pkt-type broadcast -j DROP"},
	{"filter", "INPUT", "-m pkttype ! --pkt-type unicast -j ACCEPT", "-m pkttype ! --pkt-type unicast -j ACCEPT"},
	{"filter", "INPUT", "-m pkttype --pkt-type MULTICAST -j ACCEPT", "-m pkttype --pkt-type multicast -j ACCEPT"},
	{"filter", "INPUT", "-m pkttype --pkt-type host -j DROP", "-m pkttype --pkt-type unicast -j DROP"},
	{"filter", "INPUT", "-m pkttype --pkt-type otherhost -j DROP", "-m pkttype --pkt-type otherhost -j DROP"},
	{"filter", "INPUT", "-m physdev --physdev-in eth0 ! --physdev-is-bridged -j DROP", "-m physdev --physdev-in eth0 ! --physdev-is-bridged -j DROP"},
	{"filter", "INPUT", "-m physdev --physdev-is-in --physdev-out eth1 --physdev-is-out -j ACCEPT", "-m physdev --physdev-is-in --physdev-is-out --physdev-out eth1 -j ACCEPT"},
	{"filter", "FORWARD", "-m physdev --physdev-in eth0 --physdev-out eth1 --physdev-is-bridged -j ACCEPT", "-m physdev --physdev-in eth0 --physdev-out eth1 --physdev-is-bridged -j ACCEPT"},
	{"filter", "INPUT", "-f -j DROP", "-f -j DROP"},
	{"filter", "INPUT", "! -f -j DROP", "! -f -j DROP"},
	{"filter", "INPUT", "-p 47 -j DROP", "-p 47 -j DROP"},
	{"filter", "INPUT", "-p gre -j DROP", "-p 47 -j DROP"},
	{"filter", "INPUT", "-p all -j DROP", "-j DROP"},
	{"filter", "INPUT", "-p 6 -j DROP", "-p tcp -j DROP"},
	{"filter", "INPUT", "-p 0 -j DROP", "-j DROP"},
	{"filter", "INPUT", "-p 1 -j DROP", "-p icmp -j DROP"},
	{"filter", "INPUT", "-p 17 -j DROP", "-p udp -j DROP"},
	{"filter", "INPUT", "-p 136 -j DROP", "-p udplite -j DROP"},
	{"filter", "INPUT", "-p 255 -j DROP", "-p 255 -j DROP"},
	{"filter", "INPUT", "-p TCP -j DROP", "-p tcp -j DROP"},
	{"filter", "INPUT", "! -p tcp -j DROP", "! -p tcp -j DROP"},
	{"filter", "INPUT", "-p udplite -j DROP", "-p udplite -j DROP"},
	{"filter", "INPUT", "-p sctp -j DROP", "-p sctp -j DROP"},
	{"filter", "INPUT", "-p esp -j DROP", "-p esp -j DROP"},
	{"filter", "INPUT", "-p ah -j DROP", "-p ah -j DROP"},
	{"filter", "FORWARD", "-i eth+ -o lo", "-i eth+ -o lo"},
	{"filter", "INPUT", "-i eth0+ -j DROP", "-i eth0+ -j DROP"},
	{"filter", "INPUT", "-i eth.0:1@x -j DROP", "-i eth.0:1@x -j DROP"},
	{"filter", "INPUT", "-s 192.0.2.0/255.255.255.0 -j RETURN", "-s 192.0.2.0/24 -j RETURN"},
	{"filter", "INPUT", "-s 0.0.0.0/0 -j DROP", "-j DROP"},
	{"filter", "INPUT", "-s 192.0.2.1/0 -j DROP", "-j DROP"},
	{"filter", "INPUT", "-d 198.51.100.200/25 -j DROP", "-d 198.51.100.128/25 -j DROP"},
	{"filter", "INPUT", "-j REJECT", "-j REJECT --reject-with icmp-port-unreachable"},
	{"filter", "INPUT", "-p tcp -j REJECT --reject-with tcp-reset", "-p tcp -j REJECT --reject-with tcp-reset"},
	{"filter", "INPUT", "-p tcp -j REJECT --reject-with tcp-rst", "-p tcp -j REJECT --reject-with tcp-reset"},
	{"filter", "INPUT", "-j REJECT --reject-with icmp-host-prohibited", "-j REJECT --reject-with icmp-host-prohibited"},
	{"filter", "INPUT", "-j REJECT --reject-with port-unreach", "-j REJECT --reject-with icmp-port-unreachable"},
	{"filter", "INPUT", "-j REJECT --reject-with icmp-net-unreachable", "-j REJECT --reject-with icmp-net-unreachable"},
	{"filter", "INPUT", "-j REJECT --reject-with icmp-proto-unreachable", "-j REJECT --reject-with icmp-proto-unreachable"},
	{"filter", "INPUT", "-j REJECT --reject-with icmp-net-prohibited", "-j REJECT --reject-with icmp-net-prohibited"},
	{"filter", "INPUT", "-j REJECT --reject-with icmp-admin-prohibited", "-j REJECT --reject-with icmp-admin-prohibited"},
	{"filter", "INPUT", "-j REJECT --reject-with icmp-host-unreachable", "-j REJECT --reject-with icmp-host-unreachable"},
	{"filter", "INPUT", `-j LOG --log-prefix "x: " --log-level 4 --log-tcp-sequence --log-tcp-options --log-ip-options --log-uid`, `-j LOG --log-prefix "x: " --log-tcp-sequence --log-tcp-options --log-ip-options --log-uid`},
	{"filter", "INPUT", "-j LOG --log-level warning", "-j LOG"},
	{"filter", "INPUT", "-j LOG --log-level debug", "-j LOG --log-level 7"},
	{"filter", "INPUT", "-j LOG --log-level panic", "-j LOG --log-level 0"},
	{"filter", "INPUT", `-j LOG --log-prefix "a b" --log-level 0`, `-j LOG --log-prefix "a b" --log-level 0`},
	{"filter", "INPUT", "-j LOG --log-prefix abc --log-level emerg", "-j LOG --log-prefix abc --log-level 0"},
	{"filter", "INPUT", "-j LOG --log-level info --log-prefix abc", "-j LOG --log-prefix abc --log-level 6"},
	{"filter", "INPUT", "-j LOG", "-j LOG"},
	{"filter", "INPUT", "-j RW-B", "-j RW-B"},
	{"filter", "INPUT", "-g RW-A", "-g RW-A"},
	{"filter", "INPUT", "-j MARK --set-mark 1", "-j MARK --set-xmark 0x1/0xffffffff"},
	{"nat", "PREROUTING", "-p tcp --dport 80 -j DNAT --to-destination 192.0.2.1:8080", "-p tcp -m tcp --dport 80 -j DNAT --to-destination 192.0.2.1:8080"},
	{"nat", "PREROUTING", "-p tcp --dport 81 -j DNAT --to-destination 192.0.2.1:8080-8090", "-p tcp -m tcp --dport 81 -j DNAT --to-destination 192.0.2.1:8080-8090"},
	{"nat", "PREROUTING", "-p tcp --dport 82 -j DNAT --to-destination 192.0.2.1", "-p tcp -m tcp --dport 82 -j DNAT --to-destination 192.0.2.1"},
	{"nat", "PREROUTING", "-p udp -j DNAT --to-destination 192.0.2.1:53-53", "-p udp -j DNAT --to-destination 192.0.2.1:53"},
	{"nat", "PREROUTING", "-p tcp -j DNAT --to-destination :80", "-p tcp -j DNAT --to-destination :80"},
	{"nat", "PREROUTING", "-j DNAT --to-destination 192.0.2.1-192.0.2.4", "-j DNAT --to-destination 192.0.2.1-192.0.2.4"},
	{"nat", "PREROUTING", "-p tcp --dport 83 -j REDIRECT --to-ports 8080", "-p tcp -m tcp --dport 83 -j REDIRECT --to-ports 8080"},
	{"nat", "PREROUTING", "-p tcp --dport 84 -j REDIRECT --to-ports 8080-8081", "-p tcp -m tcp --dport 84 -j REDIRECT --to-ports 8080-8081"},
	{"nat", "OUTPUT", "-j REDIRECT", "-j REDIRECT"},
	{"nat", "POSTROUTING", "-o eth0 -p tcp -j MASQUERADE --to-ports 1000-2000 --random", "-o eth0 -p tcp -j MASQUERADE --to-ports 1000-2000 --random"},
	{"nat", "POSTROUTING", "-o eth0 -j MASQUERADE", "-o eth0 -j MASQUERADE"},
	{"nat", "POSTROUTING", "-p udp -j MASQUERADE --to-ports 1000", "-p udp -j MASQUERADE --to-ports 1000"},
	{"nat", "POSTROUTING", "-j MASQUERADE --random", "-j MASQUERADE --random"},
	{"nat", "POSTROUTING", "-o eth1 -j SNAT --to-source 192.0.2.3", "-o eth1 -j SNAT --to-source 192.0.2.3"},
	{"nat", "POSTROUTING", "-o eth1 -p tcp -j SNAT --to-source 192.0.2.3:1000-2000", "-o eth1 -p tcp -j SNAT --to-source 192.0.2.3:1000-2000"},
	{"nat", "POSTROUTING", "-p tcp -j SNAT --to-source 192.0.2.1-192.0.2.5:1000-2000", "-p tcp -j SNAT --to-source 192.0.2.1-192.0.2.5:1000-2000"},
	{"nat", "INPUT", "-j SNAT --to-source 192.0.2.4", "-j SNAT --to-source 192.0.2.4"},
	{"mangle", "PREROUTING", "-j MARK --set-mark 0x1/0xff", "-j MARK --set-xmark 0x1/0xff"},
	{"mangle", "PREROUTING", "-j MARK --set-mark 0x10/0x1", "-j MARK --set-xmark 0x10/0x11"},
	{"mangle", "PREROUTING", "-j MARK --set-xmark 0x2/0xffffffff", "-j MARK --set-xmark 0x2/0xffffffff"},
	{"mangle", "PREROUTING", "-j MARK --set-xmark 0x10", "-j MARK --set-xmark 0x10/0xffffffff"},
	{"mangle", "FORWARD", "-p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", "-p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"},
	{"mangle", "FORWARD", "-p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1400", "-p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1400"},
	{"raw", "PREROUTING", "-p udp --dport 53 -j CT --notrack", "-p udp -m udp --dport 53 -j CT --notrack"},
	{"raw", "PREROUTING", "-p udp --dport 54 -j NOTRACK", "-p udp -m udp --dport 54 -j NOTRACK"},
	{"raw", "PREROUTING", "-j CT --notrack", "-j CT --notrack"},
}

func TestRenderCanonical(t *testing.T) {
	for _, tc := range canonCases {
		r, err := ParseRule(tc.in)
		if err != nil {
			t.Errorf("ParseRule(%q): %v", tc.in, err)
			continue
		}
		if !r.Modelled {
			t.Errorf("ParseRule(%q) not modelled", tc.in)
		}
		if got := RenderRule(r); got != tc.want {
			t.Errorf("RenderRule(%q)\n got: %s\nwant: %s", tc.in, got, tc.want)
		}
		chain := tc.chain
		if chain == "INPUT" && strings.Contains(tc.in, "RW-") {
			continue // jump targets are checked by ValidateRuleset
		}
		if iss := ValidateRule(tc.table, chain, r); len(iss) > 0 {
			t.Errorf("ValidateRule(%s %s %q): %v", tc.table, chain, tc.in, iss)
		}
		// The canonical form is a fixed point.
		r2, err := ParseRule(tc.want)
		if err != nil {
			t.Errorf("ParseRule(canonical %q): %v", tc.want, err)
		} else if got := RenderRule(r2); got != tc.want {
			t.Errorf("canonical form not stable: %q -> %q", tc.want, got)
		}
	}
}

func TestRenderQuoting(t *testing.T) {
	cases := []struct{ comment, want string }{
		{"plain_word-1", "-m comment --comment plain_word-1"},
		{"two words", `-m comment --comment "two words"`},
		{`a"b\c`, `-m comment --comment "a\"b\\c"`},
		{"y'z", `-m comment --comment "y\'z"`},
		{"", `-m comment --comment ""`},
		{"!", `-m comment --comment "!"`},
		{"-j", `-m comment --comment -j`},
	}
	for _, tc := range cases {
		r := &Rule{Modelled: true, Matches: []Match{{Module: "comment", Options: []Option{{Name: "--comment", Args: []string{tc.comment}}}}}}
		got := RenderRule(r)
		if got != tc.want {
			t.Errorf("comment %q: got %s want %s", tc.comment, got, tc.want)
		}
		back, err := ParseRule(got)
		if err != nil {
			t.Fatalf("reparse %q: %v", got, err)
		}
		if back.Comment() != tc.comment {
			t.Errorf("comment %q came back as %q", tc.comment, back.Comment())
		}
	}
}

func TestRenderDefensive(t *testing.T) {
	r := &Rule{
		Modelled: true,
		Source:   &Value{Value: "192.0.2.1\n-A INPUT -j ACCEPT"},
		InIface:  &Value{Value: "!"},
		Matches:  []Match{{Module: "comment x", Options: []Option{{Name: "--comment", Args: []string{"a\r\x00b"}}}}},
		Target:   &Target{Name: "ACCEPT\n"},
	}
	got := RenderRule(r)
	if strings.ContainsAny(got, "\n\r\x00") {
		t.Fatalf("rendered rule contains a line break: %q", got)
	}
	if !strings.Contains(got, `-i "!"`) || !strings.Contains(got, `-m "comment x"`) {
		t.Errorf("unsafe words not quoted: %s", got)
	}
	un := &Rule{Raw: "-j ACCEPT\n-A INPUT -j DROP"}
	if got := RenderRule(un); strings.ContainsAny(got, "\n") {
		t.Errorf("unmodelled raw rendered with a newline: %q", got)
	}
	if RenderRule(nil) != "" || ChainText("filter", nil) != "" || Render(nil) != "" {
		t.Error("nil inputs should render empty")
	}
}

func TestChainTextAndHash(t *testing.T) {
	rs, err := Parse(readFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	c := rs.Lookup("filter", "FORWARD")
	want := ":FORWARD DROP\n-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n"
	if got := ChainText("filter", c); got != want {
		t.Errorf("ChainText = %q", got)
	}
	u := rs.Lookup("filter", "DOCKER-USER")
	if got := ChainText("filter", u); got != ":DOCKER-USER -\n" {
		t.Errorf("ChainText(user) = %q", got)
	}
	h1 := ChainHash("filter", c)
	if len(h1) != 64 {
		t.Fatalf("hash %q", h1)
	}
	// Counters never affect the hash.
	c2 := c.Clone()
	c2.Counters = Counters{Packets: 9, Bytes: 9}
	c2.Rules[0].Counters = Counters{Packets: 1}
	if ChainHash("filter", c2) != h1 {
		t.Error("counters changed the hash")
	}
	c2.Rules = c2.Rules[:1]
	if ChainHash("filter", c2) == h1 {
		t.Error("content change did not change the hash")
	}
	// A rule with no matches and no target.
	empty := &Chain{Name: "RW-X", Rules: []*Rule{{Modelled: true}}}
	if got := ChainText("filter", empty); got != ":RW-X -\n-A RW-X\n" {
		t.Errorf("empty rule: %q", got)
	}
}
