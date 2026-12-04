package lockout

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

var (
	me    = netip.MustParseAddr("198.51.100.7")
	other = netip.MustParseAddr("198.51.100.99")
	host  = netip.MustParseAddr("192.0.2.10")
)

func parse(t *testing.T, doc string) *rules.Ruleset {
	t.Helper()
	rs, err := rules.Parse(doc)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, doc)
	}
	return rs
}

func filter(policy string, lines ...string) string {
	return "*filter\n:INPUT " + policy + " [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n" +
		strings.Join(lines, "\n") + "\nCOMMIT\n"
}

func syn(src netip.Addr, port uint16) Packet {
	return Packet{Src: src, Dst: host, DstLocal: true, Proto: "tcp", SPort: 50000, DPort: port, SYN: true,
		State: "NEW", In: Iface{Not: []string{"lo", "docker0"}}, Out: Iface{Known: true}}
}

func TestEvalInput(t *testing.T) {
	est := syn(me, 22)
	est.SYN, est.State = false, "ESTABLISHED"
	known := syn(me, 22)
	known.In = Iface{Name: "eth0", Known: true}
	cases := []struct {
		name  string
		doc   string
		pkt   Packet
		want  Verdict
		where string
		why   string
	}{
		{"empty accept policy", filter("ACCEPT"), syn(me, 22), Accept, "INPUT policy (filter)", ""},
		{"drop policy", filter("DROP"), syn(me, 22), Drop, "INPUT policy (filter)", ""},
		{"allow ssh", filter("DROP", "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"), syn(me, 22), Accept, "rule 1 in INPUT (filter)", ""},
		{"other port dropped", filter("DROP", "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"), syn(me, 9473), Drop, "", ""},
		{"udp rule does not match tcp", filter("DROP", "-A INPUT -p udp -m udp --dport 22 -j ACCEPT"), syn(me, 22), Drop, "", ""},
		{"multiport range", filter("DROP", "-A INPUT -p tcp -m multiport --dports 20:25,443 -j ACCEPT"), syn(me, 22), Accept, "", ""},
		{"negated port", filter("ACCEPT", "-A INPUT -p tcp -m tcp ! --dport 22 -j DROP"), syn(me, 22), Accept, "", ""},
		{"source block hits me", filter("ACCEPT", "-A INPUT -s 198.51.100.0/24 -j DROP"), syn(me, 22), Drop, "rule 1 in INPUT (filter)", ""},
		{"source block misses", filter("ACCEPT", "-A INPUT -s 203.0.113.0/24 -j REJECT --reject-with icmp-port-unreachable"), syn(me, 22), Accept, "", ""},
		{"negated source", filter("ACCEPT", "-A INPUT ! -s 198.51.100.7/32 -p tcp -m tcp --dport 22 -j DROP"), syn(other, 22), Drop, "", ""},
		{"loopback rule skipped", filter("DROP", "-A INPUT -i lo -j ACCEPT"), syn(me, 22), Drop, "", ""},
		{"unknown iface forks", filter("ACCEPT", "-A INPUT -i eth1 -j DROP"), syn(me, 22), Unknown, "", "address or interface"},
		{"known iface", filter("ACCEPT", "-A INPUT -i eth1 -j DROP"), known, Accept, "", ""},
		{"iface wildcard", filter("ACCEPT", "-A INPUT -i eth+ -j DROP"), known, Drop, "", ""},
		{"established", filter("DROP", "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"), est, Accept, "", ""},
		{"established not for syn", filter("DROP", "-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT"), syn(me, 22), Drop, "", ""},
		{"syn flag", filter("ACCEPT", "-A INPUT -p tcp -m tcp ! --syn -m conntrack --ctstate NEW -j DROP"), syn(me, 22), Accept, "", ""},
		{"tcp-flags", filter("ACCEPT", "-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j DROP"), syn(me, 22), Drop, "", ""},
		{"unmodelled module decides", filter("ACCEPT", "-A INPUT -p tcp -m recent --rcheck --seconds 60 --name ssh --rsource -j DROP"), syn(me, 22), Unknown, "", "recent"},
		{"unmodelled module with LOG is harmless", filter("ACCEPT", "-A INPUT -m limit --limit 5/min -j LOG --log-prefix \"x \""), syn(me, 22), Accept, "", ""},
		{"unmodelled but same outcome", filter("DROP", "-A INPUT -m limit --limit 5/min -j DROP"), syn(me, 22), Drop, "", ""},
		{"comment ignored", filter("DROP", "-A INPUT -p tcp -m tcp --dport 22 -m comment --comment \"ssh\" -j ACCEPT"), syn(me, 22), Accept, "", ""},
		{"addrtype", filter("DROP", "-A INPUT -m addrtype --dst-type LOCAL -j ACCEPT"), syn(me, 22), Accept, "", ""},
		{"iprange", filter("ACCEPT", "-A INPUT -m iprange --src-range 198.51.100.1-198.51.100.10 -j DROP"), syn(me, 22), Drop, "", ""},
		{"destination", filter("ACCEPT", "-A INPUT -d 192.0.2.0/24 -p tcp -m tcp --dport 22 -j DROP"), syn(me, 22), Drop, "", ""},
		{"unknown target", filter("ACCEPT", "-A INPUT -p tcp -m tcp --dport 22 -j NFQUEUE --queue-num 1"), syn(me, 22), Unknown, "", "NFQUEUE"},
		{"jump and return", filter("DROP",
			":RW-INPUT - [0:0]",
			"-A INPUT -j RW-INPUT",
			"-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT",
			"-A RW-INPUT -s 203.0.113.0/24 -j DROP",
			"-A RW-INPUT -j RETURN",
			"-A RW-INPUT -j DROP"), syn(me, 22), Accept, "rule 2 in INPUT (filter)", ""},
		{"jump decides", filter("ACCEPT",
			":RW-INPUT - [0:0]",
			"-A INPUT -j RW-INPUT",
			"-A RW-INPUT -p tcp -m tcp --dport 22 -j DROP"), syn(me, 22), Drop, "rule 1 in RW-INPUT (filter)", ""},
		{"goto returns to caller's caller", filter("DROP",
			":A - [0:0]",
			":B - [0:0]",
			"-A INPUT -j A",
			"-A INPUT -j ACCEPT",
			"-A A -g B",
			"-A A -j DROP",
			"-A B -s 203.0.113.0/24 -j DROP"), syn(me, 22), Accept, "rule 2 in INPUT (filter)", ""},
		{"goto from builtin falls to policy", filter("DROP",
			":B - [0:0]",
			"-A INPUT -g B",
			"-A INPUT -j ACCEPT"), syn(me, 22), Drop, "INPUT policy (filter)", ""},
		{"return in builtin is policy", filter("DROP",
			"-A INPUT -j RETURN",
			"-A INPUT -j ACCEPT"), syn(me, 22), Drop, "INPUT policy (filter)", ""},
		{"raw drop", "*raw\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A PREROUTING -s 198.51.100.7/32 -j DROP\nCOMMIT\n" + filter("ACCEPT"), syn(me, 22), Drop, "rule 1 in PREROUTING (raw)", ""},
		{"dnat of ssh is unknown", "*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp -m tcp --dport 22 -j DNAT --to-destination 203.0.113.9:22\nCOMMIT\n" + filter("ACCEPT"), syn(me, 22), Unknown, "", "DNAT"},
		{"redirect is unknown", "*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp -m tcp --dport 22 -j REDIRECT --to-ports 2222\nCOMMIT\n" + filter("ACCEPT"), syn(me, 22), Unknown, "", "port 2222"},
		{"nat skipped for established", "*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp -m tcp --dport 22 -j REDIRECT --to-ports 2222\nCOMMIT\n" + filter("ACCEPT"), est, Accept, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := EvalInput(parse(t, c.doc), c.pkt)
			if got.Verdict != c.want {
				t.Fatalf("verdict = %s, want %s", got, c.want)
			}
			if c.where != "" && got.Where.String() != c.where {
				t.Errorf("where = %q, want %q", got.Where, c.where)
			}
			if c.why != "" && !strings.Contains(got.Reason, c.why) {
				t.Errorf("reason = %q, want it to mention %q", got.Reason, c.why)
			}
		})
	}
}

func TestForkLimit(t *testing.T) {
	var lines []string
	for i := 0; i < 100; i++ {
		lines = append(lines, "-A INPUT -m recent --rcheck --name x --rsource -j LOG")
	}
	lines = append(lines, "-A INPUT -m recent --rcheck --name y --rsource -j DROP")
	got := EvalInput(parse(t, filter("ACCEPT", lines...)), syn(me, 22))
	if got.Verdict != Unknown {
		t.Fatalf("got %s", got)
	}
}

func TestAnalyzeLockout(t *testing.T) {
	live := parse(t, filter("DROP",
		"-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT",
		"-A INPUT -p tcp -m tcp --dport 9473 -j ACCEPT"))
	draft := parse(t, filter("DROP",
		"-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT",
		"-A INPUT -p tcp -m recent --rcheck --name x --rsource -j DROP",
		"-A INPUT -p tcp -m multiport --dports 443,9473 -j ACCEPT"))
	rep := Analyze(live, draft, Env{ClientIP: me, LocalIP: host, UIPort: 9473}, []string{"filter/INPUT"})
	if len(rep.Lockout) != 3 {
		t.Fatalf("probes = %+v", rep.Lockout)
	}
	byID := map[string]Probe{}
	for _, p := range rep.Lockout {
		byID[p.ID] = p
	}
	if p := byID["ssh-22"]; p.Regressed || p.After.Verdict != Accept {
		t.Errorf("ssh: %+v", p)
	}
	if p := byID["ui"]; !p.Regressed || p.After.Verdict != Unknown || p.Live.Verdict != Accept {
		t.Errorf("ui: %+v", p)
	}
	if p := byID["established"]; p.Regressed {
		t.Errorf("established: %+v", p)
	}
	if !rep.Risky || rep.DockerRelevant {
		t.Errorf("risky=%v docker=%v", rep.Risky, rep.DockerRelevant)
	}
	if !strings.Contains(byID["ssh-22"].Label, "198.51.100.7") {
		t.Errorf("label %q", byID["ssh-22"].Label)
	}
}

func TestAnalyzeAlreadyBlockedIsNotRegression(t *testing.T) {
	live := parse(t, filter("DROP"))
	rep := Analyze(live, live, Env{ClientIP: me, UIPort: 9473, SSHPorts: []uint16{22, 2222}}, nil)
	if rep.Risky || len(rep.Lockout) != 4 {
		t.Fatalf("%+v", rep)
	}
}

func TestLoopbackClient(t *testing.T) {
	live := parse(t, filter("DROP", "-A INPUT -i lo -j ACCEPT"))
	rep := Analyze(live, live, Env{ClientIP: netip.MustParseAddr("127.0.0.1"), UIPort: 9473}, nil)
	for _, p := range rep.Lockout {
		if p.Live.Verdict != Accept {
			t.Errorf("%s: %s", p.ID, p.Live)
		}
	}
}

func dockerFixture(t *testing.T) *rules.Ruleset {
	t.Helper()
	b, err := os.ReadFile("../rules/testdata/docker29-nft.rules")
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, string(b))
}

func TestPublishedPortsAndBridges(t *testing.T) {
	rs := dockerFixture(t)
	bs := Bridges(rs)
	if len(bs) != 4 || bs[0].Iface != "br-1a2b3c4d5e6f" || bs[3].Iface != "docker0" {
		t.Fatalf("bridges = %+v", bs)
	}
	pp := PublishedPorts(rs)
	if len(pp) == 0 {
		t.Fatal("no published ports")
	}
	for _, p := range pp {
		if p.HostIP.IsLoopback() {
			t.Errorf("loopback binding listed: %+v", p)
		}
	}
	found := false
	for _, p := range pp {
		if p.HostPort == 10004 && p.HostIP == host && p.To == "172.17.0.2:10004" && p.Bridge == "docker0" {
			found = true
		}
	}
	if !found {
		t.Errorf("10004 mapping missing: %+v", pp)
	}
}

// Scenario 17: FORWARD policy DROP plus removing the DOCKER-FORWARD jump breaks every port.
func TestDockerImpact(t *testing.T) {
	live := dockerFixture(t)
	env := Env{ClientIP: me, LocalIP: host, UIPort: 9473}

	rep := Analyze(live, live, env, []string{"filter/FORWARD"})
	if !rep.DockerRelevant || len(rep.Docker) == 0 {
		t.Fatalf("docker probes missing: %+v", rep)
	}
	for _, p := range rep.Docker {
		if p.Live.Verdict != Accept {
			t.Errorf("live %s (%s) = %s", p.ID, p.Label, p.Live)
		}
	}
	if rep.Risky {
		t.Error("unchanged draft is risky")
	}

	draft := live.Clone()
	fwd := draft.Lookup("filter", "FORWARD")
	fwd.Policy = "DROP"
	var keep []*rules.Rule
	for _, r := range fwd.Rules {
		if r.Target == nil || r.Target.Name != "DOCKER-FORWARD" {
			keep = append(keep, r)
		}
	}
	fwd.Rules = keep
	rep = Analyze(live, draft, env, []string{"filter/FORWARD"})
	if !rep.Risky {
		t.Fatal("not risky")
	}
	for _, p := range rep.Docker {
		if !p.Regressed || p.After.Verdict != Drop {
			t.Errorf("%s (%s): after = %s", p.ID, p.Label, p.After)
		}
	}

	// Removing only the masquerade breaks egress of that bridge, not the published ports.
	draft = live.Clone()
	post := draft.Lookup("nat", "POSTROUTING")
	post.Rules = post.Rules[1:] // docker0's MASQUERADE
	rep = Analyze(live, draft, env, []string{"nat/POSTROUTING"})
	for _, p := range rep.Docker {
		want := p.ID != "egress-docker0"
		if (p.After.Verdict == Accept) != want {
			t.Errorf("%s: after = %s", p.ID, p.After)
		}
	}

	// A DOCKER-USER block for my address breaks the ports for me only.
	draft = live.Clone()
	du := draft.Lookup("filter", "DOCKER-USER")
	du.Rules = append(du.Rules, parse(t, "*filter\n:X - [0:0]\n-A X -s 198.51.100.7/32 -j DROP\nCOMMIT\n").Lookup("filter", "X").Rules...)
	rep = Analyze(live, draft, env, []string{"filter/DOCKER-USER"})
	for _, p := range rep.Docker {
		isPort := strings.HasPrefix(p.ID, "port-")
		if isPort != p.Regressed {
			t.Errorf("%s regressed=%v after=%s", p.ID, p.Regressed, p.After)
		}
	}
}

func TestDockerNotRelevant(t *testing.T) {
	live := dockerFixture(t)
	rep := Analyze(live, live, Env{ClientIP: me}, []string{"filter/INPUT", "filter/RW-INPUT"})
	if rep.DockerRelevant || rep.Docker != nil {
		t.Fatalf("%+v", rep)
	}
}

func TestUnknownLocalIPStillEvaluates(t *testing.T) {
	live := dockerFixture(t)
	rep := Analyze(live, live, Env{ClientIP: me}, []string{"raw/PREROUTING"})
	for _, p := range rep.Docker {
		if p.Live.Verdict != Accept {
			t.Errorf("%s: %s", p.ID, p.Live)
		}
	}
}

func TestParsePrefix(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":               "192.0.2.1/32",
		"192.0.2.0/24":            "192.0.2.0/24",
		"192.0.2.7/24":            "192.0.2.0/24",
		"192.0.2.0/255.255.255.0": "192.0.2.0/24",
		"0.0.0.0/0":               "0.0.0.0/0",
		"192.0.2.0/255.0.255.0":   "",
		"not-an-address":          "",
	} {
		p, ok := parsePrefix(in)
		if (want == "") == ok || (ok && p.String() != want) {
			t.Errorf("%s → %v %v, want %q", in, p, ok, want)
		}
	}
}
