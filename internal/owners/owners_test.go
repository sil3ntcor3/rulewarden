package owners

import (
	"os"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

func mustParse(t *testing.T, text string) *rules.Ruleset {
	t.Helper()
	rs, err := rules.Parse(text)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return rs
}

func TestClassifyDockerFixture(t *testing.T) {
	b, err := os.ReadFile("../rules/testdata/docker29-nft.rules")
	if err != nil {
		t.Fatal(err)
	}
	rs := mustParse(t, string(b))
	tools := Classifier{}.Classify(rs)
	if len(tools) != 1 || tools[0] != "docker" {
		t.Fatalf("tools = %v, want [docker]", tools)
	}
	// Every rule in this Docker-only host fixture must be attributed to Docker.
	for _, tb := range rs.Tables {
		for _, ch := range tb.Chains {
			if ch.Builtin && ch.Owner.Kind != rules.OwnerUnowned {
				t.Errorf("%s/%s: builtin owner %v", tb.Name, ch.Name, ch.Owner)
			}
			if !ch.Builtin && (ch.Owner.Kind != rules.OwnerTool || ch.Owner.Name != "docker") {
				t.Errorf("%s/%s: chain owner %v", tb.Name, ch.Name, ch.Owner)
			}
			for i, r := range ch.Rules {
				if r.Owner.Kind != rules.OwnerTool || r.Owner.Name != "docker" {
					t.Errorf("%s/%s rule %d (%s): owner %v, want docker", tb.Name, ch.Name, i+1, r.Raw, r.Owner)
				}
			}
		}
	}
}

func TestClassifyMixed(t *testing.T) {
	const doc = `*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:RW-INPUT - [0:0]
:MYCHAIN - [0:0]
:ufw-before-input - [0:0]
:f2b-sshd - [0:0]
:IN_public - [0:0]
:WEIRD - [0:0]
:DOCKER-USER - [0:0]
:RW-FORWARD - [0:0]
-A FORWARD -j DOCKER-USER
-A DOCKER-USER -j RW-FORWARD
-A DOCKER-USER -j RETURN
-A INPUT -j RW-INPUT
-A INPUT -j ufw-before-input
-A INPUT -p tcp -m tcp --dport 22 -j f2b-sshd
-A INPUT -s 198.51.100.7/32 -j DROP
-A INPUT -i docker0 -j ACCEPT
-A INPUT -j MYCHAIN
-A RW-INPUT -p tcp -m tcp --dport 443 -j ACCEPT
-A MYCHAIN -j RETURN
-A ufw-before-input -i lo -j ACCEPT
-A f2b-sshd -j RETURN
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE
-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE
COMMIT
`
	rs := mustParse(t, doc)
	c := Classifier{Extra: []Prefix{{Prefix: "WEIRD", Owner: "custom"}}}
	tools := c.Classify(rs)
	want := []string{"custom", "docker", "fail2ban", "firewalld", "ufw"}
	if len(tools) != len(want) {
		t.Fatalf("tools = %v, want %v", tools, want)
	}
	for i := range want {
		if tools[i] != want[i] {
			t.Fatalf("tools = %v, want %v", tools, want)
		}
	}

	f := rs.Table("filter")
	in := f.Chain("INPUT").Rules
	expect := []rules.Owner{
		{Kind: rules.OwnerRulewarden},
		{Kind: rules.OwnerTool, Name: "ufw"},
		{Kind: rules.OwnerTool, Name: "fail2ban"},
		{Kind: rules.OwnerUnowned},
		{Kind: rules.OwnerUnowned}, // a user rule about docker0 is NOT Docker's
		{Kind: rules.OwnerUnowned}, // jump to an unowned user chain
	}
	for i, w := range expect {
		if in[i].Owner != w {
			t.Errorf("INPUT rule %d owner %v, want %v", i+1, in[i].Owner, w)
		}
	}
	if o := f.Chain("MYCHAIN").Owner; o.Kind != rules.OwnerUnowned {
		t.Errorf("MYCHAIN owner %v", o)
	}
	if o := f.Chain("RW-INPUT").Rules[0].Owner; o.Kind != rules.OwnerRulewarden {
		t.Errorf("RW-INPUT rule owner %v", o)
	}
	if o := f.Chain("WEIRD").Owner; o.Name != "custom" {
		t.Errorf("WEIRD owner %v", o)
	}
	du := f.Chain("DOCKER-USER").Rules
	if du[0].Owner.Kind != rules.OwnerRulewarden {
		t.Errorf("hook in DOCKER-USER owner %v, want rulewarden", du[0].Owner)
	}
	if du[1].Owner.Name != "docker" {
		t.Errorf("DOCKER-USER RETURN owner %v, want docker", du[1].Owner)
	}
	if o := f.Chain("FORWARD").Rules[0].Owner; o.Name != "docker" {
		t.Errorf("FORWARD -j DOCKER-USER owner %v", o)
	}
	// nat: a VPN masquerade is unowned; the Docker bridge masquerade pattern is Docker's even
	// without DOCKER chains (the pattern itself is the evidence).
	post := rs.Table("nat").Chain("POSTROUTING").Rules
	if post[0].Owner.Kind != rules.OwnerUnowned {
		t.Errorf("VPN masquerade owner %v", post[0].Owner)
	}
	if post[1].Owner.Name != "docker" {
		t.Errorf("docker masquerade owner %v", post[1].Owner)
	}
}

func TestParseNftTables(t *testing.T) {
	out := "table ip nat\ntable ip filter\ntable ip6 filter\ntable ip raw\ntable inet vpnclient\ntable inet firewalld\ntable ip docker-bridges\ntable bridge filter\ngarbage\n"
	got := ParseNftTables(out)
	if len(got) != 3 {
		t.Fatalf("got %v", got)
	}
	if got[0].Name != "vpnclient" || got[0].Owner != "vpnclient" || got[0].Family != "inet" {
		t.Errorf("got[0] = %+v", got[0])
	}
	if got[1].Owner != "firewalld" || got[2].Owner != "docker" {
		t.Errorf("owners = %+v", got)
	}
}

func TestIsDockerBridge(t *testing.T) {
	for in, want := range map[string]bool{"docker0": true, "br-1a2b3c4d5e6f": true, "br-lan": false, "eth0": false} {
		if IsDockerBridge(in) != want {
			t.Errorf("IsDockerBridge(%q) != %v", in, want)
		}
	}
}

func TestConflictsUfw(t *testing.T) {
	rs := mustParse(t, "*filter\n:INPUT ACCEPT [0:0]\n:ufw-before-input - [0:0]\n:ufw6-x - [0:0]\nCOMMIT\n")
	if got := Conflicts(rs, nil); len(got) != 1 || got[0] != "ufw" {
		t.Fatalf("got %v, want [ufw]", got)
	}
}

func TestConflictsFirewalldNativeTable(t *testing.T) {
	rs := mustParse(t, "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n")
	got := Conflicts(rs, []NativeTable{{Family: "inet", Name: "firewalld", Owner: "firewalld"}})
	if len(got) != 1 || got[0] != "firewalld" {
		t.Fatalf("got %v, want [firewalld]", got)
	}
	// Same name in another family is not firewalld's table.
	if got := Conflicts(rs, []NativeTable{{Family: "ip", Name: "firewalld"}}); len(got) != 0 {
		t.Fatalf("got %v, want none", got)
	}
}

func TestConflictsFirewalldFixedChains(t *testing.T) {
	rs := mustParse(t, "*filter\n:INPUT ACCEPT [0:0]\n:INPUT_direct - [0:0]\nCOMMIT\n")
	if got := Conflicts(rs, nil); len(got) != 1 || got[0] != "firewalld" {
		t.Fatalf("got %v, want [firewalld]", got)
	}
	// Chains in a non-filter table count too.
	rs = mustParse(t, "*nat\n:PREROUTING ACCEPT [0:0]\n:PREROUTING_ZONES - [0:0]\nCOMMIT\n")
	if got := Conflicts(rs, nil); len(got) != 1 || got[0] != "firewalld" {
		t.Fatalf("nat: got %v, want [firewalld]", got)
	}
}

func TestConflictsIgnoresUserChains(t *testing.T) {
	rs := mustParse(t, "*filter\n:INPUT ACCEPT [0:0]\n:IN_SSH - [0:0]\n:FWD_lab - [0:0]\nCOMMIT\n")
	if got := Conflicts(rs, nil); len(got) != 0 {
		t.Fatalf("got %v, want none", got)
	}
}

func TestConflictsBoth(t *testing.T) {
	rs := mustParse(t, "*filter\n:INPUT ACCEPT [0:0]\n:ufw-x - [0:0]\n:FORWARD_ZONES - [0:0]\nCOMMIT\n")
	got := Conflicts(rs, nil)
	if len(got) != 2 || got[0] != "firewalld" || got[1] != "ufw" {
		t.Fatalf("got %v, want [firewalld ufw]", got)
	}
}

func TestDockerBackend(t *testing.T) {
	ipt := mustParse(t, "*filter\n:INPUT ACCEPT [0:0]\n:DOCKER-USER - [0:0]\nCOMMIT\n")
	none := mustParse(t, "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n")
	nftDocker := []NativeTable{{Family: "ip", Name: "docker", Owner: "docker"}}
	if got := DockerBackend(ipt, nil); got != "iptables" {
		t.Errorf("iptables case: %q", got)
	}
	if got := DockerBackend(none, nftDocker); got != "nftables" {
		t.Errorf("nftables case: %q", got)
	}
	if got := DockerBackend(none, []NativeTable{{Family: "inet", Name: "vpnclient", Owner: "vpnclient"}}); got != "" {
		t.Errorf("none case: %q", got)
	}
}

func TestParseNftBaseChains(t *testing.T) {
	text := `table inet vpnclient {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		ip saddr 192.0.2.0/24 tcp dport 22 accept
	}
	chain helper {
	}
}
`
	got := ParseNftBaseChains(text)
	want := BaseChain{Name: "input", Type: "filter", Hook: "input", Priority: "filter", Policy: "drop"}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("got %+v, want [%+v]", got, want)
	}
	if !got[0].Drops() {
		t.Error("Drops() = false, want true")
	}
}

func TestParseNftBaseChainsVariants(t *testing.T) {
	text := `table inet t1 {
	chain pre {
		type filter hook prerouting priority -150; policy accept;
	}
	chain nopol {
		type filter hook input priority 0;
	}
	chain fwd {
		type filter hook forward priority filter; policy drop;
	}
	chain out {
		type filter hook output priority filter; policy drop;
		ip daddr 198.51.100.0/24 drop
	}
	chain regular {
		jump other
	}
	garbage line
}
`
	got := ParseNftBaseChains(text)
	if len(got) != 4 {
		t.Fatalf("got %d chains: %+v", len(got), got)
	}
	by := map[string]BaseChain{}
	for _, b := range got {
		by[b.Name] = b
	}
	if b := by["pre"]; b.Priority != "-150" || b.Hook != "prerouting" || b.Drops() {
		t.Errorf("pre: %+v", b)
	}
	if b := by["nopol"]; b.Policy != "" || b.Drops() {
		t.Errorf("nopol: %+v", b)
	}
	if b := by["fwd"]; !b.Drops() {
		t.Errorf("fwd: %+v", b)
	}
	if b := by["out"]; b.Drops() || b.Policy != "drop" {
		t.Errorf("out: %+v", b)
	}
	if ParseNftBaseChains("") != nil {
		t.Error("empty input should give nil")
	}
}

// A long line (a big set, say) must not hide the base chains after it.
func TestParseNftBaseChainsLongLine(t *testing.T) {
	elems := strings.Repeat("192.0.2.1, ", 20000) // ~220 KB on one line
	text := "table inet vpnclient {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n" +
		"\tset blocked {\n\t\ttype ipv4_addr\n\t\telements = { " + elems + "192.0.2.2 }\n\t}\n" +
		"\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n"
	got := ParseNftBaseChains(text)
	if len(got) != 2 || got[0].Name != "input" || got[1].Name != "forward" {
		t.Fatalf("got %+v, want input and forward", got)
	}
	// A line past the scanner's limit stops the parse; what came before is kept.
	huge := strings.Replace(text, elems, strings.Repeat("192.0.2.1, ", 500000), 1) // ~5.5 MB
	if got := ParseNftBaseChains(huge); len(got) != 1 || got[0].Name != "input" {
		t.Fatalf("got %+v, want input only", got)
	}
}
