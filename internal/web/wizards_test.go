package web

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/owners"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

func lines(res wizardResult) []string {
	var out []string
	for _, r := range res.Rules {
		out = append(out, r.Line)
	}
	return out
}

func wantLines(t *testing.T, res wizardResult, want ...string) {
	t.Helper()
	if len(res.Errs) > 0 {
		t.Fatalf("errors %+v", res.Errs)
	}
	got := lines(res)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("rules\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

var testEnv = wizardEnv{Client: netip.MustParseAddr("192.0.2.50"), SSHPorts: []uint16{22}, UIPort: 9473}

func TestAllowWizard(t *testing.T) {
	res := allowWizard(wizardInput{Service: "ssh", From: "addr", Addr: "198.51.100.0/24", Comment: "ssh from admin lan"}, testEnv)
	wantLines(t, res, `-A RW-INPUT -s 198.51.100.0/24 -p tcp -m tcp --dport 22 -m comment --comment "ssh from admin lan" -j ACCEPT`)
	if len(res.Warnings) != 0 {
		t.Fatalf("warnings %v", res.Warnings)
	}

	res = allowWizard(wizardInput{Service: "dns", From: "any", Iface: "eth0", Established: true}, testEnv)
	wantLines(t, res,
		"-A RW-INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A RW-INPUT -i eth0 -p tcp -m tcp --dport 53 -j ACCEPT",
		"-A RW-INPUT -i eth0 -p udp -m udp --dport 53 -j ACCEPT")
	if !res.Rules[0].Top || res.Rules[1].Top {
		t.Fatal("ESTABLISHED goes on top, allows at the end")
	}

	res = allowWizard(wizardInput{Service: "custom", Proto: "both", Ports: "9000:9500,9473", From: "addr", Addr: "192.0.2.10-192.0.2.20"}, testEnv)
	wantLines(t, res,
		"-A RW-INPUT -p tcp -m iprange --src-range 192.0.2.10-192.0.2.20 -m multiport --dports 9000:9500,9473 -j ACCEPT",
		"-A RW-INPUT -p udp -m iprange --src-range 192.0.2.10-192.0.2.20 -m multiport --dports 9000:9500,9473 -j ACCEPT")

	res = allowWizard(wizardInput{Service: "custom", Proto: "tcp", Ports: "20:30", From: "any"}, testEnv)
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "management port") {
		t.Fatalf("warnings %v", res.Warnings)
	}

	for name, in := range map[string]wizardInput{
		"no service":  {From: "any"},
		"bad proto":   {Service: "custom", Proto: "icmp", Ports: "1", From: "any"},
		"no ports":    {Service: "custom", Proto: "tcp", From: "any"},
		"bad ports":   {Service: "custom", Proto: "tcp", Ports: "99999x", From: "any"},
		"no address":  {Service: "ssh", From: "addr"},
		"bad address": {Service: "ssh", From: "addr", Addr: "example.com"},
		"bad comment": {Service: "ssh", From: "any", Comment: `"; rm -rf`},
		"bad iface":   {Service: "ssh", From: "any", Iface: "a very long interface name"},
	} {
		if res := allowWizard(in, testEnv); len(res.Errs) == 0 {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestBlockWizard(t *testing.T) {
	res := blockWizard(wizardInput{Addr: "203.0.113.0/24", Direction: "both", Action: "REJECT", Comment: "block scanner", Temporary: true}, testEnv)
	wantLines(t, res,
		`-A RW-INPUT -s 203.0.113.0/24 -m comment --comment "block scanner (temporary)" -j REJECT --reject-with icmp-port-unreachable`,
		`-A RW-OUTPUT -d 203.0.113.0/24 -m comment --comment "block scanner (temporary)" -j REJECT --reject-with icmp-port-unreachable`)
	if !res.Rules[0].Top || !res.Rules[1].Top {
		t.Fatal("blocks go on top")
	}
	wantLines(t, blockWizard(wizardInput{Addr: "203.0.113.5-203.0.113.9", Direction: "forward", Action: "DROP"}, testEnv),
		"-A RW-FORWARD -m iprange --src-range 203.0.113.5-203.0.113.9 -j DROP")

	// The user's own address is refused unless acknowledged.
	for _, a := range []string{"192.0.2.50", "192.0.2.0/24", "192.0.2.1-192.0.2.99"} {
		res := blockWizard(wizardInput{Addr: a, Direction: "in", Action: "DROP"}, testEnv)
		if len(res.Errs) != 1 || res.Errs[0].Field != "ack_self" {
			t.Fatalf("%s: %+v", a, res.Errs)
		}
		res = blockWizard(wizardInput{Addr: a, Direction: "in", Action: "DROP", AckSelf: true}, testEnv)
		if len(res.Errs) != 0 || len(res.Warnings) != 1 {
			t.Fatalf("%s acknowledged: %+v", a, res)
		}
	}
	for name, in := range map[string]wizardInput{
		"bad address":   {Addr: "203.0.113.0/33", Direction: "in", Action: "DROP"},
		"reversed":      {Addr: "203.0.113.9-203.0.113.1", Direction: "in", Action: "DROP"},
		"ipv6":          {Addr: "2001:db8::1", Direction: "in", Action: "DROP"},
		"bad direction": {Addr: "203.0.113.1", Direction: "up", Action: "DROP"},
		"bad action":    {Addr: "203.0.113.1", Direction: "in", Action: "ACCEPT"},
	} {
		if res := blockWizard(in, testEnv); len(res.Errs) == 0 {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestPortForwardWizard(t *testing.T) {
	view := classifiedRS(t, fixture)
	env := testEnv
	env.View = view
	res := portForwardWizard(wizardInput{Proto: "tcp", ExtPort: "8443", Iface: "eth0", From: "any", DestIP: "192.0.2.20", DestPort: "443", Established: true}, env)
	wantLines(t, res,
		"-A RW-PREROUTING -i eth0 -p tcp -m tcp --dport 8443 -j DNAT --to-destination 192.0.2.20:443",
		"-A RW-FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A RW-FORWARD -d 192.0.2.20/32 -p tcp -m tcp --dport 443 -m conntrack --ctstate NEW -j ACCEPT")
	if len(res.Warnings) != 0 {
		t.Fatalf("warnings %v", res.Warnings)
	}
	// Docker publishes 8080/tcp in the fixture.
	res = portForwardWizard(wizardInput{Proto: "tcp", ExtPort: "8080", From: "addr", Addr: "198.51.100.0/24", DestIP: "192.0.2.20"}, env)
	wantLines(t, res,
		"-A RW-PREROUTING -s 198.51.100.0/24 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 192.0.2.20:8080",
		"-A RW-FORWARD -s 198.51.100.0/24 -d 192.0.2.20/32 -p tcp -m tcp --dport 8080 -m conntrack --ctstate NEW -j ACCEPT")
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "Docker publishes 8080/tcp") {
		t.Fatalf("warnings %v", res.Warnings)
	}
	for name, in := range map[string]wizardInput{
		"proto":     {Proto: "icmp", ExtPort: "1", From: "any", DestIP: "192.0.2.20"},
		"ext port":  {Proto: "tcp", ExtPort: "0", From: "any", DestIP: "192.0.2.20"},
		"dest":      {Proto: "tcp", ExtPort: "1", From: "any", DestIP: "example.com"},
		"dest port": {Proto: "tcp", ExtPort: "1", From: "any", DestIP: "192.0.2.20", DestPort: "70000"},
		"source":    {Proto: "tcp", ExtPort: "1", From: "addr", DestIP: "192.0.2.20"},
	} {
		if res := portForwardWizard(in, env); len(res.Errs) == 0 {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestMasqueradeWizard(t *testing.T) {
	old := readIPForward
	t.Cleanup(func() { readIPForward = old })
	readIPForward = func() string { return "0" }
	res := masqueradeWizard(wizardInput{Subnet: "198.51.100.0/24", OutIface: "eth1", Forward: true}, testEnv)
	wantLines(t, res,
		"-A RW-POSTROUTING -s 198.51.100.0/24 -o eth1 -j MASQUERADE",
		"-A RW-FORWARD -s 198.51.100.0/24 -o eth1 -j ACCEPT",
		"-A RW-FORWARD -d 198.51.100.0/24 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "ip_forward is 0") {
		t.Fatalf("warnings %v", res.Warnings)
	}
	readIPForward = func() string { return "1" }
	if res := masqueradeWizard(wizardInput{Subnet: "198.51.100.0/24", OutIface: "eth1"}, testEnv); len(res.Rules) != 1 || len(res.Info) != 1 {
		t.Fatalf("no forward rules: %+v", res)
	}
	readIPForward = func() string { return "" }
	if res := masqueradeWizard(wizardInput{Subnet: "198.51.100.0/24", OutIface: "eth1"}, testEnv); !strings.Contains(res.Info[0], "can't read") {
		t.Fatalf("unknown: %+v", res.Info)
	}
	for _, in := range []wizardInput{{Subnet: "198.51.100.7", OutIface: "eth1"}, {Subnet: "198.51.100.0/24"}} {
		if res := masqueradeWizard(in, testEnv); len(res.Errs) == 0 {
			t.Errorf("%+v: no error", in)
		}
	}
}

func TestApplyWizardCreatesChainsAndHooks(t *testing.T) {
	base := classifiedRS(t, fixture)
	env := testEnv
	env.View = base
	res := portForwardWizard(wizardInput{Proto: "tcp", ExtPort: "8443", From: "any", DestIP: "192.0.2.20", Established: true}, env)
	var cs rules.ChangeSet
	notes, err := applyWizard(base, &cs, res)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"create chain nat/RW-PREROUTING", "add the hook -A PREROUTING -j RW-PREROUTING at the top of nat/PREROUTING",
		"create chain filter/RW-FORWARD", "add the hook -A DOCKER-USER -j RW-FORWARD at the top of filter/DOCKER-USER",
	}
	if strings.Join(notes, "|") != strings.Join(want, "|") {
		t.Fatalf("notes %q", notes)
	}
	d, issues := rules.ApplyChangeSet(base, cs)
	if len(issues) > 0 {
		t.Fatalf("issues %v", issues)
	}
	text := rules.Render(d)
	for _, s := range []string{
		":RW-PREROUTING -", "-A PREROUTING -j RW-PREROUTING\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER",
		"-A DOCKER-USER -j RW-FORWARD\n-A DOCKER-USER -j RETURN",
		"-A RW-FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A RW-FORWARD -d 192.0.2.20/32",
	} {
		if !strings.Contains(text, s) {
			t.Errorf("draft lacks %q", s)
		}
	}
	if strings.Contains(text, "-A FORWARD -j RW-FORWARD") {
		t.Error("on a Docker host the FORWARD hook belongs in DOCKER-USER")
	}

	// A second run reuses the chains and hooks; blocks go above earlier rules.
	block := blockWizard(wizardInput{Addr: "203.0.113.0/24", Direction: "forward", Action: "DROP"}, env)
	notes, err = applyWizard(base, &cs, block)
	if err != nil || len(notes) != 0 {
		t.Fatalf("notes %v, %v", notes, err)
	}
	if c := DraftChain(base, &cs, "filter", "RW-FORWARD"); len(c.Rules) != 3 || !strings.Contains(rules.RenderRule(c.Rules[0]), "203.0.113.0/24") {
		t.Fatalf("RW-FORWARD %v", rulesText(c))
	}

	// Without Docker the FORWARD hook goes into FORWARD; existing RW-INPUT and its hook are reused.
	plain := classifiedRS(t, "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:RW-INPUT - [0:0]\n-A INPUT -j RW-INPUT\nCOMMIT\n")
	var cs2 rules.ChangeSet
	notes, err = applyWizard(plain, &cs2, blockWizard(wizardInput{Addr: "203.0.113.1", Direction: "forward", Action: "DROP"}, env))
	if err != nil || len(notes) != 2 || !strings.Contains(notes[1], "-A FORWARD -j RW-FORWARD") {
		t.Fatalf("notes %v, %v", notes, err)
	}
	notes, err = applyWizard(plain, &cs2, allowWizard(wizardInput{Service: "https", From: "any"}, env))
	if err != nil || len(notes) != 0 {
		t.Fatalf("RW-INPUT reuse: %v, %v", notes, err)
	}
	withEst := classifiedRS(t, "*filter\n:INPUT DROP [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -p tcp -m conntrack --ctstate ESTABLISHED -j ACCEPT\n-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\nCOMMIT\n")
	if needsEstablished(withEst) {
		t.Fatal("INPUT already accepts established traffic")
	}
	if !needsEstablished(plain) || needsEstablished(base) || !needsForwardEstablished(plain) {
		t.Fatal("needsEstablished")
	}
}

func TestWizardPages(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	if body := h.get("/wizards", http.StatusOK); !strings.Contains(body, "Port forward (DNAT)") {
		t.Fatalf("index\n%s", excerpt(body))
	}
	for _, n := range []string{"allow-port", "block", "port-forward", "masquerade"} {
		h.get("/wizards/"+n, http.StatusOK)
	}
	h.get("/wizards/nope", http.StatusNotFound)

	// Errors are shown next to the field.
	body := h.post("/wizards/allow-port", url.Values{"service": {"custom"}, "proto": {"tcp"}, "from": {"any"}}, http.StatusUnprocessableEntity)
	if !strings.Contains(body, "Enter a port") {
		t.Fatalf("errors\n%s", excerpt(body))
	}

	// Preview changes nothing.
	form := url.Values{"service": {"https"}, "from": {"addr"}, "addr": {"198.51.100.0/24"}, "comment": {"web"}}
	body = h.post("/wizards/allow-port", form, http.StatusOK)
	if !strings.Contains(body, `-A RW-INPUT -s 198.51.100.0/24 -p tcp -m tcp --dport 443 -m comment --comment web -j ACCEPT`) || !strings.Contains(body, "Add to draft") {
		t.Fatalf("preview\n%s", excerpt(body))
	}
	if _, err := h.st.GetDraft(ctx, 1); err == nil {
		t.Fatal("preview touched the draft")
	}

	form.Set("do", "add")
	if body := h.post("/wizards/allow-port", form, http.StatusOK); !strings.Contains(body, "Allow a port or service: 1 rule added to your draft") {
		t.Fatalf("add\n%s", excerpt(body))
	}
	d, err := h.st.GetDraft(ctx, 1)
	if err != nil || len(d.ChangeSet.Changes) != 1 {
		t.Fatalf("draft %+v %v", d.ChangeSet, err)
	}

	// Block yourself: refused until acknowledged; "edit" goes to the chain.
	bf := url.Values{"addr": {"127.0.0.1"}, "direction": {"in"}, "action": {"DROP"}, "do": {"edit"}}
	if body := h.post("/wizards/block", bf, http.StatusUnprocessableEntity); !strings.Contains(body, "I understand this blocks my current connection") {
		t.Fatalf("self block\n%s", excerpt(body))
	}
	bf.Set("ack_self", "1")
	if body := h.post("/wizards/block", bf, http.StatusOK); !strings.Contains(body, "filter RW-INPUT") && !strings.Contains(body, "RW-INPUT") {
		t.Fatalf("edit\n%s", excerpt(body))
	}
	d, _ = h.st.GetDraft(ctx, 1)
	if c := DraftChain(classifiedRS(t, fixture), &d.ChangeSet, "filter", "RW-INPUT"); len(c.Rules) != 3 || !strings.Contains(rules.RenderRule(c.Rules[0]), "127.0.0.1") {
		t.Fatalf("RW-INPUT %v", rulesText(c))
	}

	// Masquerade preview lists the new chains and the DOCKER-USER hook.
	body = h.post("/wizards/masquerade", url.Values{"subnet": {"198.51.100.0/24"}, "out_iface": {"eth1"}, "forward": {"1"}}, http.StatusOK)
	if !strings.Contains(body, "create chain nat/RW-POSTROUTING") || !strings.Contains(body, "-A DOCKER-USER -j RW-FORWARD") {
		t.Fatalf("masquerade preview\n%s", excerpt(body))
	}
}

func classifiedRS(t *testing.T, text string) *rules.Ruleset {
	t.Helper()
	rs, err := rules.ParseLive(text)
	if err != nil {
		t.Fatal(err)
	}
	owners.Classifier{}.Classify(rs)
	return rs
}
