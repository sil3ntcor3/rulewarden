package drift

import (
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/owners"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

const base = `*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE
-A DOCKER -i docker0 -j RETURN
COMMIT
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER - [0:0]
:DOCKER-USER - [0:0]
:RW-FORWARD - [0:0]
:RW-INPUT - [0:0]
:ufw-before-input - [0:0]
-A INPUT -j RW-INPUT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A FORWARD -j DOCKER-USER
-A FORWARD -o docker0 -j DOCKER
-A DOCKER-USER -j RW-FORWARD
-A DOCKER-USER -j RETURN
-A RW-FORWARD -s 203.0.113.0/24 -j DROP
-A RW-INPUT -s 198.51.100.7/32 -p tcp -m tcp --dport 443 -j ACCEPT
COMMIT
`

func parse(t *testing.T, text string) *rules.Ruleset {
	t.Helper()
	rs, err := rules.ParseLive(text)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	owners.Classifier{}.Classify(rs)
	return rs
}

func edit(t *testing.T, old, new string) string {
	t.Helper()
	if !strings.Contains(base, old) {
		t.Fatalf("fixture has no %q", old)
	}
	return strings.Replace(base, old, new, 1)
}

func scopes(items []Item) []string {
	var out []string
	for _, it := range items {
		s := it.Scope()
		if it.Owner != "" {
			s += "@" + it.Owner
		}
		out = append(out, s)
	}
	return out
}

func TestCompare(t *testing.T) {
	cases := []struct {
		name string
		live string
		want []string
	}{
		{"identical", base, nil},
		{"counters only", strings.Replace(base, ":INPUT DROP [0:0]", ":INPUT DROP [12:3456]", 1), nil},
		{"hand-made rule in INPUT",
			edit(t, "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n", "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 8080 -j ACCEPT\n"),
			[]string{"managed:filter/INPUT"}},
		{"rule added to RW-INPUT",
			edit(t, "-A RW-INPUT -s", "-A RW-INPUT -s 192.0.2.1/32 -j DROP\n-A RW-INPUT -s"),
			[]string{"managed:filter/RW-INPUT"}},
		{"policy changed", edit(t, ":INPUT DROP", ":INPUT ACCEPT"), []string{"managed:filter/INPUT"}},
		{"hand-made chain", edit(t, ":ufw-before-input - [0:0]\n", ":ufw-before-input - [0:0]\n:LOGDROP - [0:0]\n"),
			[]string{"managed:filter/LOGDROP"}},
		{"INPUT hook removed", edit(t, "-A INPUT -j RW-INPUT\n", ""), []string{"hook:filter/INPUT"}},
		{"FORWARD hook removed from DOCKER-USER", edit(t, "-A DOCKER-USER -j RW-FORWARD\n", ""), []string{"hook:filter/DOCKER-USER"}},
		{"tool jump inserted above the INPUT hook",
			edit(t, "-A INPUT -j RW-INPUT\n", "-A INPUT -j ufw-before-input\n-A INPUT -j RW-INPUT\n"),
			[]string{"hook:filter/INPUT", "tool:filter/INPUT@ufw"}},
		{"docker inserts into DOCKER-USER above the hook",
			edit(t, "-A DOCKER-USER -j RW-FORWARD\n", "-A DOCKER-USER -i docker0 -j RETURN\n-A DOCKER-USER -j RW-FORWARD\n"),
			[]string{"hook:filter/DOCKER-USER", "tool:filter/DOCKER-USER@docker"}},
		{"docker adds DNAT",
			edit(t, "-A DOCKER -i docker0 -j RETURN\n", "-A DOCKER -i docker0 -j RETURN\n-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80\n"),
			[]string{"tool:nat/DOCKER@docker"}},
		{"docker adds a network (MASQUERADE in a built-in chain)",
			edit(t, "-A POSTROUTING -s 172.17.0.0/16", "-A POSTROUTING -s 172.18.0.0/16 ! -o br-1a2b3c4d5e6f -j MASQUERADE\n-A POSTROUTING -s 172.17.0.0/16"),
			[]string{"tool:nat/POSTROUTING@docker"}},
		{"docker creates a chain",
			edit(t, ":DOCKER-USER - [0:0]\n", ":DOCKER-USER - [0:0]\n:DOCKER-ISOLATION-STAGE-1 - [0:0]\n"),
			[]string{"tool:filter/DOCKER-ISOLATION-STAGE-1@docker"}},
		{"rulewarden chain deleted by hand",
			edit(t, ":RW-FORWARD - [0:0]\n", "") + "",
			nil}, // replaced below: deleting the chain needs its rules and hook gone too
	}
	cases[len(cases)-1].live = strings.NewReplacer(":RW-FORWARD - [0:0]\n", "", "-A DOCKER-USER -j RW-FORWARD\n", "",
		"-A RW-FORWARD -s 203.0.113.0/24 -j DROP\n", "").Replace(base)
	cases[len(cases)-1].want = []string{"hook:filter/DOCKER-USER", "managed:filter/RW-FORWARD"}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := scopes(Compare(parse(t, base), parse(t, tc.live)))
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestItemTextAndFingerprint(t *testing.T) {
	live := edit(t, ":INPUT DROP", ":INPUT ACCEPT")
	live = strings.Replace(live, "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n", "-A INPUT -p tcp -m tcp --dport 2222 -j ACCEPT\n", 1)
	items := Compare(parse(t, base), parse(t, live))
	if len(items) != 1 {
		t.Fatalf("items = %v", scopes(items))
	}
	text := items[0].Text()
	for _, want := range []string{"# filter/INPUT policy DROP → ACCEPT", "- -p tcp -m tcp --dport 22 -j ACCEPT", "+ -p tcp -m tcp --dport 2222 -j ACCEPT"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	if Fingerprint(items) != Fingerprint(Compare(parse(t, base), parse(t, live))) {
		t.Error("fingerprint is not stable")
	}
	if Fingerprint(items) == Fingerprint(nil) {
		t.Error("fingerprint ignores the items")
	}
}

func TestTextMarksCreatedDeletedAndMoved(t *testing.T) {
	created := edit(t, ":ufw-before-input - [0:0]\n", ":ufw-before-input - [0:0]\n:LOGDROP - [0:0]\n")
	it := Compare(parse(t, base), parse(t, created))[0]
	if !strings.Contains(it.Text(), "(chain created)") {
		t.Errorf("created: %s", it.Text())
	}
	it = Compare(parse(t, created), parse(t, base))[0]
	if !strings.Contains(it.Text(), "(chain deleted)") {
		t.Errorf("deleted: %s", it.Text())
	}
	moved := edit(t, "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n",
		"-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n")
	items := Compare(parse(t, base), parse(t, moved))
	if len(items) != 1 || items[0].Class != ClassManaged || !strings.Contains(items[0].Text(), "~ ") {
		t.Errorf("moved: %v %q", scopes(items), items[0].Text())
	}
}

func TestActionable(t *testing.T) {
	live := edit(t, "-A INPUT -j RW-INPUT\n", "-A INPUT -j ufw-before-input\n-A INPUT -j RW-INPUT\n")
	all := Compare(parse(t, base), parse(t, live))
	act := Actionable(all)
	if len(all) != 2 || len(act) != 1 || act[0].Class != ClassHook {
		t.Fatalf("all %v, actionable %v", scopes(all), scopes(act))
	}
}

func TestCompareNilRulesets(t *testing.T) {
	if got := Compare(nil, nil); got != nil {
		t.Fatalf("got %v", got)
	}
	if got := Compare(&rules.Ruleset{}, parse(t, base)); len(got) == 0 {
		t.Fatal("everything new should be drift")
	}
}

func TestCompareForwardFallbackIsNotDrift(t *testing.T) {
	// Boot fallback (ADR-0004): Docker has not created DOCKER-USER, so the FORWARD hook sits
	// first in FORWARD. That matches the confirmed hook in DOCKER-USER.
	live := strings.NewReplacer(
		":DOCKER-USER - [0:0]\n", "",
		"-A FORWARD -j DOCKER-USER\n", "-A FORWARD -j RW-FORWARD\n",
		"-A DOCKER-USER -j RW-FORWARD\n", "",
		"-A DOCKER-USER -j RETURN\n", "",
	).Replace(base)
	items := Compare(parse(t, base), parse(t, live))
	for _, it := range items {
		if it.Class != ClassTool {
			t.Errorf("unexpected %s:\n%s", it.Scope(), it.Text())
		}
	}
	if len(items) == 0 {
		t.Error("Docker's chain going away is still tool drift")
	}
	// The hook anywhere but first in FORWARD is still hook drift.
	lower := strings.Replace(live, "-A FORWARD -j RW-FORWARD\n", "-A FORWARD -i eth0 -j ACCEPT\n-A FORWARD -j RW-FORWARD\n", 1)
	if got := scopes(Actionable(Compare(parse(t, base), parse(t, lower)))); len(got) == 0 {
		t.Error("hook below a rule in FORWARD: expected drift")
	}
}
