package web

import (
	"errors"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

const moveDoc = `*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:RW-INPUT - [0:0]
:MYCHAIN - [0:0]
-A INPUT -j RW-INPUT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -p udp -m udp --dport 53 -j RETURN
-A INPUT -p tcp -m tcp --dport 8080 -g MYCHAIN
-A INPUT -m recent --name bad --rcheck --seconds 60 -j DROP
-A MYCHAIN -s 192.0.2.0/24 -j DROP
-A RW-INPUT -p tcp -m tcp --dport 443 -j ACCEPT
COMMIT
`

func TestMoveIntoManagedAppends(t *testing.T) {
	base := classifiedRS(t, moveDoc)
	var cs rules.ChangeSet
	if err := MoveIntoManaged(base, &cs, "filter", "INPUT", 1); err != nil {
		t.Fatal(err)
	}
	if got := chainLines(DraftChain(base, &cs, "filter", "RW-INPUT")); !strings.HasSuffix(got, "--dport 443 -j ACCEPT|-p tcp -m tcp --dport 22 -j ACCEPT") {
		t.Fatalf("RW-INPUT = %s", got)
	}
	if got := chainLines(DraftChain(base, &cs, "filter", "INPUT")); strings.Contains(got, "--dport 22") {
		t.Fatalf("INPUT still has the rule: %s", got)
	}
	if len(cs.Changes) != 2 {
		t.Fatalf("changes %v", TouchedKeys(cs))
	}
}

func TestMoveIntoManagedCreatesChainAndHook(t *testing.T) {
	base := classifiedRS(t, strings.NewReplacer(":RW-INPUT - [0:0]\n", "", "-A INPUT -j RW-INPUT\n", "", "-A RW-INPUT -p tcp -m tcp --dport 443 -j ACCEPT\n", "").Replace(moveDoc))
	var cs rules.ChangeSet
	// INPUT: 0 ssh, 1 RETURN, 2 goto, 3 recent.
	if err := MoveIntoManaged(base, &cs, "filter", "INPUT", 0); err != nil {
		t.Fatal(err)
	}
	if got := chainLines(DraftChain(base, &cs, "filter", "RW-INPUT")); got != "-p tcp -m tcp --dport 22 -j ACCEPT" {
		t.Fatalf("RW-INPUT = %s", got)
	}
	in := DraftChain(base, &cs, "filter", "INPUT")
	if got := chainLines(in); !strings.HasPrefix(got, "-j RW-INPUT|-p udp") || strings.Contains(got, "--dport 22 ") {
		t.Fatalf("INPUT = %s", got)
	}
}

func TestMoveIntoManagedDockerForward(t *testing.T) {
	base := classifiedRS(t, fixture)
	var cs rules.ChangeSet
	r := mustRule(t, "-s 192.0.2.0/24 -j DROP")
	if err := InsertRule(base, &cs, "filter", "FORWARD", -1, r); err != nil {
		t.Fatal(err)
	}
	n := len(DraftChain(base, &cs, "filter", "FORWARD").Rules)
	if err := MoveIntoManaged(base, &cs, "filter", "FORWARD", n-1); err != nil {
		t.Fatal(err)
	}
	if got := chainLines(DraftChain(base, &cs, "filter", "DOCKER-USER")); !strings.HasPrefix(got, "-j RW-FORWARD") {
		t.Fatalf("DOCKER-USER = %s", got)
	}
	if got := chainLines(DraftChain(base, &cs, "filter", "RW-FORWARD")); got != "-s 192.0.2.0/24 -j DROP" {
		t.Fatalf("RW-FORWARD = %s", got)
	}
	if strings.Contains(chainLines(DraftChain(base, &cs, "filter", "FORWARD")), "RW-FORWARD") || strings.Contains(chainLines(DraftChain(base, &cs, "filter", "FORWARD")), "192.0.2.0") {
		t.Fatalf("FORWARD = %s", chainLines(DraftChain(base, &cs, "filter", "FORWARD")))
	}
}

func TestMoveIntoManagedRefuses(t *testing.T) {
	doc := moveDoc + `*nat
:PREROUTING ACCEPT [0:0]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A DOCKER -i docker0 -j RETURN
COMMIT
`
	base := classifiedRS(t, doc)
	for _, tc := range []struct {
		name         string
		table, chain string
		idx          int
		want         error
	}{
		{"return", "filter", "INPUT", 2, ErrMoveReturn},
		{"goto", "filter", "INPUT", 3, ErrMoveGoto},
		{"hook", "filter", "INPUT", 0, ErrMoveNotUnowned},
		{"docker rule", "nat", "PREROUTING", 0, ErrMoveNotUnowned},
		{"user chain", "filter", "MYCHAIN", 0, ErrMoveNotBuiltin},
		{"rw chain", "filter", "RW-INPUT", 0, ErrMoveNotUnowned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cs rules.ChangeSet
			err := MoveIntoManaged(base, &cs, tc.table, tc.chain, tc.idx)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if len(cs.Changes) != 0 {
				t.Fatalf("draft changed: %v", TouchedKeys(cs))
			}
			if c := base.Lookup(tc.table, tc.chain); MovableIntoManaged(c, c.Rules[tc.idx]) == nil {
				t.Fatal("MovableIntoManaged allows it")
			}
		})
	}
	var cs rules.ChangeSet
	if err := MoveIntoManaged(base, &cs, "filter", "INPUT", 99); err == nil {
		t.Fatal("out-of-range index accepted")
	}
	if err := MoveIntoManaged(base, &cs, "security", "INPUT", 0); err == nil {
		t.Fatal("unknown table accepted")
	}
}

func TestMoveIntoManagedKeepsUnmodelled(t *testing.T) {
	base := classifiedRS(t, moveDoc)
	want := "-m recent --name bad --rcheck --seconds 60 -j DROP"
	var cs rules.ChangeSet
	if err := MoveIntoManaged(base, &cs, "filter", "INPUT", 4); err != nil {
		t.Fatal(err)
	}
	rw := DraftChain(base, &cs, "filter", "RW-INPUT")
	if got := rules.RenderRule(rw.Rules[len(rw.Rules)-1]); got != want {
		t.Fatalf("moved rule renders %q, want %q", got, want)
	}
}

func TestRuleMoveManagedRoute(t *testing.T) {
	h := newHarnessText(t, moveDoc)
	h.setup()
	body := h.post("/ruleset/filter/INPUT/rules/2/move-managed", url.Values{}, http.StatusOK)
	if !strings.Contains(body, "RW-INPUT") {
		t.Fatalf("no flash\n%s", excerpt(body))
	}
	d := h.get("/draft", http.StatusOK)
	if !strings.Contains(d, "RW-INPUT") || !strings.Contains(d, "--dport 22") {
		t.Fatalf("draft diff lacks the move\n%s", excerpt(d))
	}
	body = h.post("/ruleset/filter/INPUT/rules/2/move-managed", url.Values{}, http.StatusOK)
	if !strings.Contains(body, html.EscapeString(ErrMoveReturn.Error())) {
		t.Fatalf("no RETURN refusal\n%s", excerpt(body))
	}
}

func TestChainPageMoveMenu(t *testing.T) {
	h := newHarnessText(t, moveDoc+"")
	h.setup()
	body := h.get("/ruleset/filter/INPUT", http.StatusOK)
	if !strings.Contains(body, `action="/ruleset/filter/INPUT/rules/2/move-managed"`) {
		t.Fatalf("unowned rule has no menu item\n%s", excerpt(body))
	}
	if !strings.Contains(body, "rulewarden's rules are checked before the rest of INPUT, so this rule will now be evaluated earlier. Review the order before you apply.") {
		t.Fatalf("no warning copy\n%s", excerpt(body))
	}
	if strings.Contains(body, `rules/3/move-managed"`) || !strings.Contains(body, html.EscapeString(ErrMoveReturn.Error())) {
		t.Fatalf("RETURN rule should be disabled with its reason\n%s", excerpt(body))
	}
	if strings.Contains(body, `rules/1/move-managed"`) {
		t.Fatal("the hook rule has a move item")
	}
}

func TestChainPageMoveMenuToolOwned(t *testing.T) {
	h := newHarness(t)
	h.setup()
	body := h.get("/ruleset/filter/FORWARD", http.StatusOK)
	if strings.Contains(body, "move-managed") {
		t.Fatalf("tool-owned rules must have no move item\n%s", excerpt(body))
	}
}

// rulewarden has no chain in the security table: its chains have no page, so no Move
// control, and a Move request for one is refused like any unknown table (validTable is the
// one check for both, and for MoveIntoManaged).
func TestMoveSecurityTableRefused(t *testing.T) {
	h := newHarnessText(t, moveDoc+"*security\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -p tcp -m tcp --dport 8443 -j ACCEPT\nCOMMIT\n")
	h.setup()
	if body := h.get("/ruleset/security/INPUT", http.StatusNotFound); strings.Contains(body, "move-managed") {
		t.Fatalf("a security-table rule offers Move\n%s", excerpt(body))
	}
	h.post("/ruleset/security/INPUT/rules/1/move-managed", url.Values{}, http.StatusNotFound)
	if d := h.draftText(); d != "" {
		t.Fatalf("draft = %s, want none", d)
	}
	base := classifiedRS(t, moveDoc)
	var cs rules.ChangeSet
	if err := MoveIntoManaged(base, &cs, "security", "INPUT", 0); err == nil || validTable("security") {
		t.Fatalf("MoveIntoManaged(security) = %v", err)
	}
}
