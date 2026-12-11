package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// fixtureWithIsolation is the fixture plus an unreferenced Docker-owned chain in filter, after
// DOCKER-USER: the kind of chain an admin may remove once Docker is unlocked.
var fixtureWithIsolation = strings.Replace(strings.Replace(fixture,
	":DOCKER-USER - [0:0]\n", ":DOCKER-USER - [0:0]\n:DOCKER-ISOLATION-STAGE-2 - [0:0]\n", 1),
	"-A DOCKER-USER -j RETURN\n", "-A DOCKER-USER -j RETURN\n-A DOCKER-ISOLATION-STAGE-2 -j RETURN\n", 1)

var reChainDecl = regexp.MustCompile(`(?m)^\*(\w+)$|^:(\S+) `)

// chainOrder lists "table/chain" in the order the ruleset text declares them.
func chainOrder(text string) []string {
	var out []string
	table := ""
	for _, m := range reChainDecl.FindAllStringSubmatch(text, -1) {
		if m[1] != "" {
			table = m[1]
			continue
		}
		out = append(out, table+"/"+m[2])
	}
	return out
}

// One apply deletes several chains, in two tables, one of them tool-owned. Phase 1 leaves every
// deleted chain flushed where it was; confirm removes all of them; nothing is left as drift.
func TestDeleteSeveralChainsInOneApply(t *testing.T) {
	if !strings.Contains(fixtureWithIsolation, ":DOCKER-ISOLATION-STAGE-2 - [0:0]\n") ||
		!strings.Contains(fixtureWithIsolation, "-A DOCKER-ISOLATION-STAGE-2 -j RETURN\n") {
		t.Fatal("fixtureWithIsolation lacks the Docker chain")
	}
	h := newHarnessText(t, fixtureWithIsolation)
	h.setup()
	ctx := context.Background()

	// Three rulewarden chains: two in filter, one in nat.
	for _, c := range []struct{ table, chain string }{{"filter", "RW-WEB"}, {"filter", "RW-API"}, {"nat", "RW-NAT"}} {
		h.post("/ruleset/"+c.table+"/chains", url.Values{"name": {c.chain}}, http.StatusOK)
	}
	h.post("/ruleset/filter/RW-WEB/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}}, http.StatusOK)
	h.post("/ruleset/filter/RW-API/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"8443"}, "target": {"ACCEPT"}}, http.StatusOK)
	h.applyConfirm("add chains")
	before := chainOrder(h.live())
	for _, k := range []string{"filter/RW-WEB", "filter/RW-API", "nat/RW-NAT", "filter/DOCKER-ISOLATION-STAGE-2"} {
		if !slices.Contains(before, k) {
			t.Fatalf("live lacks %s: %v", k, before)
		}
	}

	// The Docker chain is locked until an admin unlocks the owner (with a fresh step-up).
	h.post("/ruleset/filter/DOCKER-ISOLATION-STAGE-2/delete", url.Values{}, http.StatusOK)
	if d, err := h.st.GetDraft(ctx, 1); err == nil && len(d.ChangeSet.Changes) > 0 {
		t.Fatalf("locked Docker chain reached the draft: %+v", d.ChangeSet.Changes)
	}
	h.post("/admin/reauth", url.Values{"password": {pw}, "next": {"/admin/settings"}}, http.StatusOK)
	h.post("/admin/settings/protection", url.Values{"owner": {"docker"}, "unlock": {"1"}}, http.StatusOK)

	// Delete in an order unlike the live one, so phase 1 must put each chain back in its place.
	for _, k := range []string{"filter/DOCKER-ISOLATION-STAGE-2", "nat/RW-NAT", "filter/RW-API", "filter/RW-WEB"} {
		h.post("/ruleset/"+k+"/delete", url.Values{}, http.StatusOK)
	}
	d, err := h.st.GetDraft(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	var deleted []string
	for _, ch := range d.ChangeSet.Changes {
		if ch.Op != rules.OpDelete {
			t.Fatalf("unexpected change %+v", ch)
		}
		deleted = append(deleted, ch.Table+"/"+ch.Chain)
	}
	slices.Sort(deleted)
	if want := []string{"filter/DOCKER-ISOLATION-STAGE-2", "filter/RW-API", "filter/RW-WEB", "nat/RW-NAT"}; !slices.Equal(deleted, want) {
		t.Fatalf("draft deletes %v, want %v", deleted, want)
	}

	// The tool-owned delete needs the owner acknowledgement.
	if body := h.get("/draft", http.StatusOK); !strings.Contains(body, "ack_docker") {
		t.Fatalf("expected a docker acknowledgement\n%s", excerpt(body))
	}
	h.post("/draft/apply", url.Values{"comment": {"drop chains"}, "timer": {"60"}}, http.StatusUnprocessableEntity)
	if h.pending() {
		t.Fatal("apply without the docker acknowledgement reached the executor")
	}
	h.post("/draft/apply", url.Values{"comment": {"drop chains"}, "timer": {"60"}, "ack_docker": {"1"}}, http.StatusOK)
	if !h.pending() {
		t.Fatal("acknowledged apply should be pending")
	}

	// Phase 1: every deleted chain is still there, empty, and in its old place.
	live := h.live()
	if got := chainOrder(live); !slices.Equal(got, before) {
		t.Fatalf("phase 1 chain order\n got %v\nwant %v", got, before)
	}
	for _, c := range []string{"RW-WEB", "RW-API", "RW-NAT", "DOCKER-ISOLATION-STAGE-2"} {
		if strings.Contains(live, "-A "+c+" ") {
			t.Fatalf("phase 1 left rules in %s:\n%s", c, live)
		}
	}

	h.exec.mu.Lock()
	id := h.exec.pending.ApplyID
	h.exec.mu.Unlock()
	h.post("/apply/confirm", url.Values{"apply_id": {id}}, http.StatusOK)

	// Phase 2 removed all four; every other chain is where it was.
	live = h.live()
	for _, c := range []string{"RW-WEB", "RW-API", "RW-NAT", "DOCKER-ISOLATION-STAGE-2"} {
		if strings.Contains(live, c) {
			t.Fatalf("%s survived the confirm:\n%s", c, live)
		}
	}
	var rest []string
	for _, k := range before {
		if !slices.Contains(deleted, k) {
			rest = append(rest, k)
		}
	}
	if got := chainOrder(live); !slices.Equal(got, rest) {
		t.Fatalf("chains after confirm\n got %v\nwant %v", got, rest)
	}

	v, err := h.st.LatestVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(v.ChangeSet.OwnerAcks, []string{"docker"}) || !slices.Equal(v.OwnersTouched, []string{"docker"}) {
		t.Fatalf("version acks %v, owners touched %v", v.ChangeSet.OwnerAcks, v.OwnersTouched)
	}
	for _, c := range []string{"RW-WEB", "RW-API", "RW-NAT", "DOCKER-ISOLATION-STAGE-2"} {
		if strings.Contains(v.SnapshotText, ":"+c+" ") {
			t.Fatalf("v%d snapshot holds the deleted chain %s:\n%s", v.ID, c, v.SnapshotText)
		}
	}
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("open drift after the confirmed deletes: %+v", evs)
	}
}

// keepFlushed puts each deleted chain back where base had it, whatever order the deletes come
// in and whatever chains the change set created.
func TestFakeKeepFlushedOrder(t *testing.T) {
	base, err := rules.Parse("*filter\n:INPUT ACCEPT [0:0]\n:A - [0:0]\n:B - [0:0]\n:C - [0:0]\n:D - [0:0]\n-A B -j RETURN\n-A C -j RETURN\nCOMMIT\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, order := range [][]string{{"B", "C"}, {"C", "B"}} {
		next, err := rules.Parse("*filter\n:INPUT ACCEPT [0:0]\n:NEW - [0:0]\n:A - [0:0]\n:D - [0:0]\nCOMMIT\n")
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range order {
			keepFlushed(base, next, "filter", c)
		}
		if got, want := chainOrder(rules.Render(next)), []string{"filter/INPUT", "filter/NEW", "filter/A", "filter/B", "filter/C", "filter/D"}; !slices.Equal(got, want) {
			t.Errorf("deletes %v: got %v, want %v", order, got, want)
		}
	}
}
