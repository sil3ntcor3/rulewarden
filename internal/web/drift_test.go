package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

const (
	handRule   = "-A INPUT -p tcp -m tcp --dport 8080 -j ACCEPT\n"
	dockerMasq = "-A POSTROUTING -s 192.0.2.0/24 ! -o br-1a2b3c4d5e6f -j MASQUERADE\n"
)

// mutate changes the fake kernel ruleset, as a hand-run iptables or a tool would.
func (h *harness) mutate(f func(string) string) {
	h.exec.mu.Lock()
	defer h.exec.mu.Unlock()
	h.exec.text = f(h.exec.text)
}

func (h *harness) live() string {
	h.exec.mu.Lock()
	defer h.exec.mu.Unlock()
	return h.exec.text
}

func (h *harness) openDrift() []store.DriftEvent {
	h.t.Helper()
	evs, err := h.st.ListDriftEvents(context.Background(), store.DriftFilter{OpenOnly: true})
	if err != nil {
		h.t.Fatal(err)
	}
	return evs
}

func addHandRule(s string) string {
	return strings.Replace(s, "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n", "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n"+handRule, 1)
}

func addDockerNetwork(s string) string {
	return strings.Replace(s, "-A POSTROUTING -s 198.51.100.0/24", strings.TrimSuffix(dockerMasq, "\n")+"\n-A POSTROUTING -s 198.51.100.0/24", 1)
}

var fpRE = regexp.MustCompile(`name="fp" value="([0-9a-f]+)"`)

func TestDriftDetectBlockAdopt(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()

	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("no drift expected, got %+v", evs)
	}
	if body := h.get("/drift", http.StatusOK); !strings.Contains(body, "match v1") {
		t.Fatalf("clean drift page\n%s", excerpt(body))
	}

	// Someone adds a rule by hand, and Docker creates a network.
	h.mutate(func(s string) string { return addDockerNetwork(addHandRule(s)) })
	h.srv.ScanDrift(ctx)
	evs := h.openDrift()
	if len(evs) != 1 || evs[0].Scope != "managed:filter/INPUT" || !strings.Contains(evs[0].DiffText, "+ -p tcp -m tcp --dport 8080 -j ACCEPT") {
		t.Fatalf("open drift = %+v", evs)
	}
	h.srv.ScanDrift(ctx) // a second scan records nothing new
	if n := len(h.openDrift()); n != 1 {
		t.Fatalf("rescan created duplicates: %d", n)
	}
	if body := h.get("/", http.StatusOK); !strings.Contains(body, "Rules changed outside rulewarden") {
		t.Fatalf("banner missing\n%s", excerpt(body))
	}
	body := h.get("/drift", http.StatusOK)
	for _, want := range []string{"Changed outside rulewarden", "--dport 8080", "Tool-owned changes (1)", "br-1a2b3c4d5e6f", "First seen"} {
		if !strings.Contains(body, want) {
			t.Fatalf("drift page lacks %q\n%s", want, excerpt(body))
		}
	}
	m := fpRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no fingerprint in the adopt form")
	}

	// A draft that leaves the drifted chain alone can't be applied: it would absorb the drift.
	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}}, http.StatusOK)
	if body := h.get("/draft", http.StatusOK); !strings.Contains(body, "Unresolved drift") || !strings.Contains(body, "filter/INPUT") {
		t.Fatalf("draft should warn about drift\n%s", excerpt(body))
	}
	h.post("/draft/apply", url.Values{"comment": {"https"}, "timer": {"60"}}, http.StatusUnprocessableEntity)
	if h.exec.pending != nil {
		t.Fatal("apply over unresolved drift reached the executor")
	}

	// Adopt: a stale fingerprint or no comment is refused.
	h.post("/drift/adopt", url.Values{"fp": {"stale"}, "comment": {"x"}}, http.StatusOK)
	h.post("/drift/adopt", url.Values{"fp": {m[1]}, "comment": {" "}}, http.StatusOK)
	if n := len(h.openDrift()); n != 1 {
		t.Fatal("refused adopt resolved the drift")
	}
	body = h.post("/drift/adopt", url.Values{"fp": {m[1]}, "comment": {"app port opened by bob"}}, http.StatusOK)
	if !strings.Contains(body, "drift-adopt") {
		t.Fatalf("expected the new version page\n%s", excerpt(body))
	}
	v, err := h.st.LatestVersion(ctx)
	if err != nil || v.Kind != store.KindDriftAdopt || v.Status != store.StatusConfirmed || !strings.Contains(v.SnapshotText, "--dport 8080") {
		t.Fatalf("adopted version = %+v, %v", v, err)
	}
	if n := len(h.openDrift()); n != 0 {
		t.Fatalf("%d drift events still open after adopt", n)
	}
	all, _ := h.st.ListDriftEvents(ctx, store.DriftFilter{})
	if all[0].Resolution != store.DriftAdopted || all[0].VersionID != v.ID {
		t.Fatalf("event = %+v", all[0])
	}
	h.srv.ScanDrift(ctx)
	if n := len(h.openDrift()); n != 0 {
		t.Fatal("adopted drift detected again")
	}

	// The draft can now be applied.
	if body := h.get("/draft", http.StatusOK); strings.Contains(body, "Unresolved drift") {
		t.Fatalf("drift warning should be gone\n%s", excerpt(body))
	}
	h.post("/draft/apply", url.Values{"comment": {"https"}, "timer": {"60"}}, http.StatusOK)
	if h.exec.pending == nil {
		t.Fatal("apply after adopting should be pending")
	}
	h.srv.ScanDrift(ctx) // skipped while pending
	if n := len(h.openDrift()); n != 0 {
		t.Fatal("drift recorded while an apply was pending")
	}
}

func TestDriftDiscardKeepsToolRules(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	h.mutate(func(s string) string { return addDockerNetwork(addHandRule(s)) })
	h.srv.ScanDrift(ctx)

	h.post("/drift/discard", url.Values{}, http.StatusOK)
	d, err := h.st.GetDraft(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if keys := TouchedKeys(d.ChangeSet); strings.Join(keys, ",") != "filter/INPUT" {
		t.Fatalf("discard draft touches %v; want only filter/INPUT", keys)
	}
	body := h.get("/draft", http.StatusOK)
	if !strings.Contains(body, "restores") || strings.Contains(body, "Unresolved drift") {
		t.Fatalf("discard draft page\n%s", excerpt(body))
	}
	h.post("/draft/apply", url.Values{"comment": {"discard"}, "timer": {"60"}}, http.StatusOK)
	h.exec.mu.Lock()
	pending := h.exec.pending
	h.exec.mu.Unlock()
	if pending == nil {
		t.Fatal("discard apply not pending")
	}
	h.post("/apply/confirm", url.Values{"apply_id": {pending.ApplyID}}, http.StatusOK)
	live := h.live()
	if strings.Contains(live, handRule) || !strings.Contains(live, dockerMasq) {
		t.Fatalf("discard should remove the hand-made rule and keep Docker's:\n%s", live)
	}
	h.srv.ScanDrift(ctx)
	all, _ := h.st.ListDriftEvents(ctx, store.DriftFilter{})
	if len(all) != 1 || all[0].Resolution != store.DriftDiscarded || all[0].VersionID == 0 {
		t.Fatalf("events = %+v", all)
	}
}

func TestDriftClearsWhenUndoneByHand(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	h.mutate(addHandRule)
	h.srv.ScanDrift(ctx)
	h.mutate(func(s string) string { return strings.Replace(s, handRule, "", 1) })
	h.srv.ScanDrift(ctx)
	all, _ := h.st.ListDriftEvents(ctx, store.DriftFilter{})
	if len(all) != 1 || all[0].Resolution != store.DriftCleared {
		t.Fatalf("events = %+v", all)
	}
	if body := h.get("/drift", http.StatusOK); !strings.Contains(body, "Recently resolved") || !strings.Contains(body, "cleared") {
		t.Fatalf("resolved list\n%s", excerpt(body))
	}
}

func TestDriftHookAndSettings(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	h.mutate(func(s string) string { return strings.Replace(s, "-A INPUT -j RW-INPUT\n", "", 1) })
	h.srv.ScanDrift(ctx)
	evs := h.openDrift()
	if len(evs) != 1 || evs[0].Scope != "hook:filter/INPUT" {
		t.Fatalf("open = %+v", evs)
	}
	if body := h.get("/drift", http.StatusOK); !strings.Contains(body, "rulewarden hooks") {
		t.Fatalf("hook section missing\n%s", excerpt(body))
	}
	// Discarding puts the hook back first in INPUT.
	h.post("/drift/discard", url.Values{}, http.StatusOK)
	d, _ := h.st.GetDraft(ctx, 1)
	if len(d.ChangeSet.Changes) != 1 || d.ChangeSet.Changes[0].Desired == nil ||
		rules.RenderRule(d.ChangeSet.Changes[0].Desired.Rules[0]) != "-j RW-INPUT" {
		t.Fatalf("discard draft = %+v", d.ChangeSet)
	}

	// Scan interval setting: admin only, 10–600 s.
	h.post("/admin/settings/drift", url.Values{"interval": {"5"}}, http.StatusOK)
	if got := h.srv.driftIntervalSeconds(ctx); got != defaultDriftInterval {
		t.Fatalf("interval = %d after an invalid value", got)
	}
	h.post("/admin/settings/drift", url.Values{"interval": {"120"}}, http.StatusOK)
	if got := h.srv.driftIntervalSeconds(ctx); got != 120 {
		t.Fatalf("interval = %d", got)
	}
	if body := h.get("/admin/settings", http.StatusOK); !strings.Contains(body, `value="120"`) {
		t.Fatalf("settings page\n%s", excerpt(body))
	}
}

func TestLeftoverAfterRollback(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}}, http.StatusOK)
	if body := h.get("/draft", http.StatusOK); strings.Contains(body, "was rolled back") {
		t.Fatal("no rollback yet")
	}
	h.post("/draft/apply", url.Values{"timer": {"60"}}, http.StatusOK)
	h.exec.mu.Lock()
	id := h.exec.pending.ApplyID
	h.exec.mu.Unlock()
	h.post("/apply/rollback", url.Values{"apply_id": {id}}, http.StatusOK)
	body := h.get("/draft", http.StatusOK)
	if !strings.Contains(body, "Your last apply was rolled back") || !strings.Contains(body, "filter/RW-INPUT") {
		t.Fatalf("leftover banner missing\n%s", excerpt(body))
	}
	// Once the draft differs from what was rolled back, the banner goes.
	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"8443"}, "target": {"ACCEPT"}}, http.StatusOK)
	if body := h.get("/draft", http.StatusOK); strings.Contains(body, "was rolled back") {
		t.Fatalf("banner should go once the draft changed\n%s", excerpt(body))
	}
}

// applyConfirm applies the user's draft and confirms it, returning the new version.
func (h *harness) applyConfirm(comment string) store.Version {
	h.t.Helper()
	h.post("/draft/apply", url.Values{"comment": {comment}, "timer": {"60"}}, http.StatusOK)
	h.exec.mu.Lock()
	p := h.exec.pending
	h.exec.mu.Unlock()
	if p == nil {
		h.t.Fatalf("%s: apply is not pending", comment)
	}
	h.post("/apply/confirm", url.Values{"apply_id": {p.ApplyID}}, http.StatusOK)
	v, err := h.st.LatestVersion(context.Background())
	if err != nil || v.Status != store.StatusConfirmed {
		h.t.Fatalf("%s: latest version = %+v, %v", comment, v, err)
	}
	return v
}

// The executor deletes a chain in two transactions: phase 1 flushes it, phase 2 (at confirm)
// removes it. The confirmed version must record the chain as gone, or drift reports it forever
// and blocks every draft that re-creates it (the E2E revert-then-recreate sequence).
func TestConfirmedChainDeleteLeavesNoDrift(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()

	h.post("/ruleset/filter/chains", url.Values{"name": {"RW-WEB"}}, http.StatusOK)
	h.post("/ruleset/filter/RW-WEB/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}}, http.StatusOK)
	h.applyConfirm("add RW-WEB")

	// Revert to the bootstrap version: the draft deletes RW-WEB.
	h.post("/history/1/revert", url.Values{}, http.StatusOK)
	d, err := h.st.GetDraft(ctx, 1)
	if err != nil || len(d.ChangeSet.Changes) != 1 || d.ChangeSet.Changes[0].Op != rules.OpDelete {
		t.Fatalf("revert draft = %+v, %v", d.ChangeSet, err)
	}
	h.post("/draft/apply", url.Values{"comment": {"back to v1"}, "timer": {"60"}}, http.StatusOK)
	if !strings.Contains(h.live(), ":RW-WEB -\n") {
		t.Fatal("fake executor: phase 1 should leave the deleted chain flushed until confirm")
	}
	h.exec.mu.Lock()
	id := h.exec.pending.ApplyID
	h.exec.mu.Unlock()
	h.post("/apply/confirm", url.Values{"apply_id": {id}}, http.StatusOK)
	if strings.Contains(h.live(), "RW-WEB") {
		t.Fatal("fake executor: phase 2 should have removed the chain on confirm")
	}
	v, err := h.st.LatestVersion(ctx)
	if err != nil || v.Status != store.StatusConfirmed || v.Kind != store.KindRevert {
		t.Fatalf("revert version = %+v, %v", v, err)
	}
	if strings.Contains(v.SnapshotText, "RW-WEB") {
		t.Errorf("v%d snapshot still holds the deleted chain:\n%s", v.ID, v.SnapshotText)
	}

	ls, err := h.srv.live(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	dr, err := h.srv.computeDrift(ctx, ls)
	if err != nil {
		t.Fatal(err)
	}
	if a := dr.Actionable(); len(a) != 0 {
		t.Fatalf("drift after a confirmed delete: %+v", a)
	}
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("open drift after a confirmed delete: %+v", evs)
	}

	// Reverting to that version finds nothing to do: it must not re-create the chain.
	if body := h.post("/history/"+strconv.FormatInt(v.ID, 10)+"/revert", url.Values{}, http.StatusOK); !strings.Contains(body, "already matches v"+strconv.FormatInt(v.ID, 10)) {
		t.Fatalf("revert to v%d should be a no-op\n%s", v.ID, excerpt(body))
	}

	// A draft that re-creates the chain is not blocked by drift.
	h.post("/ruleset/filter/chains", url.Values{"name": {"RW-WEB"}}, http.StatusOK)
	if body := h.get("/draft", http.StatusOK); strings.Contains(body, "Unresolved drift") {
		t.Fatalf("re-creating the deleted chain is blocked by drift\n%s", excerpt(body))
	}
	h.applyConfirm("re-create RW-WEB")
}

// A failed phase 2 leaves the chain empty and unreferenced. That is real drift and is shown.
func TestFailedPhase2ShowsDrift(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	h.post("/ruleset/filter/chains", url.Values{"name": {"RW-WEB"}}, http.StatusOK)
	h.applyConfirm("add RW-WEB")
	h.post("/ruleset/filter/RW-WEB/delete", url.Values{}, http.StatusOK)
	h.exec.mu.Lock()
	h.exec.phase2Err = true
	h.exec.mu.Unlock()
	v := h.applyConfirm("drop RW-WEB")
	if strings.Contains(v.SnapshotText, "RW-WEB") {
		t.Fatalf("v%d snapshot holds the deleted chain:\n%s", v.ID, v.SnapshotText)
	}
	if !strings.Contains(h.live(), ":RW-WEB -\n") {
		t.Fatal("fake executor: a failed phase 2 should leave the chain")
	}
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 1 || !strings.Contains(evs[0].Scope, "filter/RW-WEB") {
		t.Fatalf("leftover chain should be drift, got %+v", evs)
	}
}
