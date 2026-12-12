package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// A newer confirmed version takes over, or undoes, only the parts of an older tool edit it
// touches itself (the reduction); Re-apply replays only what is left of the edit.

const (
	srcA, srcB = "192.0.2.0/24", "198.51.100.0/24"
	ruleA      = "-s 192.0.2.0/24 -j DROP"
	ruleB      = "-s 198.51.100.0/24 -j DROP"
)

// draftDrop drafts "-s src -j DROP" at the top of filter/chain.
func (h *harness) draftDrop(chain, src string) {
	h.t.Helper()
	h.post("/ruleset/filter/"+chain+"/rules", url.Values{"mode": {"form"}, "src": {src}, "target": {"DROP"}, "position": {"1"}}, http.StatusOK)
}

// confirmToolDraft applies alice's draft with the docker acknowledgement and the risk phrase,
// confirms it and returns the version.
func (h *harness) confirmToolDraft(comment string) store.Version {
	h.t.Helper()
	h.post("/draft/apply", url.Values{"comment": {comment}, "timer": {"60"}, "ack_docker": {"1"}, "phrase": {RiskPhrase}}, http.StatusOK)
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

// editOf returns the one tool edit version v recorded.
func (h *harness) editOf(v store.Version) store.ToolEdit {
	h.t.Helper()
	var out []store.ToolEdit
	for _, e := range h.toolEdits() {
		if e.VersionID == v.ID {
			out = append(out, e)
		}
	}
	if len(out) != 1 {
		h.t.Fatalf("v%d recorded %+v, want one tool edit", v.ID, out)
	}
	return out[0]
}

func (h *harness) toolEdit(id int64) store.ToolEdit {
	h.t.Helper()
	e, err := h.st.GetToolEdit(context.Background(), id)
	if err != nil {
		h.t.Fatal(err)
	}
	return e
}

// without returns a mutation that drops the given ruleset lines from the live text.
func without(lines ...string) func(string) string {
	return func(s string) string {
		for _, l := range lines {
			s = strings.Replace(s, l+"\n", "", 1)
		}
		return s
	}
}

// ruleIndex is the 1-based position of rule in the live filter/chain, or 0.
func (h *harness) ruleIndex(chain, rule string) int {
	h.t.Helper()
	n := 0
	for _, l := range strings.Split(h.live(), "\n") {
		if strings.HasPrefix(l, "-A "+chain+" ") {
			n++
			if l == "-A "+chain+" "+rule {
				return n
			}
		}
	}
	return 0
}

// Two edits to the same chain, both lost at once (a reboot): two notices, and each Re-apply
// restores its own rule.
func TestOverwriteTwoEditsBothNoticed(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.unlockDocker()
	ctx := context.Background()
	h.draftDrop("DOCKER-USER", srcA)
	e10 := h.editOf(h.confirmToolDraft("block a"))
	h.draftDrop("DOCKER-USER", srcB)
	e12 := h.editOf(h.confirmToolDraft("block b"))
	if got := h.toolEdit(e10.ID); got.Status != store.ToolEditWatching || !slices.Equal(got.Added, []string{ruleA}) {
		t.Fatalf("v%d edit after v%d = %+v, want A still watched", e10.VersionID, e12.VersionID, got)
	}

	h.mutate(without("-A DOCKER-USER "+ruleA, "-A DOCKER-USER "+ruleB))
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 2 {
		t.Fatalf("open drift = %+v, want two notices", evs)
	}
	for _, e := range []store.ToolEdit{e10, e12} {
		if got := h.toolEdit(e.ID); got.Status != store.ToolEditOverwritten {
			t.Fatalf("edit of v%d = %+v, want overwritten", e.VersionID, got)
		}
	}

	h.post(overwriteURL(e10.ID, "reapply"), url.Values{}, http.StatusOK)
	if got, want := h.draftChain("DOCKER-USER"), []string{ruleA, "-j RETURN"}; !slices.Equal(got, want) {
		t.Fatalf("re-apply of v%d drafts %q, want %q", e10.VersionID, got, want)
	}
	h.confirmToolDraft("re-apply a")
	h.srv.ScanDrift(ctx)
	if got := h.toolEdit(e10.ID); got.Status != store.ToolEditSuperseded {
		t.Fatalf("edit of v%d = %+v, want superseded", e10.VersionID, got)
	}
	if evs := h.openDrift(); len(evs) != 1 || evs[0].ID != h.toolEdit(e12.ID).DriftEventID {
		t.Fatalf("open drift = %+v, want B's notice only", evs)
	}

	h.post(overwriteURL(e12.ID, "reapply"), url.Values{}, http.StatusOK)
	if got, want := h.draftChain("DOCKER-USER"), []string{ruleB, ruleA, "-j RETURN"}; !slices.Equal(got, want) {
		t.Fatalf("re-apply of v%d drafts %q, want %q", e12.VersionID, got, want)
	}
	h.confirmToolDraft("re-apply b")
	h.srv.ScanDrift(ctx)
	if live := h.live(); !strings.Contains(live, "-A DOCKER-USER "+ruleA+"\n") || !strings.Contains(live, "-A DOCKER-USER "+ruleB+"\n") {
		t.Fatalf("live lacks A or B:\n%s", live)
	}
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("open drift = %+v, want none", evs)
	}
	// Each rule is watched by exactly one edit: losing A again raises one notice.
	h.mutate(without("-A DOCKER-USER " + ruleA))
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 1 || !strings.Contains(evs[0].DiffText, "- "+ruleA) {
		t.Fatalf("open drift = %+v, want one notice for A", evs)
	}
}

// An edit that added A and removed Docker's rule R: Docker puts R back, the user re-applies,
// and A is still watched afterwards.
func TestOverwriteReapplyKeepsWatchingTheRest(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.unlockDocker()
	ctx := context.Background()
	h.post("/ruleset/filter/DOCKER/rules/1/delete", url.Values{}, http.StatusOK)
	id := h.applyDockerEdit(userDockerSrc, "swap")
	h.post("/apply/confirm", url.Values{"apply_id": {id}}, http.StatusOK)
	e := h.oneToolEdit()
	own := strings.TrimSuffix(strings.TrimPrefix(dockerOwn, "-A DOCKER "), "\n")
	if !slices.Equal(e.Added, []string{userDockerRule}) || !slices.Equal(e.Removed, []string{own}) {
		t.Fatalf("tool edit = %+v", e)
	}
	h.mutate(func(s string) string {
		return strings.Replace(s, "-A DOCKER-USER -j RETURN\n", dockerOwn+"-A DOCKER-USER -j RETURN\n", 1)
	})
	h.srv.ScanDrift(ctx)
	evs := h.openDrift()
	if len(evs) != 1 || evs[0].DiffText != "+ "+own+"\n" {
		t.Fatalf("open drift = %+v, want R back", evs)
	}

	h.post(overwriteURL(e.ID, "reapply"), url.Values{}, http.StatusOK)
	if got, want := h.draftChain("DOCKER"), []string{userDockerRule}; !slices.Equal(got, want) {
		t.Fatalf("draft DOCKER = %q, want %q", got, want)
	}
	v := h.confirmToolDraft("remove R again")
	h.srv.ScanDrift(ctx)
	got := h.toolEdit(e.ID)
	if got.Status != store.ToolEditWatching || !slices.Equal(got.Added, []string{userDockerRule}) || len(got.Removed) != 0 {
		t.Fatalf("edit after the re-apply v%d = %+v, want A still watched", v.ID, got)
	}
	if ev, err := h.st.GetDriftEvent(ctx, evs[0].ID); err != nil || ev.Resolution != store.DriftCleared {
		t.Fatalf("R's notice = %+v, %v", ev, err)
	}
	if es := h.toolEdits(store.ToolEditWatching); len(es) != 2 {
		t.Fatalf("watching = %+v, want the old edit (A) and the re-apply (R)", es)
	}

	h.mutate(dropUserDockerRule)
	h.srv.ScanDrift(ctx)
	evs = h.openDrift()
	if len(evs) != 1 || evs[0].DiffText != "- "+userDockerRule+"\n" {
		t.Fatalf("open drift = %+v, want a notice for A", evs)
	}
	if got := h.toolEdit(e.ID); got.Status != store.ToolEditOverwritten || got.DriftEventID != evs[0].ID {
		t.Fatalf("edit = %+v, want overwritten with event %d", got, evs[0].ID)
	}
}

// The user's own reversal (v11 deletes the rule v10 added) leaves nothing of v10's edit: it
// is superseded and never raises a notice.
func TestReversalSupersedesEdit(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	h.confirmDockerEdit()
	e10 := h.oneToolEdit()
	h.post("/ruleset/filter/DOCKER/rules/1/delete", url.Values{}, http.StatusOK)
	v11 := h.confirmToolDraft("unblock the test net")
	if got := h.toolEdit(e10.ID); got.Status != store.ToolEditSuperseded {
		t.Fatalf("edit of v%d = %+v, want superseded", e10.VersionID, got)
	}
	if e11 := h.editOf(v11); e11.Status != store.ToolEditWatching || !slices.Equal(e11.Removed, []string{userDockerRule}) {
		t.Fatalf("edit of v%d = %+v", v11.ID, e11)
	}
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("open drift = %+v, want none", evs)
	}
	if n := len(h.auditRecords(audit.DriftDetected)); n != 0 {
		t.Fatalf("drift.detected recorded %d times", n)
	}
}

// Re-apply replays only the tool edit: an unowned rule that came with the same version and
// was deleted since is not put back.
func TestOverwriteReapplyDoesNotResurrectUnowned(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.unlockDocker()
	ctx := context.Background()
	const jump, unowned = "-o br-1a2b3c4d5e6f -j DOCKER", "-s 203.0.113.0/24 -j DROP"
	h.post("/ruleset/filter/FORWARD/rules", url.Values{"mode": {"raw"}, "raw": {jump}, "position": {"3"}}, http.StatusOK)
	h.post("/ruleset/filter/FORWARD/rules", url.Values{"mode": {"form"}, "src": {"203.0.113.0/24"}, "target": {"DROP"}}, http.StatusOK)
	e := h.editOf(h.confirmToolDraft("route the bridge, block the test net"))
	if !slices.Equal(e.Added, []string{jump}) || !slices.Contains(e.After, unowned) {
		t.Fatalf("tool edit = %+v", e)
	}
	n := h.ruleIndex("FORWARD", unowned)
	if n == 0 {
		t.Fatalf("no %q in FORWARD:\n%s", unowned, h.live())
	}
	h.post("/ruleset/filter/FORWARD/rules/"+strconv.Itoa(n)+"/delete", url.Values{}, http.StatusOK)
	h.applyConfirm("unblock the test net")
	if got := h.toolEdit(e.ID); got.Status != store.ToolEditWatching || !slices.Equal(got.Added, []string{jump}) {
		t.Fatalf("edit after the unowned change = %+v", got)
	}

	h.mutate(without("-A FORWARD " + jump))
	h.srv.ScanDrift(ctx)
	h.post(overwriteURL(e.ID, "reapply"), url.Values{}, http.StatusOK)
	got := h.draftChain("FORWARD")
	if !slices.Contains(got, jump) || slices.Contains(got, unowned) {
		t.Fatalf("draft FORWARD = %q, want the jump back and no %q", got, unowned)
	}
}

// Move creates the FORWARD hook in Docker's DOCKER-USER chain: the hook is not Docker's, so
// the older edit there keeps watching its rule.
func TestMoveKeepsToolEdit(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.unlockDocker()
	ctx := context.Background()
	h.draftDrop("DOCKER-USER", srcA)
	e := h.editOf(h.confirmToolDraft("block a"))

	h.post("/ruleset/filter/FORWARD/rules", url.Values{"mode": {"form"}, "src": {"203.0.113.0/24"}, "target": {"DROP"}}, http.StatusOK)
	h.applyConfirm("block the test net")
	n := h.ruleIndex("FORWARD", "-s 203.0.113.0/24 -j DROP")
	h.post("/ruleset/filter/FORWARD/rules/"+strconv.Itoa(n)+"/move-managed", url.Values{}, http.StatusOK)
	h.confirmToolDraft("move into RW-FORWARD")
	if !strings.Contains(h.live(), "-A DOCKER-USER -j RW-FORWARD\n") {
		t.Fatalf("no hook in DOCKER-USER:\n%s", h.live())
	}
	if es := h.toolEdits(); len(es) != 1 {
		t.Fatalf("tool edits = %+v, want only v%d's", es, e.VersionID)
	}
	if got := h.toolEdit(e.ID); got.Status != store.ToolEditWatching || !slices.Equal(got.Added, []string{ruleA}) {
		t.Fatalf("edit after the move = %+v", got)
	}
	h.mutate(without("-A DOCKER-USER " + ruleA))
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 1 || !strings.Contains(evs[0].DiffText, "- "+ruleA) {
		t.Fatalf("open drift = %+v, want a notice for A", evs)
	}
}

// Deleting a chain supersedes every older edit to it, even one whose removed rules the
// deletion does not take over (the chain was already empty): the user wants the chain gone.
func TestDeletingChainSupersedesOlderEdits(t *testing.T) {
	h := newHarnessText(t, fixtureWithIsolation)
	h.setup()
	h.confirmToolChainEdit("filter", "DOCKER-ISOLATION-STAGE-2") // empties it
	e := h.oneToolEdit()
	h.post("/ruleset/filter/DOCKER-ISOLATION-STAGE-2/delete", url.Values{}, http.StatusOK)
	h.confirmToolDraft("drop the empty chain")
	if got := h.toolEdit(e.ID); got.Status != store.ToolEditSuperseded {
		t.Fatalf("edit = %+v, want superseded", got)
	}
	h.srv.ScanDrift(context.Background())
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("open drift = %+v, want none", evs)
	}
}

// Creating a chain again supersedes the older edit that deleted it.
func TestRecreatingChainSupersedesDeletion(t *testing.T) {
	h := newHarnessText(t, fixtureWithIsolation)
	h.setup()
	h.unlockDocker()
	h.post("/ruleset/filter/DOCKER-ISOLATION-STAGE-2/delete", url.Values{}, http.StatusOK)
	h.confirmToolDraft("drop the chain")
	e := h.oneToolEdit()
	if !e.Deleted {
		t.Fatalf("edit = %+v, want a deletion", e)
	}
	h.post("/ruleset/filter/chains", url.Values{"name": {"DOCKER-ISOLATION-STAGE-2"}}, http.StatusOK)
	h.confirmToolDraft("bring the chain back")
	if got := h.toolEdit(e.ID); got.Status != store.ToolEditSuperseded {
		t.Fatalf("edit = %+v, want superseded", got)
	}
	// Docker filling the chain again is not the old deletion being overwritten.
	h.mutate(func(string) string { return fixtureWithIsolation })
	h.srv.ScanDrift(context.Background())
	for _, ev := range h.openDrift() {
		if strings.HasPrefix(ev.Scope, "overwrite:") {
			t.Fatalf("overwrite notice %+v", ev)
		}
	}
}
