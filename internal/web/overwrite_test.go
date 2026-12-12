package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// The user's rule in Docker's filter/DOCKER chain, as the form drafts it and as drift renders it.
const (
	userDockerSrc  = "192.0.2.0/24"
	userDockerRule = "-s 192.0.2.0/24 -j DROP"
	// dockerChurn is a rule Docker adds for a starting container.
	dockerChurn = "-A DOCKER -d 198.51.100.3/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 443 -j ACCEPT\n"
	// dockerOwn is the fixture's published port in filter/DOCKER.
	dockerOwn = "-A DOCKER -d 198.51.100.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT\n"
)

// unlockDocker unlocks the docker owner, as an admin does in Settings → Protection.
func (h *harness) unlockDocker() {
	h.t.Helper()
	h.post("/admin/reauth", url.Values{"password": {pw}, "next": {"/admin/settings"}}, http.StatusOK)
	h.post("/admin/settings/protection", url.Values{"owner": {"docker"}, "unlock": {"1"}}, http.StatusOK)
}

// applyDockerEdit drafts a DROP rule for src at the top of filter/DOCKER and applies it with
// the docker acknowledgement (and the risk phrase, for edits that cut off a published port).
// The apply is left pending; its ID is returned.
func (h *harness) applyDockerEdit(src, comment string) string {
	h.t.Helper()
	h.post("/ruleset/filter/DOCKER/rules", url.Values{"mode": {"form"}, "src": {src}, "target": {"DROP"}, "position": {"1"}}, http.StatusOK)
	h.post("/draft/apply", url.Values{"comment": {comment}, "timer": {"60"}, "ack_docker": {"1"}, "phrase": {RiskPhrase}}, http.StatusOK)
	h.exec.mu.Lock()
	defer h.exec.mu.Unlock()
	if h.exec.pending == nil {
		h.t.Fatalf("%s: apply is not pending", comment)
	}
	return h.exec.pending.ApplyID
}

// confirmDockerEdit applies and confirms the user's DOCKER edit and returns the version.
func (h *harness) confirmDockerEdit() store.Version {
	h.t.Helper()
	h.unlockDocker()
	id := h.applyDockerEdit(userDockerSrc, "block the test net")
	h.post("/apply/confirm", url.Values{"apply_id": {id}}, http.StatusOK)
	v, err := h.st.LatestVersion(context.Background())
	if err != nil || v.Status != store.StatusConfirmed {
		h.t.Fatalf("latest version = %+v, %v", v, err)
	}
	return v
}

func (h *harness) toolEdits(st ...store.ToolEditStatus) []store.ToolEdit {
	h.t.Helper()
	es, err := h.st.ListToolEdits(context.Background(), st...)
	if err != nil {
		h.t.Fatal(err)
	}
	return es
}

func (h *harness) oneToolEdit() store.ToolEdit {
	h.t.Helper()
	es := h.toolEdits()
	if len(es) != 1 {
		h.t.Fatalf("tool edits = %+v, want one", es)
	}
	return es[0]
}

func dropUserDockerRule(s string) string {
	return strings.Replace(s, "-A DOCKER "+userDockerRule+"\n", "", 1)
}

func restoreUserDockerRule(s string) string {
	return strings.Replace(s, dockerOwn, "-A DOCKER "+userDockerRule+"\n"+dockerOwn, 1)
}

// overwrite confirms the user's DOCKER edit, lets "Docker" drop the rule and scans. It
// returns the version and the open overwrite event.
func (h *harness) overwrite() (store.Version, store.DriftEvent) {
	h.t.Helper()
	v := h.confirmDockerEdit()
	h.mutate(dropUserDockerRule)
	h.srv.ScanDrift(context.Background())
	evs := h.openDrift()
	if len(evs) != 1 || evs[0].Scope != "overwrite:filter/DOCKER" {
		h.t.Fatalf("open drift = %+v, want one overwrite:filter/DOCKER event", evs)
	}
	return v, evs[0]
}

func TestToolEditRecordedOnConfirm(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.unlockDocker()
	id := h.applyDockerEdit(userDockerSrc, "block the test net")
	if e := h.oneToolEdit(); e.Status != store.ToolEditPending {
		t.Fatalf("before confirm: %+v, want pending", e)
	}
	h.post("/apply/confirm", url.Values{"apply_id": {id}}, http.StatusOK)
	v, err := h.st.LatestVersion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	e := h.oneToolEdit()
	if e.Status != store.ToolEditWatching || e.VersionID != v.ID || e.Owner != "docker" || e.Table != "filter" || e.Chain != "DOCKER" {
		t.Fatalf("tool edit = %+v (version v%d)", e, v.ID)
	}
	if !slices.Equal(e.Added, []string{userDockerRule}) || len(e.Removed) != 0 {
		t.Fatalf("added %q, removed %q", e.Added, e.Removed)
	}
	if !slices.Contains(e.After, userDockerRule) || slices.Contains(e.Before, userDockerRule) {
		t.Fatalf("before %q, after %q", e.Before, e.After)
	}
}

func TestToolEditRecordedOnTimerConfirmPath(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.unlockDocker()
	id := h.applyDockerEdit(userDockerSrc, "block the test net")
	// The executor confirms on its own (as after a restart); web learns it from the outcome.
	if _, err := h.exec.finish(id, "alice", "confirmed"); err != nil {
		t.Fatal(err)
	}
	h.srv.Reconcile(context.Background())
	if e := h.oneToolEdit(); e.Status != store.ToolEditWatching {
		t.Fatalf("tool edit = %+v, want watching", e)
	}
}

func TestToolEditDroppedOnRollback(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.unlockDocker()
	id := h.applyDockerEdit(userDockerSrc, "block the test net")
	h.post("/apply/rollback", url.Values{"apply_id": {id}}, http.StatusOK)
	if es := h.toolEdits(); len(es) != 0 {
		t.Fatalf("rolled back: tool edits = %+v", es)
	}

	// The rollback timer: the executor decides, web reconciles.
	id = h.applyDockerEdit("198.51.100.0/24", "block another net")
	if _, err := h.exec.finish(id, "executor", "rolled_back"); err != nil {
		t.Fatal(err)
	}
	h.srv.Reconcile(context.Background())
	if es := h.toolEdits(); len(es) != 0 {
		t.Fatalf("timer rollback: tool edits = %+v", es)
	}
}

func TestUnownedChangeRecordsNoToolEdit(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}}, http.StatusOK)
	h.post("/ruleset/filter/INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"8443"}, "target": {"ACCEPT"}}, http.StatusOK)
	h.applyConfirm("https")
	if es := h.toolEdits(); len(es) != 0 {
		t.Fatalf("tool edits = %+v, want none", es)
	}
}

// Deleting a tool's chain is an edit like any other: nothing to report while the chain stays
// gone, an overwrite once the tool brings it back with its old rules.
func TestDeletedToolChainRecreatedRaisesOverwrite(t *testing.T) {
	h := newHarnessText(t, fixtureWithIsolation)
	h.setup()
	h.unlockDocker()
	h.post("/ruleset/filter/DOCKER-ISOLATION-STAGE-2/delete", url.Values{}, http.StatusOK)
	h.post("/draft/apply", url.Values{"comment": {"drop the chain"}, "timer": {"60"}, "ack_docker": {"1"}}, http.StatusOK)
	h.exec.mu.Lock()
	id := h.exec.pending.ApplyID
	h.exec.mu.Unlock()
	h.post("/apply/confirm", url.Values{"apply_id": {id}}, http.StatusOK)
	if strings.Contains(h.live(), "DOCKER-ISOLATION-STAGE-2") {
		t.Fatal("the chain should be gone")
	}
	e := h.oneToolEdit()
	if e.Status != store.ToolEditWatching || e.Chain != "DOCKER-ISOLATION-STAGE-2" || len(e.After) != 0 || !e.Deleted || !slices.Equal(e.Removed, []string{"-j RETURN"}) {
		t.Fatalf("tool edit = %+v", e)
	}
	ctx := context.Background()
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("chain still gone: open drift = %+v, want none", evs)
	}

	// Docker re-creates the chain with one of its old rules.
	h.mutate(func(s string) string {
		rs, err := rules.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		back, err := rules.Parse("*filter\n:DOCKER-ISOLATION-STAGE-2 - [0:0]\n-A DOCKER-ISOLATION-STAGE-2 -j RETURN\nCOMMIT\n")
		if err != nil {
			t.Fatal(err)
		}
		ft := rs.Table("filter")
		ft.Chains = append(ft.Chains, back.Lookup("filter", "DOCKER-ISOLATION-STAGE-2"))
		return rules.Render(rs)
	})
	h.srv.ScanDrift(ctx)
	evs := h.openDrift()
	if len(evs) != 1 || evs[0].Scope != "overwrite:filter/DOCKER-ISOLATION-STAGE-2" || evs[0].DiffText != "+ -j RETURN\n" {
		t.Fatalf("chain back: open drift = %+v, want one overwrite event", evs)
	}
}

func TestOverwriteOpensEventAndBanner(t *testing.T) {
	h := newHarness(t)
	h.setup()
	v, ev := h.overwrite()
	if !strings.Contains(ev.DiffText, "- "+userDockerRule+"\n") {
		t.Fatalf("diff = %q", ev.DiffText)
	}
	e := h.oneToolEdit()
	if e.Status != store.ToolEditOverwritten || e.DriftEventID != ev.ID {
		t.Fatalf("tool edit = %+v, want overwritten with event %d", e, ev.ID)
	}
	recs := h.auditRecords(audit.DriftDetected)
	if len(recs) != 1 || recs[0].Target != "filter/DOCKER" {
		t.Fatalf("drift.detected = %+v", recs)
	}
	d := details(t, recs[0])
	if d["class"] != "overwrite" || d["owner"] != "docker" || d["since"] != "v"+strconv.FormatInt(v.ID, 10) || d["event"] != float64(ev.ID) {
		t.Fatalf("drift.detected details = %v", d)
	}
	if body := h.get("/", http.StatusOK); !strings.Contains(body, "Rules changed outside rulewarden") {
		t.Fatalf("banner missing\n%s", excerpt(body))
	}
}

func TestOverwriteNotClearedByManagedSync(t *testing.T) {
	h := newHarness(t)
	h.setup()
	_, ev := h.overwrite()
	ctx := context.Background()
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 1 || evs[0].ID != ev.ID {
		t.Fatalf("after a second scan: open drift = %+v, want event %d", evs, ev.ID)
	}
	// Managed drift comes and goes by itself; the overwrite notice stays.
	h.mutate(addHandRule)
	h.srv.ScanDrift(ctx)
	h.mutate(func(s string) string { return strings.Replace(s, handRule, "", 1) })
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 1 || evs[0].ID != ev.ID {
		t.Fatalf("after managed drift cleared: open drift = %+v, want event %d", evs, ev.ID)
	}
	if n := len(h.auditRecords(audit.DriftDetected)); n != 2 { // the overwrite and the hand rule
		t.Fatalf("drift.detected recorded %d times, want 2", n)
	}
}

func TestOverwriteNotInAdoptOrGate(t *testing.T) {
	h := newHarness(t)
	h.setup()
	_, ev := h.overwrite()
	ctx := context.Background()

	body := h.post("/drift/adopt", url.Values{"fp": {"x"}, "comment": {"keep it"}}, http.StatusOK)
	if !strings.Contains(body, "There is no drift to adopt.") {
		t.Fatalf("adopt should find nothing\n%s", excerpt(body))
	}
	// An unrelated draft passes the apply gate.
	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}}, http.StatusOK)
	h.applyConfirm("https")
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 1 || evs[0].ID != ev.ID {
		t.Fatalf("after an unrelated apply: open drift = %+v, want event %d", evs, ev.ID)
	}

	// Adopting managed drift leaves the overwrite notice open.
	h.mutate(addHandRule)
	h.srv.ScanDrift(ctx)
	m := fpRE.FindStringSubmatch(h.get("/drift", http.StatusOK))
	if m == nil {
		t.Fatal("no fingerprint in the adopt form")
	}
	h.post("/drift/adopt", url.Values{"fp": {m[1]}, "comment": {"app port opened by bob"}}, http.StatusOK)
	if v, err := h.st.LatestVersion(ctx); err != nil || v.Kind != store.KindDriftAdopt {
		t.Fatalf("latest version = %+v, %v", v, err)
	}
	if evs := h.openDrift(); len(evs) != 1 || evs[0].ID != ev.ID {
		t.Fatalf("after adopt: open drift = %+v, want event %d", evs, ev.ID)
	}
}

func TestOverwriteUpdatesDiff(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.unlockDocker()
	// The edit replaces the fixture's published port with the user's rule.
	h.post("/ruleset/filter/DOCKER/rules/1/delete", url.Values{}, http.StatusOK)
	id := h.applyDockerEdit(userDockerSrc, "swap")
	h.post("/apply/confirm", url.Values{"apply_id": {id}}, http.StatusOK)
	e := h.oneToolEdit()
	if len(e.Added) != 1 || len(e.Removed) != 1 {
		t.Fatalf("tool edit = %+v", e)
	}
	ctx := context.Background()
	h.mutate(dropUserDockerRule)
	h.srv.ScanDrift(ctx)
	evs := h.openDrift()
	if len(evs) != 1 || strings.Contains(evs[0].DiffText, "+ ") {
		t.Fatalf("open drift = %+v", evs)
	}
	// Docker also puts the removed rule back: the same event shows both.
	h.mutate(func(s string) string {
		return strings.Replace(s, "-A DOCKER-USER -j RETURN\n", dockerOwn+"-A DOCKER-USER -j RETURN\n", 1)
	})
	h.srv.ScanDrift(ctx)
	got := h.openDrift()
	if len(got) != 1 || got[0].ID != evs[0].ID || !strings.Contains(got[0].DiffText, "- "+userDockerRule) ||
		!strings.Contains(got[0].DiffText, "+ "+strings.TrimSuffix(strings.TrimPrefix(dockerOwn, "-A DOCKER "), "\n")) {
		t.Fatalf("open drift = %+v", got)
	}
}

func TestOverwriteChainGone(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.confirmDockerEdit()
	// Docker's daemon restarts without its filter/DOCKER chain.
	h.mutate(func(s string) string {
		rs, err := rules.Parse(strings.Replace(s, "-A FORWARD -o docker0 -j DOCKER\n", "", 1))
		if err != nil {
			t.Fatal(err)
		}
		ft := rs.Table("filter")
		ft.Chains = slices.DeleteFunc(ft.Chains, func(c *rules.Chain) bool { return c.Name == "DOCKER" })
		return rules.Render(rs)
	})
	h.srv.ScanDrift(context.Background())
	evs := h.openDrift()
	if len(evs) != 1 || evs[0].Scope != "overwrite:filter/DOCKER" || !strings.Contains(evs[0].DiffText, "# chain no longer exists") {
		t.Fatalf("open drift = %+v", evs)
	}
}

func TestOverwriteClearedWhenLiveAgain(t *testing.T) {
	h := newHarness(t)
	h.setup()
	_, ev := h.overwrite()
	h.mutate(restoreUserDockerRule)
	h.srv.ScanDrift(context.Background())
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("open drift = %+v, want none", evs)
	}
	got, err := h.st.GetDriftEvent(context.Background(), ev.ID)
	if err != nil || got.Resolution != store.DriftCleared {
		t.Fatalf("event = %+v, %v", got, err)
	}
	if e := h.oneToolEdit(); e.Status != store.ToolEditWatching || e.DriftEventID != 0 {
		t.Fatalf("tool edit = %+v, want watching with no event", e)
	}
	if recs := h.auditRecords(audit.DriftCleared); len(recs) != 1 || recs[0].Target != "filter/DOCKER" {
		t.Fatalf("drift.cleared = %+v", recs)
	}
	// Overwritten again: a new event.
	h.mutate(dropUserDockerRule)
	h.srv.ScanDrift(context.Background())
	if evs := h.openDrift(); len(evs) != 1 || evs[0].ID == ev.ID {
		t.Fatalf("open drift = %+v, want a new event", evs)
	}
}

// A newer edit to the same chain that leaves the overwritten rule alone does not close its
// notice: the user's rule is still missing.
func TestNewerEditKeepsOpenNotice(t *testing.T) {
	h := newHarness(t)
	h.setup()
	_, ev := h.overwrite()
	first := h.oneToolEdit()

	id := h.applyDockerEdit("198.51.100.0/24", "block another net")
	h.post("/apply/confirm", url.Values{"apply_id": {id}}, http.StatusOK)
	ctx := context.Background()
	old, err := h.st.GetToolEdit(ctx, first.ID)
	if err != nil || old.Status != store.ToolEditOverwritten || old.DriftEventID != ev.ID || !slices.Equal(old.Added, first.Added) {
		t.Fatalf("first edit = %+v, %v", old, err)
	}
	if es := h.toolEdits(store.ToolEditWatching); len(es) != 1 || es[0].ID == first.ID {
		t.Fatalf("watching = %+v", es)
	}
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 1 || evs[0].ID != ev.ID || !strings.Contains(evs[0].DiffText, "- "+userDockerRule) {
		t.Fatalf("open drift = %+v, want event %d still open", evs, ev.ID)
	}
}

func TestDockerChurnDoesNotRaiseOverwrite(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.confirmDockerEdit()
	h.mutate(func(s string) string { return strings.Replace(s, dockerOwn, dockerChurn, 1) })
	h.srv.ScanDrift(context.Background())
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("open drift = %+v, want none", evs)
	}
	if e := h.oneToolEdit(); e.Status != store.ToolEditWatching {
		t.Fatalf("tool edit = %+v, want watching", e)
	}
}

func TestScanWithoutSnapshotChangesNothing(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	h.confirmDockerEdit()

	// No snapshot: the scan bails out and the overwrite goes unseen until the next scan.
	h.mutate(dropUserDockerRule)
	h.exec.mu.Lock()
	h.exec.snapshotErr = context.DeadlineExceeded
	h.exec.mu.Unlock()
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("open drift = %+v, want none", evs)
	}
	if e := h.oneToolEdit(); e.Status != store.ToolEditWatching {
		t.Fatalf("tool edit = %+v, want watching", e)
	}
	h.exec.mu.Lock()
	h.exec.snapshotErr = nil
	h.exec.mu.Unlock()
	h.srv.ScanDrift(ctx)
	evs := h.openDrift()
	if len(evs) != 1 {
		t.Fatalf("open drift = %+v, want one", evs)
	}

	// A pending apply: the edit is live again, but the scan does not look.
	h.mutate(restoreUserDockerRule)
	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}}, http.StatusOK)
	h.post("/draft/apply", url.Values{"comment": {"https"}, "timer": {"60"}}, http.StatusOK)
	h.srv.ScanDrift(ctx)
	if got := h.openDrift(); len(got) != 1 || got[0].ID != evs[0].ID {
		t.Fatalf("during a pending apply: open drift = %+v", got)
	}
	if e := h.oneToolEdit(); e.Status != store.ToolEditOverwritten {
		t.Fatalf("tool edit = %+v, want overwritten", e)
	}
}

// dockerNew is a rule Docker adds to filter/DOCKER after it overwrote the user's edit.
const dockerNew = "-A DOCKER -d 192.0.2.20/32 -p tcp --dport 9090 -j ACCEPT\n"

func overwriteURL(id int64, action string) string {
	return "/drift/overwrite/" + strconv.FormatInt(id, 10) + "/" + action
}

// lockDocker locks the docker owner again.
func (h *harness) lockDocker() {
	h.t.Helper()
	h.post("/admin/settings/protection", url.Values{"owner": {"docker"}, "unlock": {"0"}}, http.StatusOK)
}

// draftText is alice's draft change set as JSON ("" if she has none).
func (h *harness) draftText() string {
	h.t.Helper()
	d, err := h.st.GetDraft(context.Background(), 1)
	if errors.Is(err, store.ErrNotFound) {
		return ""
	}
	if err != nil {
		h.t.Fatal(err)
	}
	b, err := json.Marshal(d.ChangeSet)
	if err != nil {
		h.t.Fatal(err)
	}
	return string(b)
}

// draftChain is filter/<chain> as alice's draft would leave it, one rule per line.
func (h *harness) draftChain(chain string) []string {
	h.t.Helper()
	d, err := h.st.GetDraft(context.Background(), 1)
	if err != nil {
		h.t.Fatal(err)
	}
	base, err := rules.ParseLive(h.live())
	if err != nil {
		h.t.Fatal(err)
	}
	c := DraftChain(base, &d.ChangeSet, "filter", chain)
	if c == nil {
		h.t.Fatalf("filter/%s is not in the draft", chain)
	}
	return rulesText(c)
}

func TestOverwriteReapplyBuildsMergedDraft(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.overwrite()
	e := h.oneToolEdit()
	h.mutate(func(s string) string { return strings.Replace(s, dockerOwn, dockerOwn+dockerNew, 1) })

	body := h.post(overwriteURL(e.ID, "reapply"), url.Values{}, http.StatusOK)
	if !strings.Contains(body, "Your change to filter/DOCKER is in your draft") {
		t.Fatalf("no success flash on the draft page\n%s", excerpt(body))
	}
	got := strings.Join(h.draftChain("DOCKER"), "\n")
	want := strings.Join([]string{userDockerRule,
		strings.TrimSuffix(strings.TrimPrefix(dockerOwn, "-A DOCKER "), "\n"),
		"-d 192.0.2.20/32 -p tcp -m tcp --dport 9090 -j ACCEPT"}, "\n")
	if got != want {
		t.Fatalf("draft DOCKER chain:\n%s\nwant:\n%s", got, want)
	}
	// The notice stays open until the re-apply is confirmed.
	if r := h.oneToolEdit(); r.Status != store.ToolEditOverwritten {
		t.Fatalf("tool edit = %+v, want overwritten", r)
	}
	if evs := h.openDrift(); len(evs) != 1 {
		t.Fatalf("open drift = %+v, want the notice", evs)
	}
}

func TestOverwriteReapplyLockedOwner(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.overwrite()
	e := h.oneToolEdit()
	h.lockDocker()
	body := h.post(overwriteURL(e.ID, "reapply"), url.Values{}, http.StatusOK)
	if !strings.Contains(body, "Unlock Docker to re-apply") {
		t.Fatalf("no lock flash\n%s", excerpt(body))
	}
	if d := h.draftText(); d != "" {
		t.Fatalf("draft = %s, want none", d)
	}
	// The page shows the same text instead of the button, with the way to Settings for admins.
	body = h.get("/drift", http.StatusOK)
	if strings.Contains(body, overwriteURL(e.ID, "reapply")) || !strings.Contains(body, "Unlock Docker to re-apply") ||
		!strings.Contains(body, `href="/admin/settings"`) {
		t.Fatalf("drift page with docker locked\n%s", excerpt(body))
	}
}

func TestOverwriteReapplyDraftTouchesChain(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.overwrite()
	e := h.oneToolEdit()
	h.post("/ruleset/filter/DOCKER/rules", url.Values{"mode": {"form"}, "src": {"198.51.100.0/24"}, "target": {"DROP"}, "position": {"1"}}, http.StatusOK)
	before := h.draftText()
	body := h.post(overwriteURL(e.ID, "reapply"), url.Values{}, http.StatusOK)
	if !strings.Contains(body, "finish or discard your draft&#39;s changes to filter/DOCKER first") {
		t.Fatalf("no refusal\n%s", excerpt(body))
	}
	if after := h.draftText(); after != before {
		t.Fatalf("draft changed:\n%s\nwas:\n%s", after, before)
	}
}

func TestOverwriteReapplyChainGone(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.overwrite()
	e := h.oneToolEdit()
	h.mutate(func(s string) string {
		rs, err := rules.Parse(strings.Replace(s, "-A FORWARD -o docker0 -j DOCKER\n", "", 1))
		if err != nil {
			t.Fatal(err)
		}
		ft := rs.Table("filter")
		ft.Chains = slices.DeleteFunc(ft.Chains, func(c *rules.Chain) bool { return c.Name == "DOCKER" })
		return rules.Render(rs)
	})
	h.srv.ScanDrift(context.Background())
	body := h.post(overwriteURL(e.ID, "reapply"), url.Values{}, http.StatusOK)
	if !strings.Contains(body, "filter/DOCKER no longer exists") {
		t.Fatalf("no refusal\n%s", excerpt(body))
	}
	if d := h.draftText(); d != "" {
		t.Fatalf("draft = %s, want none", d)
	}
	body = h.get("/drift", http.StatusOK)
	if strings.Contains(body, overwriteURL(e.ID, "reapply")) || !strings.Contains(body, overwriteURL(e.ID, "dismiss")) {
		t.Fatalf("drift page with the chain gone\n%s", excerpt(body))
	}
}

func TestOverwriteReapplyThenConfirmCloses(t *testing.T) {
	h := newHarness(t)
	h.setup()
	_, ev := h.overwrite()
	e := h.oneToolEdit()
	h.post(overwriteURL(e.ID, "reapply"), url.Values{}, http.StatusOK)
	h.post("/draft/apply", url.Values{"comment": {"re-apply the block"}, "timer": {"60"}, "ack_docker": {"1"}, "phrase": {RiskPhrase}}, http.StatusOK)
	h.exec.mu.Lock()
	if h.exec.pending == nil {
		h.exec.mu.Unlock()
		t.Fatal("the re-apply is not pending")
	}
	id := h.exec.pending.ApplyID
	h.exec.mu.Unlock()
	h.post("/apply/confirm", url.Values{"apply_id": {id}}, http.StatusOK)
	ctx := context.Background()
	v, err := h.st.LatestVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h.srv.ScanDrift(ctx)
	if old, err := h.st.GetToolEdit(ctx, e.ID); err != nil || old.Status != store.ToolEditSuperseded {
		t.Fatalf("old edit = %+v, %v", old, err)
	}
	if got, err := h.st.GetDriftEvent(ctx, ev.ID); err != nil || got.Resolution != store.DriftCleared || got.VersionID != v.ID {
		t.Fatalf("event = %+v, %v; want cleared into v%d", got, err, v.ID)
	}
	recs := h.auditRecords(audit.DriftCleared)
	if len(recs) != 1 || recs[0].Target != "filter/DOCKER" {
		t.Fatalf("drift.cleared = %+v", recs)
	}
	if d := details(t, recs[0]); d["superseded_by"] != "v"+strconv.FormatInt(v.ID, 10) || d["event"] != float64(ev.ID) ||
		d["since"] != "v"+strconv.FormatInt(e.VersionID, 10) {
		t.Fatalf("drift.cleared details = %v", d)
	}
	// The re-applied rule is watched once, by the new version's edit.
	if es := h.toolEdits(store.ToolEditWatching, store.ToolEditOverwritten); len(es) != 1 || es[0].VersionID != v.ID {
		t.Fatalf("watched edits = %+v", es)
	}
	h.mutate(dropUserDockerRule)
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 1 {
		t.Fatalf("lost again: open drift = %+v, want exactly one notice", evs)
	}
	h.mutate(restoreUserDockerRule)
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("open drift = %+v, want none", evs)
	}
	if body := h.get("/", http.StatusOK); strings.Contains(body, "Rules changed outside rulewarden") {
		t.Fatalf("banner still shown\n%s", excerpt(body))
	}
}

func TestOverwriteDismiss(t *testing.T) {
	h := newHarness(t)
	h.setup()
	v, ev := h.overwrite()
	e := h.oneToolEdit()
	body := h.post(overwriteURL(e.ID, "dismiss"), url.Values{}, http.StatusOK)
	if !strings.Contains(body, "Notice dismissed") {
		t.Fatalf("no flash\n%s", excerpt(body))
	}
	ctx := context.Background()
	if got, err := h.st.GetToolEdit(ctx, e.ID); err != nil || got.Status != store.ToolEditDismissed {
		t.Fatalf("tool edit = %+v, %v", got, err)
	}
	got, err := h.st.GetDriftEvent(ctx, ev.ID)
	if err != nil || got.Resolution != store.DriftIgnored || got.ResolvedBy != 1 {
		t.Fatalf("event = %+v, %v", got, err)
	}
	recs := h.auditRecords(audit.DriftDismissed)
	if len(recs) != 1 || recs[0].Target != "filter/DOCKER" || recs[0].ActorName != "alice" {
		t.Fatalf("drift.dismissed = %+v", recs)
	}
	if d := details(t, recs[0]); d["version"] != "v"+strconv.FormatInt(v.ID, 10) || d["owner"] != "docker" || d["event"] != float64(ev.ID) {
		t.Fatalf("drift.dismissed details = %v", d)
	}
	if body := h.get("/", http.StatusOK); strings.Contains(body, "Rules changed outside rulewarden") {
		t.Fatalf("banner still shown\n%s", excerpt(body))
	}
	// Dismissed is final: neither the next scan nor the edit coming back reopens it.
	h.srv.ScanDrift(ctx)
	h.mutate(restoreUserDockerRule)
	h.srv.ScanDrift(ctx)
	h.mutate(dropUserDockerRule)
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("open drift = %+v, want none", evs)
	}
	if got, err := h.st.GetToolEdit(ctx, e.ID); err != nil || got.Status != store.ToolEditDismissed {
		t.Fatalf("tool edit = %+v, %v", got, err)
	}
	// A second dismiss finds nothing open.
	body = h.post(overwriteURL(e.ID, "dismiss"), url.Values{}, http.StatusOK)
	if !strings.Contains(body, "This notice is no longer open.") {
		t.Fatalf("second dismiss\n%s", excerpt(body))
	}
	if n := len(h.auditRecords(audit.DriftDismissed)); n != 1 {
		t.Fatalf("drift.dismissed recorded %d times", n)
	}
}

func TestOverwriteReapplyNotOpen(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.confirmDockerEdit()
	e := h.oneToolEdit() // watching: nothing was overwritten
	for _, action := range []string{"reapply", "dismiss"} {
		body := h.post(overwriteURL(e.ID, action), url.Values{}, http.StatusOK)
		if !strings.Contains(body, "This notice is no longer open.") {
			t.Fatalf("%s of a watched edit\n%s", action, excerpt(body))
		}
	}
	body := h.post("/drift/overwrite/x/reapply", url.Values{}, http.StatusOK)
	if !strings.Contains(body, "This notice is no longer open.") {
		t.Fatalf("bad id\n%s", excerpt(body))
	}
	if d := h.draftText(); d != "" {
		t.Fatalf("draft = %s, want none", d)
	}
}

func TestDriftPageShowsOverwriteGroup(t *testing.T) {
	h := newHarness(t)
	h.setup()
	v, _ := h.overwrite()
	e := h.oneToolEdit()
	title := "Docker overwrote your change from v" + strconv.FormatInt(v.ID, 10) + " in filter/DOCKER"
	body := h.get("/drift", http.StatusOK)
	if !strings.Contains(body, "Tool overwrote your edit") || !strings.Contains(body, title) ||
		!strings.Contains(body, "- "+userDockerRule) || !strings.Contains(body, "First seen") ||
		!strings.Contains(body, overwriteURL(e.ID, "reapply")) || !strings.Contains(body, overwriteURL(e.ID, "dismiss")) {
		t.Fatalf("operator view\n%s", excerpt(body))
	}
	if !strings.Contains(body, "when Docker restarted, or after a reboot") {
		t.Fatalf("the notice does not name a reboot as a cause\n%s", excerpt(body))
	}
	if i, j := strings.Index(body, "Tool overwrote your edit"), strings.Index(body, "Tool-owned changes"); i > j {
		t.Fatal("the overwrite group should come before the tool-owned changes")
	}
	bob := h.viewer()
	resp, err := bob.Get(h.ts.URL + "/drift")
	body = h.check(resp, err, http.StatusOK)
	if !strings.Contains(body, title) || strings.Contains(body, overwriteURL(e.ID, "reapply")) || strings.Contains(body, overwriteURL(e.ID, "dismiss")) {
		t.Fatalf("viewer view\n%s", excerpt(body))
	}
}

// Re-apply of an edit that deleted its chain deletes it again.
func TestOverwriteReapplyDeletedChain(t *testing.T) {
	h := newHarnessText(t, fixtureWithIsolation)
	h.setup()
	h.unlockDocker()
	h.post("/ruleset/filter/DOCKER-ISOLATION-STAGE-2/delete", url.Values{}, http.StatusOK)
	h.post("/draft/apply", url.Values{"comment": {"drop the chain"}, "timer": {"60"}, "ack_docker": {"1"}}, http.StatusOK)
	h.exec.mu.Lock()
	id := h.exec.pending.ApplyID
	h.exec.mu.Unlock()
	h.post("/apply/confirm", url.Values{"apply_id": {id}}, http.StatusOK)
	h.mutate(func(string) string { return fixtureWithIsolation }) // Docker re-creates the chain
	h.srv.ScanDrift(context.Background())
	e := h.oneToolEdit()
	if e.Status != store.ToolEditOverwritten {
		t.Fatalf("tool edit = %+v, want overwritten", e)
	}
	h.post(overwriteURL(e.ID, "reapply"), url.Values{}, http.StatusOK)
	d, err := h.st.GetDraft(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.ChangeSet.Changes) != 1 || d.ChangeSet.Changes[0].Op != rules.OpDelete || d.ChangeSet.Changes[0].Chain != "DOCKER-ISOLATION-STAGE-2" {
		t.Fatalf("draft = %+v, want the chain deleted", d.ChangeSet.Changes)
	}
}

func TestReapplyChain(t *testing.T) {
	live, err := rules.Parse("*filter\n:DOCKER - [0:0]\n-A DOCKER -d 198.51.100.2/32 -j ACCEPT\n-A DOCKER -d 198.51.100.3/32 -j ACCEPT\nCOMMIT\n")
	if err != nil {
		t.Fatal(err)
	}
	lc := live.Lookup("filter", "DOCKER")
	before := []string{"-d 198.51.100.2/32 -j ACCEPT"}
	after := []string{"-s 192.0.2.0/24 -j DROP", "-d 198.51.100.2/32 -j ACCEPT"}
	c, conflicts, err := ReapplyChain(lc, before, after)
	if err != nil || len(conflicts) != 0 {
		t.Fatalf("conflicts %v, err %v", conflicts, err)
	}
	want := []string{"-s 192.0.2.0/24 -j DROP", "-d 198.51.100.2/32 -j ACCEPT", "-d 198.51.100.3/32 -j ACCEPT"}
	if c.Name != "DOCKER" || !slices.Equal(rulesText(c), want) {
		t.Fatalf("chain %s = %q, want %q", c.Name, rulesText(c), want)
	}
	if len(lc.Rules) != 2 {
		t.Fatal("the live chain was changed")
	}
	if _, _, err := ReapplyChain(lc, before, []string{"-s 192.0.2.0/24 -j DROP\x00"}); err == nil {
		t.Fatal("an unparsable line should fail")
	}
}

// A rule both sides removed is agreement, not a conflict: it stays absent.
func TestReapplyChainIgnoresRemoveMissing(t *testing.T) {
	// The user removed X and added Y; Docker later dropped X (already gone in ours) and Y.
	live, err := rules.Parse("*filter\n:DOCKER - [0:0]\n-A DOCKER -d 198.51.100.2/32 -j ACCEPT\nCOMMIT\n")
	if err != nil {
		t.Fatal(err)
	}
	before := []string{"-d 198.51.100.2/32 -j ACCEPT", "-d 198.51.100.9/32 -j ACCEPT"}
	after := []string{"-s 192.0.2.0/24 -j DROP", "-d 198.51.100.2/32 -j ACCEPT"}
	c, conflicts, err := ReapplyChain(live.Lookup("filter", "DOCKER"), before, after)
	if err != nil || len(conflicts) != 0 || c == nil {
		t.Fatalf("chain %v, conflicts %+v, err %v", c, conflicts, err)
	}
	if got := rulesText(c); !slices.Equal(got, after) {
		t.Fatalf("chain = %q, want %q", got, after)
	}
}

// A later confirmed version that changes only unowned rules in the chain leaves an older
// tool edit's notice open: it took nothing of the edit over.
func TestUnownedEditKeepsToolEdit(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.unlockDocker()
	const dockerJump = "-A FORWARD -o br-1a2b3c4d5e6f -j DOCKER\n"
	h.post("/ruleset/filter/FORWARD/rules", url.Values{"mode": {"raw"}, "raw": {"-o br-1a2b3c4d5e6f -j DOCKER"}, "position": {"3"}}, http.StatusOK)
	h.post("/draft/apply", url.Values{"comment": {"route the new bridge"}, "timer": {"60"}, "ack_docker": {"1"}, "phrase": {RiskPhrase}}, http.StatusOK)
	h.exec.mu.Lock()
	if h.exec.pending == nil {
		h.exec.mu.Unlock()
		t.Fatal("the docker edit is not pending")
	}
	id := h.exec.pending.ApplyID
	h.exec.mu.Unlock()
	h.post("/apply/confirm", url.Values{"apply_id": {id}}, http.StatusOK)
	e := h.oneToolEdit()
	if e.Owner != "docker" || e.Table != "filter" || e.Chain != "FORWARD" || e.Status != store.ToolEditWatching {
		t.Fatalf("tool edit = %+v", e)
	}
	ctx := context.Background()
	h.mutate(func(s string) string { return strings.Replace(s, dockerJump, "", 1) })
	h.srv.ScanDrift(ctx)
	evs := h.openDrift()
	if len(evs) != 1 || evs[0].Scope != "overwrite:filter/FORWARD" {
		t.Fatalf("open drift = %+v, want the FORWARD notice", evs)
	}

	// A version that only adds an unowned rule to FORWARD.
	h.post("/ruleset/filter/FORWARD/rules", url.Values{"mode": {"form"}, "src": {"203.0.113.0/24"}, "target": {"DROP"}}, http.StatusOK)
	v := h.applyConfirm("drop the test net in FORWARD")
	if es := h.toolEdits(); len(es) != 1 {
		t.Fatalf("v%d recorded tool edits: %+v", v.ID, es)
	}
	if got, err := h.st.GetToolEdit(ctx, e.ID); err != nil || got.Status != store.ToolEditOverwritten || !slices.Equal(got.Added, e.Added) {
		t.Fatalf("old edit = %+v, %v", got, err)
	}
	h.srv.ScanDrift(ctx)
	if got := h.openDrift(); len(got) != 1 || got[0].ID != evs[0].ID {
		t.Fatalf("open drift = %+v, want event %d still open", got, evs[0].ID)
	}
}

// Adopting drift in a chain leaves an older tool edit's notice there open: Adopt takes in
// managed and hook drift only, never a tool's rules, so it takes nothing of the edit over.
func TestAdoptKeepsToolEdit(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.unlockDocker()
	const dockerJump = "-A FORWARD -o br-1a2b3c4d5e6f -j DOCKER\n"
	h.post("/ruleset/filter/FORWARD/rules", url.Values{"mode": {"raw"}, "raw": {"-o br-1a2b3c4d5e6f -j DOCKER"}, "position": {"3"}}, http.StatusOK)
	h.post("/draft/apply", url.Values{"comment": {"route the new bridge"}, "timer": {"60"}, "ack_docker": {"1"}, "phrase": {RiskPhrase}}, http.StatusOK)
	h.exec.mu.Lock()
	if h.exec.pending == nil {
		h.exec.mu.Unlock()
		t.Fatal("the docker edit is not pending")
	}
	id := h.exec.pending.ApplyID
	h.exec.mu.Unlock()
	h.post("/apply/confirm", url.Values{"apply_id": {id}}, http.StatusOK)
	e := h.oneToolEdit()
	if e.Chain != "FORWARD" || e.Status != store.ToolEditWatching {
		t.Fatalf("tool edit = %+v", e)
	}
	ctx := context.Background()
	// Docker drops the jump (a notice opens), and someone adds an unowned rule by hand.
	h.mutate(func(s string) string {
		return strings.Replace(s, dockerJump, "-A FORWARD -s 203.0.113.0/24 -j DROP\n", 1)
	})
	h.srv.ScanDrift(ctx)
	var notice store.DriftEvent
	for _, ev := range h.openDrift() {
		if ev.Scope == "overwrite:filter/FORWARD" {
			notice = ev
		}
	}
	if notice.ID == 0 {
		t.Fatalf("open drift = %+v, want the FORWARD notice", h.openDrift())
	}
	m := fpRE.FindStringSubmatch(h.get("/drift", http.StatusOK))
	if m == nil {
		t.Fatal("no fingerprint in the adopt form")
	}
	h.post("/drift/adopt", url.Values{"fp": {m[1]}, "comment": {"drop the test net, added by bob"}}, http.StatusOK)
	if v, err := h.st.LatestVersion(ctx); err != nil || v.Kind != store.KindDriftAdopt {
		t.Fatalf("latest version = %+v, %v", v, err)
	}
	if got, err := h.st.GetToolEdit(ctx, e.ID); err != nil || got.Status != store.ToolEditOverwritten || !slices.Equal(got.Added, e.Added) {
		t.Fatalf("old edit = %+v, %v", got, err)
	}
	h.srv.ScanDrift(ctx)
	if evs := h.openDrift(); len(evs) != 1 || evs[0].ID != notice.ID {
		t.Fatalf("open drift = %+v, want the FORWARD notice %d only", evs, notice.ID)
	}
}

// confirmToolChainEdit deletes rule 1 of table/chain (Docker unlocked), applies it with the
// docker acknowledgement and confirms it.
func (h *harness) confirmToolChainEdit(table, chain string) {
	h.t.Helper()
	h.unlockDocker()
	h.post("/ruleset/"+table+"/"+chain+"/rules/1/delete", url.Values{}, http.StatusOK)
	h.post("/draft/apply", url.Values{"comment": {"empty " + chain}, "timer": {"60"}, "ack_docker": {"1"}, "phrase": {RiskPhrase}}, http.StatusOK)
	h.exec.mu.Lock()
	if h.exec.pending == nil {
		h.exec.mu.Unlock()
		h.t.Fatalf("emptying %s/%s is not pending", table, chain)
	}
	id := h.exec.pending.ApplyID
	h.exec.mu.Unlock()
	h.post("/apply/confirm", url.Values{"apply_id": {id}}, http.StatusOK)
}

// Emptying a built-in chain is not deleting it: Re-apply drafts the empty chain again.
func TestOverwriteReapplyEmptiedBuiltinChain(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.confirmToolChainEdit("nat", "PREROUTING")
	e := h.oneToolEdit()
	if e.Table != "nat" || e.Chain != "PREROUTING" || len(e.After) != 0 || e.Deleted {
		t.Fatalf("tool edit = %+v", e)
	}
	h.mutate(func(string) string { return fixture }) // Docker puts its jump back
	h.srv.ScanDrift(context.Background())
	if e = h.oneToolEdit(); e.Status != store.ToolEditOverwritten {
		t.Fatalf("tool edit = %+v, want overwritten", e)
	}
	body := h.post(overwriteURL(e.ID, "reapply"), url.Values{}, http.StatusOK)
	if !strings.Contains(body, "Your change to nat/PREROUTING is in your draft") {
		t.Fatalf("no success flash\n%s", excerpt(body))
	}
	d, err := h.st.GetDraft(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.ChangeSet.Changes) != 1 {
		t.Fatalf("draft = %+v", d.ChangeSet.Changes)
	}
	ch := d.ChangeSet.Changes[0]
	if ch.Table != "nat" || ch.Chain != "PREROUTING" || ch.Op != rules.OpReplace || ch.Desired == nil || len(ch.Desired.Rules) != 0 {
		t.Fatalf("draft change = %+v", ch)
	}
}

// Emptying a user chain is not deleting it: Re-apply keeps the chain, empty.
func TestOverwriteReapplyEmptiedUserChain(t *testing.T) {
	h := newHarnessText(t, fixtureWithIsolation)
	h.setup()
	h.confirmToolChainEdit("filter", "DOCKER-ISOLATION-STAGE-2")
	e := h.oneToolEdit()
	if e.Chain != "DOCKER-ISOLATION-STAGE-2" || len(e.After) != 0 || e.Deleted {
		t.Fatalf("tool edit = %+v", e)
	}
	h.mutate(func(string) string { return fixtureWithIsolation })
	h.srv.ScanDrift(context.Background())
	if e = h.oneToolEdit(); e.Status != store.ToolEditOverwritten {
		t.Fatalf("tool edit = %+v, want overwritten", e)
	}
	h.post(overwriteURL(e.ID, "reapply"), url.Values{}, http.StatusOK)
	d, err := h.st.GetDraft(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.ChangeSet.Changes) != 1 {
		t.Fatalf("draft = %+v", d.ChangeSet.Changes)
	}
	ch := d.ChangeSet.Changes[0]
	if ch.Chain != "DOCKER-ISOLATION-STAGE-2" || ch.Op != rules.OpReplace || ch.Desired == nil || len(ch.Desired.Rules) != 0 {
		t.Fatalf("draft change = %+v, want the chain kept, empty", ch)
	}
}

// The edit came back live after the scan that reported it: nothing to draft.
func TestOverwriteReapplyAlreadyLive(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.overwrite()
	e := h.oneToolEdit()
	h.mutate(restoreUserDockerRule) // no scan yet: the notice is still open
	body := h.post(overwriteURL(e.ID, "reapply"), url.Values{}, http.StatusOK)
	if !strings.Contains(body, "Your change to filter/DOCKER is already live: there is nothing to re-apply.") {
		t.Fatalf("no flash\n%s", excerpt(body))
	}
	if d := h.draftText(); d != "" {
		t.Fatalf("draft = %s, want none", d)
	}
}

// A partial overwrite: the user's rule that is still live must not be drafted twice.
func TestReapplyChainKeepsRuleStillLive(t *testing.T) {
	live, err := rules.Parse("*filter\n:DOCKER - [0:0]\n-A DOCKER -s 192.0.2.2/32 -j DROP\n-A DOCKER -d 198.51.100.2/32 -j ACCEPT\n-A DOCKER -d 198.51.100.3/32 -j ACCEPT\nCOMMIT\n")
	if err != nil {
		t.Fatal(err)
	}
	before := []string{"-d 198.51.100.2/32 -j ACCEPT"}
	after := []string{"-s 192.0.2.1/32 -j DROP", "-s 192.0.2.2/32 -j DROP", "-d 198.51.100.2/32 -j ACCEPT"}
	c, conflicts, err := ReapplyChain(live.Lookup("filter", "DOCKER"), before, after)
	if err != nil || len(conflicts) != 0 {
		t.Fatalf("conflicts %v, err %v", conflicts, err)
	}
	want := []string{"-s 192.0.2.1/32 -j DROP", "-s 192.0.2.2/32 -j DROP", "-d 198.51.100.2/32 -j ACCEPT", "-d 198.51.100.3/32 -j ACCEPT"}
	if got := rulesText(c); !slices.Equal(got, want) {
		t.Fatalf("chain = %q, want %q", got, want)
	}
}

// reapplyLines runs ReapplyChain on a filter/DOCKER chain with the given live rules.
func reapplyLines(t *testing.T, before, after, live []string) []string {
	t.Helper()
	text := "*filter\n:DOCKER - [0:0]\n"
	for _, l := range live {
		text += "-A DOCKER " + l + "\n"
	}
	rs, err := rules.Parse(text + "COMMIT\n")
	if err != nil {
		t.Fatal(err)
	}
	c, conflicts, err := ReapplyChain(rs.Lookup("filter", "DOCKER"), before, after)
	if err != nil || len(conflicts) != 0 {
		t.Fatalf("conflicts %v, err %v", conflicts, err)
	}
	return rulesText(c)
}

// A tool rule live below a still-live user rule stays below the user's rules: the user's
// rule anchors it, so Docker's ACCEPT does not move above the user's DROPs.
func TestReapplyChainKeepsToolRuleAfterLiveUserRule(t *testing.T) {
	y1, y2 := "-s 192.0.2.1/32 -j DROP", "-s 192.0.2.2/32 -j DROP"
	z, own := "-d 198.51.100.3/32 -j ACCEPT", "-d 198.51.100.2/32 -j ACCEPT"
	got := reapplyLines(t, []string{own}, []string{y1, y2, own}, []string{y2, z, own})
	if want := []string{y1, y2, z, own}; !slices.Equal(got, want) {
		t.Fatalf("chain = %q, want %q", got, want)
	}
}

// Live has the user's rule twice: one copy is the user's (the first, anchoring A), the other
// was added since and is kept like any other change, so the result is live's order.
func TestReapplyChainDuplicateOrder(t *testing.T) {
	x, a := "-s 192.0.2.1/32 -j DROP", "-d 198.51.100.3/32 -j ACCEPT"
	got := reapplyLines(t, nil, []string{x}, []string{x, a, x})
	if want := []string{x, a, x}; !slices.Equal(got, want) {
		t.Fatalf("chain = %q, want %q", got, want)
	}
	// Live has it once: it is the user's copy, kept once, with A after it as live has it.
	got = reapplyLines(t, nil, []string{x}, []string{x, a})
	if want := []string{x, a}; !slices.Equal(got, want) {
		t.Fatalf("chain = %q, want %q", got, want)
	}
}
