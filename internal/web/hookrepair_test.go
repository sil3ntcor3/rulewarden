package web

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

const (
	inputHook   = "-A INPUT -j RW-INPUT\n"
	inputSSH    = "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n"
	inputCT     = "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
	inputRef    = "filter/INPUT→RW-INPUT"
	inputFront  = "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
	pausedCopy  = "rulewarden repaired this hook 3 times in 10 minutes; something keeps moving it (often Docker restarting containers). Repair is paused for this hook."
	repairRoute = "/drift/hooks/repair"
)

// moveHookDown moves the INPUT hook below the two rules after it, as Docker's restart might.
func moveHookDown(s string) string {
	s = strings.Replace(s, inputHook, "", 1)
	return strings.Replace(s, inputSSH, inputSSH+inputHook, 1)
}

// hookFirst puts the INPUT hook back first.
func hookFirst(s string) string {
	s = strings.Replace(s, inputHook, "", 1)
	return strings.Replace(s, inputCT, inputHook+inputCT, 1)
}

func (h *harness) onRepair(fn func(actor string, hooks []string) (*executor.Outcome, error)) {
	h.exec.mu.Lock()
	defer h.exec.mu.Unlock()
	h.exec.repairFn = fn
}

// repairWorks makes the fake executor put the INPUT hook back first.
func (h *harness) repairWorks() {
	h.onRepair(func(actor string, _ []string) (*executor.Outcome, error) {
		h.mutate(hookFirst)
		return &executor.Outcome{ApplyID: "repair-1", Actor: actor, Result: "hooks-repaired", At: time.Now(),
			Repairs: []executor.Repair{{Hook: inputRef, Parent: "INPUT", Wrong: "moved below 2 rules", Front: inputFront, Verified: true}}}, nil
	})
}

func (h *harness) repairCalls() []repairCall {
	h.exec.mu.Lock()
	defer h.exec.mu.Unlock()
	return append([]repairCall(nil), h.exec.repairCalls...)
}

func (h *harness) backoffCount(ref string) int {
	h.srv.backoff.mu.Lock()
	defer h.srv.backoff.mu.Unlock()
	return len(h.srv.backoff.times[ref])
}

func (h *harness) auditRecords(t audit.Type) []audit.Record {
	h.t.Helper()
	p, err := h.srv.Audit.List(context.Background(), audit.Filter{Types: []string{string(t)}, Limit: 100})
	if err != nil {
		h.t.Fatal(err)
	}
	return p.Records
}

func details(t *testing.T, r audit.Record) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.Details, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestScanRepairsHook(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.repairWorks()
	h.mutate(moveHookDown)
	h.srv.ScanDrift(context.Background())

	calls := h.repairCalls()
	if len(calls) != 1 || calls[0].actor != "drift-scan" || !reflect.DeepEqual(calls[0].hooks, []string{inputRef}) {
		t.Fatalf("repair calls = %+v", calls)
	}
	recs := h.auditRecords(audit.HookRepaired)
	if len(recs) != 1 || recs[0].ActorName != "drift-scan" || recs[0].Target != "filter/INPUT" {
		t.Fatalf("hook.repaired = %+v", recs)
	}
	want := map[string]any{"hook": inputRef, "parent": "INPUT", "wrong": "moved below 2 rules", "front": inputFront}
	if got := details(t, recs[0]); !reflect.DeepEqual(got, want) {
		t.Fatalf("details = %v, want %v", got, want)
	}
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("repaired hook left drift open: %+v", evs)
	}
	if n := h.auditCount(audit.DriftDetected); n != 0 {
		t.Fatalf("%d drift.detected events for a repaired hook", n)
	}
	if h.backoffCount(inputRef) != 1 {
		t.Fatalf("backoff count = %d", h.backoffCount(inputRef))
	}
}

func TestRepairOmitsEmptyFront(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.onRepair(func(actor string, _ []string) (*executor.Outcome, error) {
		h.mutate(hookFirst)
		return &executor.Outcome{Actor: actor, Result: "hooks-repaired", Repairs: []executor.Repair{{Hook: inputRef, Parent: "INPUT", Wrong: "missing", Verified: true}}}, nil
	})
	h.mutate(removeInputHook)
	// A missing hook is put back only on request.
	h.post(repairRoute, url.Values{"hook": {inputRef}}, http.StatusOK)
	recs := h.auditRecords(audit.HookRepaired)
	if len(recs) != 1 {
		t.Fatalf("hook.repaired = %+v", recs)
	}
	if d := details(t, recs[0]); len(d) != 3 || d["wrong"] != "missing" {
		t.Fatalf("details = %v", d)
	}
}

func TestScanRepairOff(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.repairWorks()
	if err := h.st.SetSetting(context.Background(), settingHookRepair, false, 0); err != nil {
		t.Fatal(err)
	}
	h.mutate(moveHookDown)
	h.srv.ScanDrift(context.Background())
	if calls := h.repairCalls(); len(calls) != 0 {
		t.Fatalf("repair called with the setting off: %+v", calls)
	}
	evs := h.openDrift()
	if len(evs) != 1 || evs[0].Scope != "hook:filter/INPUT" {
		t.Fatalf("open drift = %+v", evs)
	}
}

func TestScanBackoff(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.repairWorks()
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		h.mutate(moveHookDown)
		h.srv.ScanDrift(ctx)
		h.clk.advance(2 * time.Minute)
	}
	if n := len(h.repairCalls()); n != 3 {
		t.Fatalf("%d repair calls, want 3", n)
	}
	h.mutate(moveHookDown)
	h.srv.ScanDrift(ctx)
	if n := len(h.repairCalls()); n != 3 {
		t.Fatalf("4th scan within 10 minutes called repair (%d calls)", n)
	}
	if evs := h.openDrift(); len(evs) != 1 || evs[0].Scope != "hook:filter/INPUT" {
		t.Fatalf("paused hook should be open drift: %+v", evs)
	}
	body := html.UnescapeString(h.get("/drift", http.StatusOK))
	for _, want := range []string{pausedCopy, `action="` + repairRoute + `"`, `name="hook" value="` + inputRef + `"`, "Repair now"} {
		if !strings.Contains(body, want) {
			t.Fatalf("drift page lacks %q\n%s", want, excerpt(body))
		}
	}

	h.clk.advance(10 * time.Minute)
	h.srv.ScanDrift(ctx)
	if n := len(h.repairCalls()); n != 4 {
		t.Fatalf("repair did not resume after 10 minutes (%d calls)", n)
	}
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("drift still open after the repair: %+v", evs)
	}
	if body := h.get("/drift", http.StatusOK); strings.Contains(html.UnescapeString(body), pausedCopy) {
		t.Fatal("paused copy shown after repair resumed")
	}
}

func TestScanFailedCountsTowardBackoff(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	const reason = "the kernel rejected the repair; nothing was modified: exit status 1"
	h.onRepair(func(actor string, _ []string) (*executor.Outcome, error) {
		return &executor.Outcome{Actor: actor, Result: "failed", Reason: reason}, nil
	})
	h.mutate(moveHookDown)
	h.srv.ScanDrift(ctx)
	evs := h.openDrift()
	if len(evs) != 1 || !strings.Contains(evs[0].DiffText, "# note: repair failed: "+reason) {
		t.Fatalf("open drift = %+v", evs)
	}
	for i := 0; i < 2; i++ {
		h.clk.advance(time.Minute)
		h.srv.ScanDrift(ctx)
	}
	if n := len(h.repairCalls()); n != 3 {
		t.Fatalf("%d repair calls, want 3", n)
	}
	h.clk.advance(time.Minute)
	h.srv.ScanDrift(ctx)
	if n := len(h.repairCalls()); n != 3 {
		t.Fatalf("4th scan after 3 failures called repair (%d calls)", n)
	}
	if n := h.auditCount(audit.HookRepaired); n != 0 {
		t.Fatalf("%d hook.repaired events for failed repairs", n)
	}
}

func TestRepairNowClearsBackoff(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.repairWorks()
	for i := 0; i < 3; i++ {
		h.srv.backoff.Record(inputRef)
	}
	if !h.srv.backoff.Paused(inputRef) {
		t.Fatal("3 repairs should pause the hook")
	}
	h.mutate(moveHookDown)

	bob := h.viewer()
	resp, err := bob.PostForm(h.ts.URL+repairRoute, url.Values{"hook": {inputRef}})
	h.check(resp, err, http.StatusForbidden)
	if n := len(h.repairCalls()); n != 0 {
		t.Fatalf("viewer reached the executor (%d calls)", n)
	}

	h.post("/admin/reauth", url.Values{"password": {pw}, "next": {"/admin/users"}}, http.StatusOK)
	h.post("/admin/users/"+strconv.FormatInt(h.userID("bob"), 10)+"/role", url.Values{"role": {"operator"}}, http.StatusOK)
	bob = newClient(h) // a role change ends bob's sessions
	resp, err = bob.PostForm(h.ts.URL+"/login", url.Values{"username": {"bob"}, "password": {"granite-willow-copper-77"}})
	h.check(resp, err, http.StatusOK)
	resp, err = bob.PostForm(h.ts.URL+repairRoute, url.Values{"hook": {inputRef}})
	body := h.check(resp, err, http.StatusOK)
	calls := h.repairCalls()
	if len(calls) != 1 || calls[0].actor != "bob" || !reflect.DeepEqual(calls[0].hooks, []string{inputRef}) {
		t.Fatalf("repair calls = %+v", calls)
	}
	if h.srv.backoff.Paused(inputRef) {
		t.Fatal("Repair now should clear the backoff")
	}
	if !strings.Contains(html.UnescapeString(body), "put back first") {
		t.Fatalf("no success flash\n%s", excerpt(body))
	}
	recs := h.auditRecords(audit.HookRepaired)
	if len(recs) != 1 || recs[0].ActorName != "bob" || recs[0].ActorID != h.userID("bob") {
		t.Fatalf("hook.repaired = %+v", recs)
	}

	// A malformed hook is refused without reaching the executor.
	resp, err = bob.PostForm(h.ts.URL+repairRoute, url.Values{"hook": {"filter/INPUT"}})
	h.check(resp, err, http.StatusOK)
	if n := len(h.repairCalls()); n != 1 {
		t.Fatalf("malformed hook reached the executor (%d calls)", n)
	}
}

func TestScanDeclinedNotCounted(t *testing.T) {
	h := newHarness(t)
	h.setup()
	const note = inputRef + ": target chain RW-INPUT does not exist live"
	h.onRepair(func(actor string, _ []string) (*executor.Outcome, error) {
		return &executor.Outcome{Actor: actor, Result: "hooks-repaired", Notes: []string{note}}, nil
	})
	h.mutate(moveHookDown)
	h.srv.ScanDrift(context.Background())
	if n := len(h.repairCalls()); n != 1 {
		t.Fatalf("%d repair calls", n)
	}
	if n := h.auditCount(audit.HookRepaired); n != 0 {
		t.Fatalf("%d hook.repaired events for a declined hook", n)
	}
	if n := h.backoffCount(inputRef); n != 0 {
		t.Fatalf("declined hook counted toward backoff (%d)", n)
	}
	evs := h.openDrift()
	if len(evs) != 1 || evs[0].Scope != "hook:filter/INPUT" || !strings.Contains(evs[0].DiffText, "# note: "+note+"\n") {
		t.Fatalf("open drift = %+v", evs)
	}
	if body := html.UnescapeString(h.get("/drift", http.StatusOK)); !strings.Contains(body, "note: "+note) {
		t.Fatalf("drift page lacks the note\n%s", excerpt(body))
	}
}

func TestScanRepairPendingRace(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.onRepair(func(string, []string) (*executor.Outcome, error) {
		return nil, &executor.Error{Code: executor.CodePending, Message: "apply a1 by alice is awaiting confirmation"}
	})
	h.mutate(moveHookDown)
	h.srv.ScanDrift(context.Background())
	if n := len(h.repairCalls()); n != 1 {
		t.Fatalf("%d repair calls", n)
	}
	if n := h.auditCount(audit.HookRepaired); n != 0 {
		t.Fatalf("%d hook.repaired events after an executor error", n)
	}
	if n := h.backoffCount(inputRef); n != 0 {
		t.Fatalf("executor error counted toward backoff (%d)", n)
	}
	// The apply that started owns the kernel now: this scan records no drift.
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("open drift = %+v", evs)
	}
	if n := h.auditCount(audit.DriftDetected); n != 0 {
		t.Fatalf("%d drift.detected events while an apply was starting", n)
	}
}

func TestScanLeavesLowerHookAsDrift(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.repairWorks()
	ctx := context.Background()
	// The confirmed version has the hook third in INPUT; live has it first.
	if _, err := h.st.InsertVersion(ctx, store.NewVersion{ParentID: 1, Kind: store.KindDriftAdopt, Status: store.StatusConfirmed,
		SnapshotText: moveHookDown(fixture), Comment: "hook third", AuthorID: h.userID("alice")}); err != nil {
		t.Fatal(err)
	}
	h.srv.ScanDrift(ctx)
	if calls := h.repairCalls(); len(calls) != 0 {
		t.Fatalf("a hook confirmed below position 1 was repaired: %+v", calls)
	}
	if evs := h.openDrift(); len(evs) != 1 || !strings.HasSuffix(evs[0].Scope, ":filter/INPUT") {
		t.Fatalf("open drift = %+v", evs)
	}
}

func TestHookRepairSettingStepUp(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	if !h.srv.hookRepairOn(ctx) {
		t.Fatal("hook repair should default to on")
	}
	if body := h.get("/admin/settings", http.StatusOK); !strings.Contains(body, `action="/admin/settings/hook-repair"`) {
		t.Fatalf("settings page lacks the hook repair form\n%s", excerpt(body))
	}
	h.clk.advance(11 * time.Minute)
	body := html.UnescapeString(h.post("/admin/settings/hook-repair", url.Values{}, http.StatusOK))
	if !strings.Contains(body, "Confirm it's you first") {
		t.Fatalf("no step-up flash\n%s", excerpt(body))
	}
	if !h.srv.hookRepairOn(ctx) || h.auditCount(audit.SettingsChanged) != 0 {
		t.Fatal("setting changed without step-up")
	}

	for i := 0; i < 3; i++ {
		h.srv.backoff.Record(inputRef)
	}
	h.post("/admin/reauth", url.Values{"password": {pw}, "next": {"/admin/settings"}}, http.StatusOK)
	h.post("/admin/settings/hook-repair", url.Values{}, http.StatusOK)
	if h.srv.hookRepairOn(ctx) {
		t.Fatal("setting still on")
	}
	recs := h.auditRecords(audit.SettingsChanged)
	if len(recs) != 1 || recs[0].Target != settingHookRepair {
		t.Fatalf("settings.changed = %+v", recs)
	}
	if d := details(t, recs[0]); !reflect.DeepEqual(d, map[string]any{"old": true, "new": false}) {
		t.Fatalf("details = %v", d)
	}
	if h.srv.backoff.Paused(inputRef) {
		t.Fatal("toggling the setting should clear the backoff")
	}
	h.post("/admin/settings/hook-repair", url.Values{"enabled": {"1"}}, http.StatusOK)
	if !h.srv.hookRepairOn(ctx) {
		t.Fatal("setting not back on")
	}
}

func TestDriftPageRecentRepair(t *testing.T) {
	h := newHarness(t)
	h.setup()
	if body := h.get("/drift", http.StatusOK); strings.Contains(body, "Recent hook repairs") {
		t.Fatal("recent repairs shown before any repair")
	}
	h.repairWorks()
	h.mutate(moveHookDown)
	h.srv.ScanDrift(context.Background())
	recs := h.auditRecords(audit.HookRepaired)
	if len(recs) != 1 {
		t.Fatalf("hook.repaired = %+v", recs)
	}
	body := html.UnescapeString(h.get("/drift", http.StatusOK))
	for _, want := range []string{"Recent hook repairs", inputRef, recs[0].TS.UTC().Format("2006-01-02 15:04:05 UTC"), `href="/audit?q=hook.repaired"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("drift page lacks %q\n%s", want, excerpt(body))
		}
	}
}

func TestBackoffClearsOnAdopt(t *testing.T) {
	h := newHarness(t)
	h.setup()
	if err := h.st.SetSetting(context.Background(), settingHookRepair, false, 0); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		h.srv.backoff.Record(inputRef)
	}
	h.mutate(moveHookDown)
	h.srv.ScanDrift(context.Background())
	m := fpRE.FindStringSubmatch(h.get("/drift", http.StatusOK))
	if m == nil {
		t.Fatal("no fingerprint")
	}
	h.post("/drift/adopt", url.Values{"fp": {m[1]}, "comment": {"hook moved on purpose"}}, http.StatusOK)
	if h.srv.backoff.Paused(inputRef) {
		t.Fatal("adopting the hook's drift should clear its backoff")
	}
}

func TestRepairBackoff(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	b := &repairBackoff{now: func() time.Time { return now }}
	for i := 0; i < 3; i++ {
		if b.Paused("a") {
			t.Fatalf("paused after %d repairs", i)
		}
		b.Record("a")
		if i < 2 {
			now = now.Add(4 * time.Minute)
		}
	}
	// Repairs at 0, 4 and 8 minutes.
	now = now.Add(time.Minute) // 9 minutes: all 3 within the window
	if !b.Paused("a") {
		t.Fatal("not paused after 3 repairs within 10 minutes")
	}
	now = now.Add(time.Minute) // 10 minutes: the first one has left the window
	if b.Paused("a") {
		t.Fatal("paused with only 2 repairs in the last 10 minutes")
	}
	b.Record("b")
	b.Clear("a")
	if b.Paused("a") || len(b.times["b"]) != 1 {
		t.Fatal("Clear touched the wrong hook")
	}
	b.ClearAll()
	if len(b.times) != 0 {
		t.Fatal("ClearAll left entries")
	}
}

func TestBackoffClearsOnDiscard(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	if err := h.st.SetSetting(ctx, settingHookRepair, false, 0); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		h.srv.backoff.Record(inputRef)
	}
	h.mutate(moveHookDown)
	h.srv.ScanDrift(ctx)
	h.post("/drift/discard", url.Values{}, http.StatusOK)
	h.post("/draft/apply", url.Values{"comment": {"discard"}, "timer": {"60"}}, http.StatusOK)
	h.exec.mu.Lock()
	pending := h.exec.pending
	h.exec.mu.Unlock()
	if pending == nil {
		t.Fatal("discard apply not pending")
	}
	if !h.srv.backoff.Paused(inputRef) {
		t.Fatal("backoff cleared before the discard was confirmed")
	}
	h.post("/apply/confirm", url.Values{"apply_id": {pending.ApplyID}}, http.StatusOK)
	h.srv.ScanDrift(ctx)
	all, _ := h.st.ListDriftEvents(ctx, store.DriftFilter{})
	if len(all) != 1 || all[0].Resolution != store.DriftDiscarded {
		t.Fatalf("events = %+v", all)
	}
	if h.srv.backoff.Paused(inputRef) {
		t.Fatal("discarding the hook's drift should clear its backoff")
	}
}

func TestScanRescanFailsRecordsNoDrift(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.onRepair(func(actor string, _ []string) (*executor.Outcome, error) {
		h.mutate(hookFirst)
		h.exec.mu.Lock()
		h.exec.snapshotErr = errors.New("executor busy")
		h.exec.mu.Unlock()
		return &executor.Outcome{Actor: actor, Result: "hooks-repaired",
			Repairs: []executor.Repair{{Hook: inputRef, Parent: "INPUT", Wrong: "moved below 2 rules", Front: inputFront, Verified: true}}}, nil
	})
	h.mutate(moveHookDown)
	h.srv.ScanDrift(context.Background())
	if n := h.auditCount(audit.HookRepaired); n != 1 {
		t.Fatalf("%d hook.repaired events", n)
	}
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("a repaired hook was recorded as drift when the rescan failed: %+v", evs)
	}
	if n := h.auditCount(audit.DriftDetected); n != 0 {
		t.Fatalf("%d drift.detected events for a repaired hook", n)
	}
}

func TestScanWebDeclinedNoted(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.repairWorks()
	// RW-INPUT is gone live, and with it the jump into it.
	h.mutate(func(s string) string {
		for _, l := range []string{":RW-INPUT - [0:0]\n", "-A RW-INPUT -s 203.0.113.0/24 -j DROP\n", inputHook} {
			s = strings.Replace(s, l, "", 1)
		}
		return s
	})
	h.srv.ScanDrift(context.Background())
	if calls := h.repairCalls(); len(calls) != 0 {
		t.Fatalf("a hook web declines reached the executor: %+v", calls)
	}
	const note = "# note: " + inputRef + ": target chain RW-INPUT does not exist live"
	var found bool
	for _, ev := range h.openDrift() {
		if strings.HasSuffix(ev.Scope, ":filter/INPUT") {
			found = strings.Contains(ev.DiffText, note+"\n")
		}
	}
	if !found {
		t.Fatalf("no INPUT drift event with the note: %+v", h.openDrift())
	}
	body := html.UnescapeString(h.get("/drift", http.StatusOK))
	if strings.Count(body, "note: "+inputRef+": target chain RW-INPUT does not exist live") != 1 {
		t.Fatalf("drift page should show the note once\n%s", excerpt(body))
	}
}

// Once the executor has answered, the repair is audited and the scan's drift recorded even
// if the caller's context ends.
func TestRepairAuditedAfterCancel(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.onRepair(func(actor string, _ []string) (*executor.Outcome, error) {
		h.mutate(hookFirst)
		cancel() // the request ends while the executor works
		return &executor.Outcome{Actor: actor, Result: "hooks-repaired",
			Repairs: []executor.Repair{{Hook: inputRef, Parent: "INPUT", Wrong: "moved below 2 rules", Front: inputFront, Verified: true}}}, nil
	})
	h.mutate(func(s string) string { return moveHookDown(addHandRule(s)) })
	h.srv.ScanDrift(ctx)
	if n := h.auditCount(audit.HookRepaired); n != 1 {
		t.Fatalf("%d hook.repaired events after the context ended", n)
	}
	// The hand-made rule is still drift after the repair, and is recorded.
	if evs := h.openDrift(); len(evs) != 1 || evs[0].Scope != "managed:filter/INPUT" {
		t.Fatalf("open drift = %+v", evs)
	}
}

// removeInputHook deletes the INPUT hook, as the runbook's emergency unhook does.
func removeInputHook(s string) string { return strings.Replace(s, inputHook, "", 1) }

const missingNote = "# note: " + inputRef + ": hook is missing entirely; not re-inserted automatically (it may have been removed on purpose, e.g. the emergency unhook). Use Repair now to put it back."

// inputEvent returns the open drift event of filter/INPUT, or fails.
func (h *harness) inputEvent() store.DriftEvent {
	h.t.Helper()
	for _, ev := range h.openDrift() {
		if strings.HasSuffix(ev.Scope, ":filter/INPUT") {
			return ev
		}
	}
	h.t.Fatalf("no open filter/INPUT drift: %+v", h.openDrift())
	return store.DriftEvent{}
}

// The emergency unhook (runbook §1.1) must hold: a hook with no live copy anywhere is not put
// back by the scan, only by Repair now.
func TestScanDoesNotReinsertMissingHook(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.repairWorks()
	h.mutate(removeInputHook)
	h.srv.ScanDrift(context.Background())
	h.srv.ScanDrift(context.Background())
	if calls := h.repairCalls(); len(calls) != 0 {
		t.Fatalf("the scan asked to re-insert a deleted hook: %+v", calls)
	}
	if ev := h.inputEvent(); !strings.Contains(ev.DiffText, missingNote+"\n") {
		t.Fatalf("drift lacks the note:\n%s", ev.DiffText)
	}
	body := html.UnescapeString(h.get("/drift", http.StatusOK))
	for _, want := range []string{strings.TrimPrefix(missingNote, "# "), `action="` + repairRoute + `"`, `name="hook" value="` + inputRef + `"`, "Repair now"} {
		if !strings.Contains(body, want) {
			t.Fatalf("drift page lacks %q\n%s", want, excerpt(body))
		}
	}
	if strings.Contains(body, pausedCopy) {
		t.Fatal("a missing hook is not paused")
	}
	// Repair now still puts it back.
	h.onRepair(func(actor string, _ []string) (*executor.Outcome, error) {
		h.mutate(func(s string) string { return strings.Replace(s, inputCT, inputHook+inputCT, 1) })
		return &executor.Outcome{Actor: actor, Result: "hooks-repaired", Repairs: []executor.Repair{{Hook: inputRef, Parent: "INPUT", Wrong: "missing", Verified: true}}}, nil
	})
	h.post(repairRoute, url.Values{"hook": {inputRef}}, http.StatusOK)
	if calls := h.repairCalls(); len(calls) != 1 || calls[0].actor != "alice" {
		t.Fatalf("repair calls = %+v", calls)
	}
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("drift open after Repair now: %+v", evs)
	}
}

// After a reboot without Docker's chains the FORWARD hook sits in FORWARD (ADR-0004); once
// DOCKER-USER is back the hook is missing there but has a live copy, so the scan moves it.
func TestScanRepairsRebootStray(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	const fwdRef = "filter/DOCKER-USER→RW-FORWARD"
	hooked := func(s string) string {
		s = strings.Replace(s, ":RW-INPUT - [0:0]\n", ":RW-INPUT - [0:0]\n:RW-FORWARD - [0:0]\n", 1)
		return strings.Replace(s, "-A DOCKER-USER -j RETURN\n", "-A DOCKER-USER -j RW-FORWARD\n-A DOCKER-USER -j RETURN\n", 1)
	}
	if _, err := h.st.InsertVersion(ctx, store.NewVersion{ParentID: 1, Kind: store.KindDriftAdopt, Status: store.StatusConfirmed,
		SnapshotText: hooked(fixture), Comment: "forward hook", AuthorID: h.userID("alice")}); err != nil {
		t.Fatal(err)
	}
	stray := func(s string) string {
		s = hooked(s)
		s = strings.Replace(s, "-A DOCKER-USER -j RW-FORWARD\n", "", 1)
		return strings.Replace(s, "-A FORWARD -j DOCKER-USER\n", "-A FORWARD -j RW-FORWARD\n-A FORWARD -j DOCKER-USER\n", 1)
	}
	h.mutate(stray)
	h.onRepair(func(actor string, _ []string) (*executor.Outcome, error) {
		h.mutate(func(string) string { return hooked(fixture) })
		return &executor.Outcome{Actor: actor, Result: "hooks-repaired",
			Repairs: []executor.Repair{{Hook: fwdRef, Parent: "DOCKER-USER", Wrong: "in FORWARD instead of DOCKER-USER", Front: "-j RETURN", Verified: true}}}, nil
	})
	h.srv.ScanDrift(ctx)
	if calls := h.repairCalls(); len(calls) != 1 || !reflect.DeepEqual(calls[0].hooks, []string{fwdRef}) {
		t.Fatalf("repair calls = %+v", calls)
	}
	if evs := h.openDrift(); len(evs) != 0 {
		t.Fatalf("open drift = %+v", evs)
	}
}

// A repair the kernel took but the executor could not verify is still audited.
func TestScanAuditsUnverifiedRepair(t *testing.T) {
	h := newHarness(t)
	h.setup()
	const reason = "filter/INPUT: RW-INPUT is not first exactly once after the repair"
	h.onRepair(func(actor string, _ []string) (*executor.Outcome, error) {
		return &executor.Outcome{Actor: actor, Result: "failed", Reason: reason,
			Repairs: []executor.Repair{{Hook: inputRef, Parent: "INPUT", Wrong: "moved below 2 rules", Front: inputFront}}}, nil
	})
	h.mutate(moveHookDown)
	h.srv.ScanDrift(context.Background())
	recs := h.auditRecords(audit.HookRepaired)
	if len(recs) != 1 || recs[0].ActorName != "drift-scan" || recs[0].Target != "filter/INPUT" {
		t.Fatalf("hook.repaired = %+v", recs)
	}
	want := map[string]any{"hook": inputRef, "parent": "INPUT", "wrong": "moved below 2 rules", "front": inputFront, "verified": false, "reason": reason}
	if got := details(t, recs[0]); !reflect.DeepEqual(got, want) {
		t.Fatalf("details = %v, want %v", got, want)
	}
	if n := h.backoffCount(inputRef); n != 1 {
		t.Fatalf("backoff count = %d, want 1", n)
	}
	if ev := h.inputEvent(); !strings.Contains(ev.DiffText, "# note: repair failed: "+reason+"\n") {
		t.Fatalf("drift lacks the failure note:\n%s", ev.DiffText)
	}
}

// A repair cut short by an executor restart is audited once, as unverified.
func TestInterruptedRepairAuditedOnce(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	t0 := time.Now().UTC()
	interrupted := executor.RepairInterrupted + ": " + inputRef
	unreadable := executor.RepairInterrupted + " (unreadable record: corrupt journal)"
	h.exec.mu.Lock()
	h.exec.recent = []executor.Outcome{
		{ApplyID: "i2", Actor: "hook-repair", Result: "failed", Reason: unreadable, At: t0.Add(2 * time.Second)},
		{ApplyID: "i1", Actor: "bob", Result: "failed", Reason: interrupted, At: t0.Add(time.Second)},
		{ApplyID: "f1", Actor: "drift-scan", Result: "failed", Reason: "the kernel rejected the repair; nothing was modified: exit status 1", At: t0},
	}
	h.exec.mu.Unlock()
	h.srv.Reconcile(ctx)
	h.srv.Reconcile(ctx)
	recs := h.auditRecords(audit.HookRepaired)
	if len(recs) != 2 {
		t.Fatalf("hook.repaired = %+v", recs)
	}
	byActor := map[string]audit.Record{}
	for _, r := range recs {
		byActor[r.ActorName] = r
	}
	if r := byActor["bob"]; r.Target != "filter/INPUT" ||
		!reflect.DeepEqual(details(t, r), map[string]any{"hook": inputRef, "verified": false, "reason": interrupted}) {
		t.Fatalf("interrupted = %+v (%v)", r, string(r.Details))
	}
	if r := byActor["hook-repair"]; r.Target != "i2" ||
		!reflect.DeepEqual(details(t, r), map[string]any{"verified": false, "reason": unreadable}) {
		t.Fatalf("unreadable = %+v (%v)", r, string(r.Details))
	}
	if n := h.auditCount(audit.PersistRestoreFail); n != 0 {
		t.Fatalf("%d persist restore failures for hook repairs", n)
	}
}

// Notes the executor gives without a hook prefix belong to every hook it was asked about.
func TestRepairRefLessNote(t *testing.T) {
	h := newHarness(t)
	h.setup()
	const note = "nothing has been confirmed yet, so there are no hooks to repair"
	h.onRepair(func(actor string, _ []string) (*executor.Outcome, error) {
		return &executor.Outcome{Actor: actor, Result: "hooks-repaired", Notes: []string{note}}, nil
	})
	h.mutate(moveHookDown)
	h.srv.ScanDrift(context.Background())
	if ev := h.inputEvent(); !strings.Contains(ev.DiffText, "# note: "+note+"\n") {
		t.Fatalf("drift lacks the note:\n%s", ev.DiffText)
	}
	body := html.UnescapeString(h.post(repairRoute, url.Values{"hook": {inputRef}}, http.StatusOK))
	if !strings.Contains(body, "Not repaired: "+note+".") || strings.Contains(body, "Nothing to repair.") {
		t.Fatalf("flash should carry the note\n%s", excerpt(body))
	}
}

// A paused hook keeps the note of its last failed repair.
func TestPausedHookKeepsFailureNote(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	const reason = "the kernel rejected the repair; nothing was modified: exit status 1"
	h.onRepair(func(actor string, _ []string) (*executor.Outcome, error) {
		return &executor.Outcome{Actor: actor, Result: "failed", Reason: reason}, nil
	})
	h.mutate(moveHookDown)
	for i := 0; i < 4; i++ {
		h.srv.ScanDrift(ctx)
		h.clk.advance(time.Minute)
	}
	if n := len(h.repairCalls()); n != 3 {
		t.Fatalf("%d repair calls, want 3", n)
	}
	if ev := h.inputEvent(); !strings.Contains(ev.DiffText, "# note: repair failed: "+reason+"\n") {
		t.Fatalf("paused hook lost its failure note:\n%s", ev.DiffText)
	}
	if body := html.UnescapeString(h.get("/drift", http.StatusOK)); !strings.Contains(body, pausedCopy) || !strings.Contains(body, "note: repair failed: "+reason) {
		t.Fatalf("drift page lacks the paused copy or the note\n%s", excerpt(body))
	}
	// The failure goes with the backoff entry.
	h.srv.backoff.Clear(inputRef)
	if f := h.srv.backoff.Failure(inputRef); f != "" {
		t.Fatalf("failure kept after Clear: %q", f)
	}
}

// A long executor reason is shortened so the flash cookie is not dropped.
func TestRepairNowFlashTruncated(t *testing.T) {
	h := newHarness(t)
	h.setup()
	reason := strings.Repeat("é", 400) // 800 bytes
	h.onRepair(func(actor string, _ []string) (*executor.Outcome, error) {
		return &executor.Outcome{Actor: actor, Result: "failed", Reason: reason}, nil
	})
	h.mutate(moveHookDown)
	body := html.UnescapeString(h.post(repairRoute, url.Values{"hook": {inputRef}}, http.StatusOK))
	if !strings.Contains(body, "Repair failed: ééé") || !strings.Contains(body, "…") {
		t.Fatalf("no flash for a long reason\n%s", excerpt(body))
	}
}

func TestFlashFit(t *testing.T) {
	for _, body := range []string{"short", strings.Repeat("a", 600), strings.Repeat("é", 300), strings.Repeat("€", 200)} {
		got := flashFit("Repair failed: ", body, ".")
		if len(got) > maxFlash || !utf8.ValidString(got) || flashDecode(flashEncode(got)) != got {
			t.Fatalf("flashFit(%d bytes) = %d bytes, valid %v", len(body), len(got), utf8.ValidString(got))
		}
		if len(body) < 100 && got != "Repair failed: "+body+"." {
			t.Fatalf("short body changed: %q", got)
		}
	}
}

// The "Recent hook repairs" line doesn't claim an unverified repair put the hook back.
func TestDriftPageRecentUnverifiedRepair(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.exec.mu.Lock()
	h.exec.recent = []executor.Outcome{{ApplyID: "i1", Actor: "hook-repair", Result: "failed",
		Reason: executor.RepairInterrupted + " (unreadable record: corrupt journal)", At: time.Now().UTC()}}
	h.exec.mu.Unlock()
	h.srv.Reconcile(context.Background())
	body := html.UnescapeString(h.get("/drift", http.StatusOK))
	if strings.Contains(body, "was put back first") || !strings.Contains(body, "Recent hook repairs: a hook repair could not be verified") {
		t.Fatalf("recent line wrong\n%s", excerpt(body))
	}
	h.repairWorks()
	h.onRepair(func(actor string, _ []string) (*executor.Outcome, error) {
		return &executor.Outcome{Actor: actor, Result: "failed", Reason: "read-back failed",
			Repairs: []executor.Repair{{Hook: inputRef, Parent: "INPUT", Wrong: "moved below 2 rules"}}}, nil
	})
	h.mutate(moveHookDown)
	h.clk.advance(time.Second)
	h.srv.ScanDrift(context.Background())
	body = html.UnescapeString(h.get("/drift", http.StatusOK))
	if !strings.Contains(body, "Recent hook repairs: the repair of <code>"+inputRef+"</code> could not be verified") {
		t.Fatalf("recent line wrong\n%s", excerpt(body))
	}
}
