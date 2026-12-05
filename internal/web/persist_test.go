package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
)

func (h *harness) persistStatus(detected bool, file string, confirmed bool) {
	h.exec.mu.Lock()
	defer h.exec.mu.Unlock()
	h.exec.status = executor.Status{PersistMode: executor.PersistNetfilter, PersistDetected: detected, PersistFile: file, HasConfirmed: confirmed}
}

func (h *harness) auditCount(t audit.Type) int {
	h.t.Helper()
	p, err := h.srv.Audit.List(context.Background(), audit.Filter{Types: []string{string(t)}, Limit: 100})
	if err != nil {
		h.t.Fatal(err)
	}
	return p.Total
}

func TestPersistNoticeFor(t *testing.T) {
	nf := executor.PersistNetfilter
	cases := []struct {
		name    string
		st      *executor.Status
		want    string
		err     bool
		rewrite bool
	}{
		{"nil", nil, "", false, false},
		{"mode none", &executor.Status{PersistMode: executor.PersistNone, HasConfirmed: true}, "", false, false},
		{"not installed, nothing confirmed", &executor.Status{PersistMode: nf}, "", false, false},
		{"not installed", &executor.Status{PersistMode: nf, HasConfirmed: true}, "will not survive a reboot", false, false},
		{"intact", &executor.Status{PersistMode: nf, PersistDetected: true, PersistFile: "intact", HasConfirmed: true}, "", false, false},
		{"saved by hand", &executor.Status{PersistMode: nf, PersistDetected: true, PersistFile: "foreign", HasConfirmed: true}, "changed outside rulewarden", true, true},
		{"edited", &executor.Status{PersistMode: nf, PersistDetected: true, PersistFile: "modified"}, "changed outside rulewarden", true, false},
		{"missing", &executor.Status{PersistMode: nf, PersistDetected: true, PersistFile: "missing", HasConfirmed: true}, "is missing", false, true},
		{"missing, nothing confirmed", &executor.Status{PersistMode: nf, PersistDetected: true, PersistFile: "missing"}, "", false, false},
		{"unreadable", &executor.Status{PersistMode: nf, PersistDetected: true, PersistFile: "unreadable"}, "can't read", true, false},
	}
	for _, tc := range cases {
		n := persistNoticeFor(tc.st)
		if tc.want == "" {
			if n != nil {
				t.Errorf("%s: unexpected notice %+v", tc.name, n)
			}
			continue
		}
		if n == nil || !strings.Contains(n.Text, tc.want) || n.Error != tc.err || n.Rewrite != tc.rewrite {
			t.Errorf("%s: notice = %+v", tc.name, n)
		}
	}
}

func TestPersistedNote(t *testing.T) {
	for _, tc := range []struct {
		o    *executor.Outcome
		want string
	}{
		{nil, ""},
		{&executor.Outcome{}, ""},
		{&executor.Outcome{Persisted: true}, " Saved for reboot."},
		{&executor.Outcome{Persisted: true, Notes: []string{"a", "b"}}, "with 2 rule(s) left out"},
		{&executor.Outcome{Notes: []string{"disk full"}}, "Not saved for reboot: disk full."},
	} {
		if got := persistedNote(tc.o); (tc.want == "" && got != "") || !strings.Contains(got, tc.want) {
			t.Errorf("persistedNote(%+v) = %q", tc.o, got)
		}
	}
}

func TestBootFileBannerAndRewrite(t *testing.T) {
	h := newHarness(t)
	h.setup()
	if body := h.get("/", http.StatusOK); strings.Contains(body, "Boot file") {
		t.Fatal("no banner expected with persistence off")
	}
	h.persistStatus(false, "", true)
	body := h.get("/", http.StatusOK)
	if !strings.Contains(body, "will not survive a reboot") || !strings.Contains(body, "How to fix") {
		t.Fatalf("not-installed banner missing\n%s", body[:min(len(body), 3000)])
	}
	if body := h.get("/admin/settings", http.StatusOK); !strings.Contains(body, "debconf-set-selections") || strings.Contains(body, "Rewrite the boot file") {
		t.Fatalf("settings should show install steps and no rewrite\n%s", excerpt(body))
	}
	if body := h.post("/admin/persist/rewrite", url.Values{}, http.StatusOK); !strings.Contains(body, "was not rewritten") {
		t.Fatalf("rewrite without the package\n%s", excerpt(body))
	}

	// Someone ran "netfilter-persistent save".
	h.persistStatus(true, "foreign", true)
	body = h.get("/", http.StatusOK)
	if !strings.Contains(body, "banner-error") || !strings.Contains(body, "netfilter-persistent save") || !strings.Contains(body, "Fix it") {
		t.Fatalf("foreign-file banner missing\n%s", body[:min(len(body), 3000)])
	}
	if body := h.get("/admin/settings", http.StatusOK); !strings.Contains(body, "Rewrite the boot file") || !strings.Contains(body, "foreign") {
		t.Fatalf("settings\n%s", excerpt(body))
	}
	body = h.post("/admin/persist/rewrite", url.Values{}, http.StatusOK)
	if !strings.Contains(body, "holds the last confirmed state again") || strings.Contains(body, "banner-error") {
		t.Fatalf("after rewrite\n%s", excerpt(body))
	}
	if n := h.auditCount(audit.PersistRewritten); n != 1 {
		t.Fatalf("%d rewrite audit events", n)
	}
}

func TestAdoptPersistsOrRefuses(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	h.persistStatus(true, "intact", true)
	h.mutate(addHandRule)
	h.srv.ScanDrift(ctx)
	m := fpRE.FindStringSubmatch(h.get("/drift", http.StatusOK))
	if m == nil {
		t.Fatal("no fingerprint")
	}
	before, _ := h.st.LatestVersion(ctx)

	// The executor sees a different live state than the one reviewed: nothing is recorded.
	h.exec.mu.Lock()
	h.exec.persistErr = &executor.Error{Code: executor.CodeConflict, Message: "changed"}
	h.exec.mu.Unlock()
	if body := h.post("/drift/adopt", url.Values{"fp": {m[1]}, "comment": {"bob's app"}}, http.StatusOK); !strings.Contains(body, "changed while you were reviewing") {
		t.Fatalf("conflict\n%s", excerpt(body))
	}
	h.exec.mu.Lock()
	h.exec.persistErr = errors.New("socket closed")
	h.exec.mu.Unlock()
	if body := h.post("/drift/adopt", url.Values{"fp": {m[1]}, "comment": {"bob's app"}}, http.StatusOK); !strings.Contains(body, "Not adopted") {
		t.Fatalf("executor error\n%s", excerpt(body))
	}
	if v, _ := h.st.LatestVersion(ctx); v.ID != before.ID || len(h.openDrift()) != 1 {
		t.Fatal("a refused adopt must not record a version or resolve the drift")
	}

	h.exec.mu.Lock()
	h.exec.persistErr = nil
	h.exec.mu.Unlock()
	if body := h.post("/drift/adopt", url.Values{"fp": {m[1]}, "comment": {"bob's app"}}, http.StatusOK); !strings.Contains(body, "Saved for reboot") {
		t.Fatalf("adopt\n%s", excerpt(body))
	}
	if h.exec.persisted != 1 {
		t.Fatalf("persist called %d times", h.exec.persisted)
	}
}

func TestStartupRestoreIsAuditedOnce(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	t0 := time.Now().UTC()
	h.exec.mu.Lock()
	h.exec.recent = []executor.Outcome{
		{ApplyID: "r2", Actor: "executor", Result: "failed", Reason: "start-up restore: nope", At: t0.Add(2 * time.Second)},
		{ApplyID: "r1", Actor: "executor", Result: "restored", Reason: "rulewarden's chains were missing at start-up", At: t0.Add(time.Second)},
		{ApplyID: "a1", Actor: "alice", Result: "confirmed", At: t0},
		{ApplyID: "x1", Actor: "executor", Result: "persisted", At: t0},
	}
	h.exec.mu.Unlock()
	h.srv.Reconcile(ctx)
	h.srv.Reconcile(ctx)
	if n, f := h.auditCount(audit.PersistRestored), h.auditCount(audit.PersistRestoreFail); n != 1 || f != 1 {
		t.Fatalf("restored %d, failed %d", n, f)
	}
	h.exec.mu.Lock()
	h.exec.recent = append([]executor.Outcome{{ApplyID: "r3", Actor: "executor", Result: "restored", At: t0.Add(time.Minute)}}, h.exec.recent...)
	h.exec.mu.Unlock()
	h.srv.Reconcile(ctx)
	if n := h.auditCount(audit.PersistRestored); n != 2 {
		t.Fatalf("restored %d after a second restart", n)
	}
	var seen time.Time
	if err := h.st.GetSetting(ctx, settingRestoresSeen, &seen); err != nil || !seen.Equal(t0.Add(time.Minute)) {
		t.Fatalf("seen = %v, %v", seen, err)
	}
}
