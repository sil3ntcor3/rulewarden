package web

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

func TestStatusLabel(t *testing.T) {
	for in, want := range map[store.VersionStatus]string{
		store.StatusConfirmed: "confirmed ✓", store.StatusRolledBack: "rolled back ↩",
		store.StatusFailed: "failed ✗", store.StatusPending: "pending ⏱", "weird": "weird",
	} {
		if got := statusLabel(in); got != want {
			t.Errorf("statusLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHistoryShowsRolledBackLabel(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}}, http.StatusOK)
	h.post("/draft/apply", url.Values{"timer": {"60"}}, http.StatusOK)
	h.exec.mu.Lock()
	id := h.exec.pending.ApplyID
	h.exec.mu.Unlock()
	h.post("/apply/rollback", url.Values{"apply_id": {id}}, http.StatusOK)

	v, err := h.st.LatestVersion(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != store.StatusRolledBack {
		t.Fatalf("latest version status = %q, want rolled_back", v.Status)
	}
	for _, p := range []string{"/history", "/history/" + strconv.FormatInt(v.ID, 10)} {
		body := h.get(p, http.StatusOK)
		if !strings.Contains(body, "rolled back ↩") {
			t.Errorf("%s lacks the label\n%s", p, excerpt(body))
		}
		if strings.Contains(body, ">rolled_back<") || strings.Contains(body, "<strong>rolled_back</strong>") {
			t.Errorf("%s shows the raw status\n%s", p, excerpt(body))
		}
	}
}

// The dashboard's status line must not lead with ✓ when the latest version was rolled back.
func TestDashboardRolledBackLatestHasNoCheck(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}}, http.StatusOK)
	h.post("/draft/apply", url.Values{"timer": {"60"}}, http.StatusOK)
	h.exec.mu.Lock()
	id := h.exec.pending.ApplyID
	h.exec.mu.Unlock()
	h.post("/apply/rollback", url.Values{"apply_id": {id}}, http.StatusOK)

	body := h.get("/", http.StatusOK)
	i := strings.Index(body, "Latest version")
	if i < 0 {
		t.Fatalf("dashboard lacks the latest version line\n%s", excerpt(body))
	}
	start := strings.LastIndex(body[:i], "<p>")
	end := strings.Index(body[i:], "</p>")
	if start < 0 || end < 0 {
		t.Fatalf("latest version line is not a paragraph\n%s", excerpt(body))
	}
	line := body[start : i+end]
	if !strings.Contains(line, "rolled back ↩") {
		t.Errorf("latest version line lacks the rolled-back label: %s", line)
	}
	if strings.Contains(line, "✓") {
		t.Errorf("latest version line shows ✓ for a rolled-back version: %s", line)
	}
}
