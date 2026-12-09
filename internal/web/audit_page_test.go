package web

import (
	"context"
	"database/sql"
	"html"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
)

// tamperAudit rewrites one stored row's details behind the audit log's back.
func (h *harness) tamperAudit(id int64) {
	h.t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(h.srv.Cfg.DataDir, "rw.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		h.t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE audit_events SET details = '{"x":1}' WHERE id = ?`, id); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) appendEvent(ev audit.Event) {
	h.t.Helper()
	if _, err := h.srv.Audit.Append(context.Background(), ev); err != nil {
		h.t.Fatal(err)
	}
}

func TestAuditChainStatusOnOpen(t *testing.T) {
	h := newHarness(t)
	h.setup()
	body := h.get("/audit", 200)
	if !strings.Contains(body, "Chain verified:") || !strings.Contains(body, "event") {
		t.Fatalf("no chain status on open\n%s", excerpt(body))
	}
	h.tamperAudit(1)
	// the cached result is still fresh
	if body = h.get("/audit", 200); !strings.Contains(body, "Chain verified:") {
		t.Fatalf("cache not used\n%s", excerpt(body))
	}
	body = h.get("/audit?verify=1", 200)
	if !strings.Contains(body, "Chain broken at event #1") {
		t.Fatalf("tampering not reported\n%s", excerpt(body))
	}
	if body = h.get("/audit", 200); !strings.Contains(body, "Chain broken at event #") {
		t.Fatalf("broken result not cached\n%s", excerpt(body))
	}
}

func TestAuditFilters(t *testing.T) {
	h := newHarness(t)
	h.setup()
	alice := h.userID("alice")
	h.appendEvent(audit.Event{Type: audit.UserCreated, Target: "carol-by-alice", ActorID: alice, ActorName: "alice"})
	h.appendEvent(audit.Event{Type: audit.SettingsChanged, Target: "sys-setting"})
	h.appendEvent(audit.Event{Type: audit.ExecutorEvent, Target: "sys-exec"})

	body := h.get("/audit?actor="+strconv.FormatInt(alice, 10), 200)
	if !strings.Contains(body, "carol-by-alice") || strings.Contains(body, "sys-setting") {
		t.Fatalf("actor filter\n%s", excerpt(body))
	}
	body = h.get("/audit?actor=0", 200)
	if strings.Contains(body, "carol-by-alice") || !strings.Contains(body, "sys-setting") || !strings.Contains(body, "sys-exec") {
		t.Fatalf("system filter\n%s", excerpt(body))
	}
	body = h.get("/audit?category=user&category=settings", 200)
	if !strings.Contains(body, "carol-by-alice") || !strings.Contains(body, "sys-setting") || strings.Contains(body, "sys-exec") {
		t.Fatalf("category filter\n%s", excerpt(body))
	}
	for _, c := range []string{"user", "settings"} {
		if !regexp.MustCompile(`name="category" value="` + c + `"[^>]* checked`).MatchString(body) {
			t.Fatalf("%s checkbox not checked\n%s", c, excerpt(body))
		}
	}
	today := h.clk.Now().UTC().Format("2006-01-02")
	body = h.get("/audit?from="+today+"&to="+today, 200)
	if !strings.Contains(body, "sys-exec") {
		t.Fatalf("today's events missing\n%s", excerpt(body))
	}
	yesterday := h.clk.Now().UTC().Add(-24 * time.Hour).Format("2006-01-02")
	body = h.get("/audit?from="+yesterday+"&to="+yesterday, 200)
	if strings.Contains(body, "sys-exec") {
		t.Fatalf("yesterday's range shows today's events\n%s", excerpt(body))
	}
}

func TestAuditFiltersLenient(t *testing.T) {
	h := newHarness(t)
	h.setup()
	alice := h.userID("alice")
	h.appendEvent(audit.Event{Type: audit.ExecutorEvent, Target: "sys-exec"})
	for _, q := range []string{"from=yesterday&actor=abc&category=nope", "actor=999999&to=2026-13-45"} {
		body := h.get("/audit?"+q, 200)
		if !strings.Contains(body, "sys-exec") || !strings.Contains(body, "alice") {
			t.Fatalf("%s: malformed filters hid events\n%s", q, excerpt(body))
		}
		m := regexp.MustCompile(`href="(/audit/export[^"]*)"`).FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("no export link\n%s", excerpt(body))
		}
		link := html.UnescapeString(m[1])
		for _, bad := range []string{"yesterday", "abc", "999999", "2026-13-45", "nope", "offset"} {
			if strings.Contains(link, bad) {
				t.Fatalf("export link %q carries ignored value %q", link, bad)
			}
		}
		out := h.get(link, 200)
		var exported, listed []string
		for _, m := range regexp.MustCompile(`"id":(\d+),`).FindAllStringSubmatch(out, -1) {
			exported = append(exported, m[1])
		}
		for _, m := range regexp.MustCompile(`<tr><td>(\d+)</td>`).FindAllStringSubmatch(body, -1) {
			listed = append(listed, m[1])
		}
		slices.Reverse(listed) // the page is newest first, the export oldest first
		if len(exported) == 0 || !slices.Equal(exported, listed) {
			t.Fatalf("%s: export ids %v, page ids %v", q, exported, listed)
		}
	}
	out := h.get("/audit/export?actor="+strconv.FormatInt(alice, 10), 200)
	if !strings.Contains(out, `"actor_name":"alice"`) || strings.Contains(out, "sys-exec") {
		t.Fatalf("export not filtered by actor\n%s", out)
	}
	if body := h.get("/audit", 200); !strings.Contains(body, "Verify now") {
		t.Fatalf("verify link label\n%s", excerpt(body))
	}
}

func TestAuditExportAudited(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.get("/audit/export?category=auth&q=alice&actor=0&from=2026-01-02&to=2026-01-03", 200)
	if n := h.auditCount(audit.AuditExported); n != 1 {
		t.Fatalf("%d audit.exported events", n)
	}
	p, err := h.srv.Audit.List(context.Background(), audit.Filter{Types: []string{"audit.exported"}})
	if err != nil || len(p.Records) != 1 {
		t.Fatal(err, p)
	}
	d := string(p.Records[0].Details)
	for _, want := range []string{`"filter"`, `"category":["auth"]`, `"actor":"0"`, `"from":"2026-01-02"`, `"to":"2026-01-03"`, `"q":"alice"`} {
		if !strings.Contains(d, want) {
			t.Fatalf("details %s lack %s", d, want)
		}
	}
	p, err = h.srv.Audit.List(context.Background(), audit.Filter{Types: []string{"settings.changed"}, Text: `"action":"export"`})
	if err != nil || p.Total != 0 {
		t.Fatalf("legacy export event written: %v %+v", err, p)
	}
}

func TestAuditDetails(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.appendEvent(audit.Event{Type: audit.SettingsChanged, Target: "x", Details: map[string]any{"key": "val-uniq"}})
	body := h.get("/audit", 200)
	re := regexp.MustCompile(`(?s)<details[^>]*>.*?<pre[^>]*>([^<]*val-uniq[^<]*)</pre>`)
	m := re.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("details not in <details>\n%s", excerpt(body))
	}
	if txt := html.UnescapeString(m[1]); !strings.Contains(txt, "\n  \"key\": \"val-uniq\"") {
		t.Fatalf("not pretty printed: %q", txt)
	}
}

func TestAuditPagingKeepsFilter(t *testing.T) {
	h := newHarness(t)
	h.setup()
	for i := 0; i < 105; i++ {
		h.appendEvent(audit.Event{Type: audit.ExecutorEvent, Target: "bulk"})
	}
	body := h.get("/audit?"+url.Values{"category": {"executor"}, "q": {"bulk"}}.Encode(), 200)
	if !strings.Contains(html.UnescapeString(body), "/audit?category=executor&q=bulk&offset=100") {
		t.Fatalf("older link\n%s", excerpt(body))
	}
}
