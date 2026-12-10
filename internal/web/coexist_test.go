package web

import (
	"context"
	"errors"
	"html"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

const (
	ufwText       = "ufw is managing this firewall. Running `ufw reload`, `ufw enable` or `ufw disable` rewrites its chains and can conflict with rulewarden. Pick one tool for INPUT rules."
	firewalldText = "firewalld is managing this firewall. A firewalld reload can reset policies and flush iptables rules on some versions. Pick one tool."
	// ufwHTML is ufwText as rendered: commands in <code>.
	ufwHTML       = "ufw is managing this firewall. Running <code>ufw reload</code>, <code>ufw enable</code> or <code>ufw disable</code> rewrites its chains and can conflict with rulewarden. Pick one tool for INPUT rules."
	firewalldHTML = firewalldText
	gateText      = "An admin must acknowledge this on the Coexistence page before changes can be applied."
	ufwChain      = ":ufw-before-input - [0:0]\n"
	rwInputChain  = ":RW-INPUT - [0:0]\n"
	ackRoute      = "/coexistence/ack"
)

func addUfw(s string) string  { return strings.Replace(s, rwInputChain, rwInputChain+ufwChain, 1) }
func dropUfw(s string) string { return strings.Replace(s, ufwChain, "", 1) }

// addChain adds an empty user chain to the filter table.
func addChain(name string) func(string) string {
	return func(s string) string {
		return strings.Replace(s, rwInputChain, rwInputChain+":"+name+" - [0:0]\n", 1)
	}
}

// bannerClass returns the class of the layout banner that contains text, or "".
func bannerClass(body, text string) string {
	i := strings.Index(body, text)
	if i < 0 {
		return ""
	}
	j := strings.LastIndex(body[:i], `<div class="banner `)
	if j < 0 || strings.Contains(body[j:i], "</div>") {
		return ""
	}
	rest := body[j+len(`<div class="`):]
	return rest[:strings.Index(rest, `"`)]
}

// operator creates bob as an operator and returns his signed-in client.
func (h *harness) operator() *http.Client {
	h.t.Helper()
	h.viewer()
	h.post("/admin/reauth", url.Values{"password": {pw}, "next": {"/admin/users"}}, http.StatusOK)
	h.post("/admin/users/"+strconv.FormatInt(h.userID("bob"), 10)+"/role", url.Values{"role": {"operator"}}, http.StatusOK)
	bob := newClient(h) // a role change ends bob's sessions
	resp, err := bob.PostForm(h.ts.URL+"/login", url.Values{"username": {"bob"}, "password": {"granite-willow-copper-77"}})
	h.check(resp, err, http.StatusOK)
	return bob
}

func (h *harness) coexAcks() map[string]coexAck {
	h.t.Helper()
	m := map[string]coexAck{}
	if err := h.st.GetSetting(context.Background(), settingCoexAck, &m); err != nil && !errors.Is(err, store.ErrNotFound) {
		h.t.Fatal(err)
	}
	return m
}

// pending reports whether the fake executor has a pending apply.
func (h *harness) pending() bool {
	h.exec.mu.Lock()
	defer h.exec.mu.Unlock()
	return h.exec.pending != nil
}

func TestBannerTexts(t *testing.T) {
	if conflictText["ufw"] != ufwText || conflictText["firewalld"] != firewalldText {
		t.Fatalf("banner texts = %q", conflictText)
	}
	if ackGateText != gateText {
		t.Fatalf("gate text = %q", ackGateText)
	}
}

func TestUfwBannerEveryPage(t *testing.T) {
	h := newHarness(t)
	h.setup()
	if body := h.get("/", http.StatusOK); strings.Contains(body, "ufw is managing") {
		t.Fatal("banner without ufw")
	}
	h.mutate(addUfw)
	// The dashboard and the ruleset load live state; history and audit only read the cache.
	for _, p := range []string{"/", "/ruleset", "/history", "/audit"} {
		body := h.get(p, http.StatusOK)
		if c := bannerClass(body, ufwHTML); c != "banner banner-error" {
			t.Fatalf("%s: ufw banner class %q\n%s", p, c, excerpt(body))
		}
		if !strings.Contains(body, `<div class="banner banner-error" role="alert">`) {
			t.Fatalf("%s: banner is not an alert", p)
		}
	}
	// The banner goes away as soon as the tool does.
	h.mutate(dropUfw)
	if body := h.get("/", http.StatusOK); strings.Contains(body, "ufw is managing") {
		t.Fatal("banner after ufw went away")
	}
}

func TestFirewalldBannerNarrow(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.mutate(addChain("IN_SSH"))
	if body := h.get("/", http.StatusOK); strings.Contains(body, "firewalld is managing") {
		t.Fatalf("IN_SSH alone raised the firewalld banner\n%s", excerpt(body))
	}
	h.mutate(addChain("INPUT_direct"))
	if body := h.get("/", http.StatusOK); bannerClass(body, firewalldHTML) != "banner banner-error" {
		t.Fatalf("INPUT_direct should raise the firewalld banner\n%s", excerpt(body))
	}
}

func TestApplyBlockedUntilAck(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.mutate(addUfw)
	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}}, http.StatusOK)
	body := h.get("/draft", http.StatusOK)
	if !strings.Contains(body, gateText) || !strings.Contains(body, ufwHTML) || !strings.Contains(body, `href="/coexistence"`) {
		t.Fatalf("draft page lacks the gate\n%s", excerpt(body))
	}
	if !strings.Contains(body, `id="apply-btn" disabled`) {
		t.Fatal("apply button enabled while ufw is unacknowledged")
	}
	body = h.post("/draft/apply", url.Values{"comment": {"https"}, "timer": {"60"}}, http.StatusUnprocessableEntity)
	if !strings.Contains(body, gateText) {
		t.Fatalf("422 lacks the gate text\n%s", excerpt(body))
	}
	if h.pending() {
		t.Fatal("blocked apply reached the executor")
	}

	// The Coexistence page offers the acknowledgement to admins.
	body = h.get("/coexistence", http.StatusOK)
	if !strings.Contains(body, `action="`+ackRoute+`"`) || !strings.Contains(body, `name="tool" value="ufw"`) {
		t.Fatalf("coexistence page lacks the ack form\n%s", excerpt(body))
	}
	h.post("/admin/reauth", url.Values{"password": {pw}, "next": {"/coexistence"}}, http.StatusOK)
	body = html.UnescapeString(h.post(ackRoute, url.Values{"tool": {"ufw"}}, http.StatusOK))
	if !strings.Contains(body, "<h1>Coexistence</h1>") {
		t.Fatalf("ack should return to the Coexistence page\n%s", excerpt(body))
	}
	if a, ok := h.coexAcks()["ufw"]; !ok || a.By != "alice" || a.At.IsZero() || a.Absent != 0 {
		t.Fatalf("stored ack = %+v (%v)", a, ok)
	}
	recs := h.auditRecords(audit.SettingsChanged)
	if len(recs) != 1 || recs[0].Target != settingCoexAck || recs[0].ActorName != "alice" {
		t.Fatalf("settings.changed = %+v", recs)
	}
	if d := details(t, recs[0]); !reflect.DeepEqual(d, map[string]any{"tool": "ufw", "new": "acknowledged"}) {
		t.Fatalf("details = %v", d)
	}

	// The banner turns amber and the apply proceeds.
	body = h.get("/", http.StatusOK)
	if strings.Contains(body, "ufw is managing") {
		t.Fatal("red banner after the acknowledgement")
	}
	amber := "ufw is active alongside rulewarden; acknowledged by alice on " + h.coexAcks()["ufw"].At.UTC().Format("2006-01-02 15:04:05 UTC")
	if c := bannerClass(body, amber); c != "banner banner-warn" {
		t.Fatalf("amber banner class %q\n%s", c, excerpt(body))
	}
	if body := h.get("/draft", http.StatusOK); strings.Contains(body, gateText) {
		t.Fatal("gate still shown after the acknowledgement")
	}
	h.post("/draft/apply", url.Values{"comment": {"https"}, "timer": {"60"}}, http.StatusOK)
	if !h.pending() {
		t.Fatal("acknowledged apply should be pending")
	}

	// Acknowledging again changes nothing.
	h.post(ackRoute, url.Values{"tool": {"ufw"}}, http.StatusOK)
	if n := h.auditCount(audit.SettingsChanged); n != 1 {
		t.Fatalf("repeated ack audited (%d events)", n)
	}
}

func TestAckNeedsStepUp(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.mutate(addUfw)
	h.clk.advance(11 * time.Minute)
	body := h.get("/coexistence", http.StatusOK)
	if !strings.Contains(body, `action="/admin/reauth"`) || !strings.Contains(body, `name="next" value="/coexistence"`) {
		t.Fatalf("coexistence page lacks the step-up form\n%s", excerpt(body))
	}
	body = html.UnescapeString(h.post(ackRoute, url.Values{"tool": {"ufw"}}, http.StatusOK))
	if !strings.Contains(body, "Confirm it's you first") {
		t.Fatalf("no step-up flash\n%s", excerpt(body))
	}
	if len(h.coexAcks()) != 0 || h.auditCount(audit.SettingsChanged) != 0 {
		t.Fatal("acknowledged without step-up")
	}
	// Step-up returns to the Coexistence page.
	body = h.post("/admin/reauth", url.Values{"password": {pw}, "next": {"/coexistence"}}, http.StatusOK)
	if !strings.Contains(body, "<h1>Coexistence</h1>") {
		t.Fatalf("step-up did not return to /coexistence\n%s", excerpt(body))
	}
}

func TestAckRequiresAdmin(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.mutate(addUfw)
	bob := h.operator()
	resp, err := bob.Get(h.ts.URL + "/coexistence")
	if body := h.check(resp, err, http.StatusOK); strings.Contains(body, `action="`+ackRoute+`"`) {
		t.Fatal("operator sees the ack form")
	}
	resp, err = bob.PostForm(h.ts.URL+ackRoute, url.Values{"tool": {"ufw"}})
	h.check(resp, err, http.StatusForbidden)
	if len(h.coexAcks()) != 0 {
		t.Fatal("operator acknowledged")
	}
}

func TestAckDroppedAfterThreeAbsentScans(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	h.mutate(addUfw)
	h.post(ackRoute, url.Values{"tool": {"ufw"}}, http.StatusOK)
	h.srv.ScanDrift(ctx)
	if a := h.coexAcks()["ufw"]; a.Absent != 0 {
		t.Fatalf("absent = %d with ufw present", a.Absent)
	}

	// A ufw reload deletes and recreates its chains: a scan or two without them keeps the ack.
	h.mutate(dropUfw)
	h.srv.ScanDrift(ctx)
	h.srv.ScanDrift(ctx)
	if a, ok := h.coexAcks()["ufw"]; !ok || a.Absent != 2 {
		t.Fatalf("after 2 absent scans: %+v (%v)", a, ok)
	}
	if body := h.get("/", http.StatusOK); strings.Contains(body, "ufw is") {
		t.Fatal("banner while ufw is absent")
	}
	h.mutate(addUfw)
	h.srv.ScanDrift(ctx)
	if a, ok := h.coexAcks()["ufw"]; !ok || a.Absent != 0 {
		t.Fatalf("seen again: %+v (%v)", a, ok)
	}

	h.mutate(dropUfw)
	h.srv.ScanDrift(ctx)
	h.srv.ScanDrift(ctx)
	if _, ok := h.coexAcks()["ufw"]; !ok {
		t.Fatal("ack dropped after 2 absent scans")
	}
	h.srv.ScanDrift(ctx)
	if _, ok := h.coexAcks()["ufw"]; ok {
		t.Fatal("ack kept after 3 absent scans")
	}
	var drops []audit.Record
	for _, r := range h.auditRecords(audit.SettingsChanged) {
		if r.ActorName == "drift-scan" {
			drops = append(drops, r)
		}
	}
	if len(drops) != 1 || drops[0].Target != settingCoexAck {
		t.Fatalf("drop events = %+v", drops)
	}
	if d := details(t, drops[0]); d["tool"] != "ufw" || d["new"] != "dropped" {
		t.Fatalf("drop details = %v", d)
	}

	// ufw comes back: red again and applies are blocked.
	h.mutate(addUfw)
	h.srv.ScanDrift(ctx)
	if c := bannerClass(h.get("/history", http.StatusOK), ufwHTML); c != "banner banner-error" {
		t.Fatalf("banner class %q after ufw came back", c)
	}
	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}}, http.StatusOK)
	h.post("/draft/apply", url.Values{"comment": {"https"}, "timer": {"60"}}, http.StatusUnprocessableEntity)
}

func TestAckUnknownTool(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.mutate(addUfw)
	for _, tool := range []string{"firewalld", "bogus", ""} {
		body := html.UnescapeString(h.post(ackRoute, url.Values{"tool": {tool}}, http.StatusOK))
		if !strings.Contains(body, "isn't active on this host") {
			t.Fatalf("tool %q: no error flash\n%s", tool, excerpt(body))
		}
	}
	if len(h.coexAcks()) != 0 || h.auditCount(audit.SettingsChanged) != 0 {
		t.Fatal("unknown tool acknowledged")
	}
}

func TestBannerTicks(t *testing.T) {
	cases := map[string]string{
		"run `ufw reload` now": "run <code>ufw reload</code> now",
		"<b>`a&b`</b>":         "&lt;b&gt;<code>a&amp;b</code>&lt;/b&gt;",
		"odd ` tick":           "odd ` tick",
		"`x` and `y":           "<code>x</code> and `y",
	}
	for in, want := range cases {
		if got := string(ticks(in)); got != want {
			t.Errorf("ticks(%q) = %q, want %q", in, got, want)
		}
	}
}
