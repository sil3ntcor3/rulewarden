package web

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/auth"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// fieldValue matches the input named name carrying value v.
func fieldValue(name, v string) *regexp.Regexp {
	return regexp.MustCompile(`name="` + name + `"[^>]*value="` + v + `"`)
}

func secForm(idle string, require bool) url.Values {
	v := url.Values{
		"idle_minutes": {idle}, "lifetime_hours": {"8"}, "lockout_threshold": {"6"},
		"lockout_first_minutes": {"20"}, "lockout_max_hours": {"12"},
	}
	if require {
		v.Set("admins_require_2fa", "on")
	}
	return v
}

func TestSecuritySettings(t *testing.T) {
	h := newHarness(t)
	h.setup()
	body := h.get("/admin/settings", 200)
	for name, v := range map[string]string{"idle_minutes": "30", "lockout_first_minutes": "15", "lockout_max_hours": "24"} {
		if !fieldValue(name, v).MatchString(body) {
			t.Fatalf("%s default %s missing\n%s", name, v, excerpt(body))
		}
	}
	body = h.post("/admin/settings/security", secForm("4", false), 422)
	if !strings.Contains(html.UnescapeString(body), "5–240 minutes") {
		t.Fatalf("no field error\n%s", excerpt(body))
	}
	if !fieldValue("idle_minutes", "4").MatchString(body) {
		t.Fatalf("submitted value not kept\n%s", excerpt(body))
	}
	if got := h.srv.Auth.Security(context.Background()); got.IdleMinutes != 30 {
		t.Fatalf("stored after 422: %+v", got)
	}
	if n := h.auditCount(audit.SettingsChanged); n != 0 {
		t.Fatalf("audited %d after 422", n)
	}
	body = h.post("/admin/settings/security", secForm("45", false), 200)
	if !strings.Contains(body, "Security settings saved.") || !fieldValue("idle_minutes", "45").MatchString(body) {
		t.Fatalf("saved page\n%s", excerpt(body))
	}
	if got := h.srv.Auth.Security(context.Background()); got.IdleMinutes != 45 || got.LifetimeHours != 8 || got.LockoutThreshold != 6 {
		t.Fatalf("stored: %+v", got)
	}
	p, err := h.srv.Audit.List(context.Background(), audit.Filter{Types: []string{string(audit.SettingsChanged)}, Limit: 100})
	if err != nil || len(p.Records) != 1 {
		t.Fatalf("audit: %v %+v", err, p.Records)
	}
	var d struct {
		Area string        `json:"area"`
		Old  auth.Security `json:"old"`
		New  auth.Security `json:"new"`
	}
	if err := json.Unmarshal(p.Records[0].Details, &d); err != nil || d.Area != "security" || d.Old.IdleMinutes != 30 || d.New.IdleMinutes != 45 {
		t.Fatalf("audit details: %v %s", err, p.Records[0].Details)
	}
}

func TestAdminsRequire2FA(t *testing.T) {
	h := newHarness(t)
	h.setup()
	bob := h.viewer()
	h.post(fmt.Sprintf("/admin/users/%d/role", h.userID("bob")), url.Values{"role": {"operator"}}, 200)
	body := html.UnescapeString(h.post("/admin/settings/security", secForm("30", true), 200))
	if !strings.Contains(body, "Set up two-factor authentication now") {
		t.Fatalf("no enrol hint\n%s", excerpt(body))
	}
	resp, err := h.c.Get(h.ts.URL + "/")
	h.check(resp, err, 200)
	if resp.Request.URL.Path != "/account/2fa/enroll" {
		t.Fatalf("alice landed on %s", resp.Request.URL.Path)
	}
	resp, err = bob.Get(h.ts.URL + "/")
	h.check(resp, err, 200)
	if resp.Request.URL.Path == "/account/2fa/enroll" {
		t.Fatal("operator sent to enrolment")
	}
	// With alice enrolled (set directly, and a fresh session that passed the code: the TOTP
	// flow is covered elsewhere) the Users page shows the policy.
	ctx := context.Background()
	if err := h.st.EnableTOTP(ctx, h.userID("alice"), []byte("x"), 1, nil); err != nil {
		t.Fatal(err)
	}
	se := store.Session{IDHash: auth.HashToken(strings.Repeat("a", 43)), UserID: h.userID("alice"), MFAPassed: true, CreatedAt: h.clk.Now(),
		ExpiresAt: h.clk.Now().Add(time.Hour)}
	if err := h.st.CreateSession(ctx, se); err != nil {
		t.Fatal(err)
	}
	h.c = newClient(h)
	u, _ := url.Parse(h.ts.URL)
	h.c.Jar.SetCookies(u, []*http.Cookie{auth.SessionCookie(strings.Repeat("a", 43))})
	if body := h.get("/admin/users", 200); !strings.Contains(body, "required (all admins)") {
		t.Fatalf("users page\n%s", excerpt(body))
	}
}

func TestSecurityNeedsStepUp(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.clk.advance(11 * time.Minute)
	body := html.UnescapeString(h.post("/admin/settings/security", secForm("45", false), 200))
	if !strings.Contains(body, "Confirm it's you first") {
		t.Fatalf("no step-up flash\n%s", excerpt(body))
	}
	if got := h.srv.Auth.Security(context.Background()); got.IdleMinutes != 30 {
		t.Fatalf("stored without step-up: %+v", got)
	}
}
