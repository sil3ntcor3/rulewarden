package web

import (
	"context"
	"fmt"
	"html"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/auth"
)

// testClock is a settable clock shared by auth and audit in the harness.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock { return &testClock{t: time.Now().UTC()} }

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func (h *harness) usersSnapshot() string {
	h.t.Helper()
	us, err := h.st.ListUsers(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	return fmt.Sprintf("%+v", us)
}

func (h *harness) userID(name string) int64 {
	h.t.Helper()
	u, err := h.st.GetUserByUsername(context.Background(), name)
	if err != nil {
		h.t.Fatal(err)
	}
	return u.ID
}

// lock locks the named user with bad logins from distinct addresses.
func (h *harness) lock(name string) {
	h.t.Helper()
	for i := 0; i < 10; i++ {
		_, _ = h.auth.Login(context.Background(), auth.LoginRequest{Username: name, Password: "wrong-password-here", IP: fmt.Sprintf("192.0.2.%d", i+1)})
	}
	u, err := h.st.GetUserByUsername(context.Background(), name)
	if err != nil || u.LockedUntil.IsZero() {
		h.t.Fatalf("%s not locked: %+v %v", name, u, err)
	}
}

func TestStepUpRequired(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.viewer()
	bob := fmt.Sprint(h.userID("bob"))
	h.clk.advance(11 * time.Minute)
	before := h.usersSnapshot()
	posts := []struct {
		path string
		form url.Values
	}{
		{"/admin/users", url.Values{"username": {"carol"}, "role": {"viewer"}}},
		{"/admin/users/" + bob + "/role", url.Values{"role": {"admin"}}},
		{"/admin/users/" + bob + "/reset-password", nil},
		{"/admin/users/" + bob + "/reset-2fa", nil},
		{"/admin/users/" + bob + "/require-2fa", nil},
		{"/admin/users/" + bob + "/disable", nil},
		{"/admin/users/" + bob + "/delete", nil},
		{"/admin/users/" + bob + "/revoke-sessions", nil},
		{"/admin/settings/protection", url.Values{"owner": {"docker"}, "unlock": {"1"}}},
	}
	for _, p := range posts {
		body := html.UnescapeString(h.post(p.path, p.form, 200))
		if !strings.Contains(body, "Confirm it's you first") {
			t.Fatalf("%s: no step-up flash\n%s", p.path, excerpt(body))
		}
		if got := h.usersSnapshot(); got != before {
			t.Fatalf("%s changed users:\n%s\n%s", p.path, before, got)
		}
	}
	if unl := h.srv.unlockedOwners(context.Background()); len(unl) != 0 {
		t.Fatalf("owner unlocked without step-up: %v", unl)
	}
	h.post("/admin/reauth", url.Values{"password": {pw}, "next": {"/admin/users"}}, 200)
	h.post("/admin/users/"+bob+"/role", url.Values{"role": {"operator"}}, 200)
	if body := h.get("/admin/users", 200); !strings.Contains(body, "Confirmed until") {
		t.Fatalf("users page lacks Confirmed until\n%s", excerpt(body))
	}
	if u, _ := h.st.GetUser(context.Background(), h.userID("bob")); string(u.Role) != "operator" {
		t.Fatalf("role not changed after step-up: %s", u.Role)
	}
}

func TestUnlockWithoutStepUp(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.viewer()
	h.lock("bob")
	h.clk.advance(11 * time.Minute)
	h.post(fmt.Sprintf("/admin/users/%d/unlock", h.userID("bob")), nil, 200)
	if u, _ := h.st.GetUser(context.Background(), h.userID("bob")); !u.LockedUntil.IsZero() {
		t.Fatalf("bob still locked: %+v", u)
	}
	if n := h.auditCount(audit.UserUnlocked); n != 1 {
		t.Fatalf("user.unlocked audited %d times", n)
	}
	// Alice locked out by someone else can still unlock herself from her open session.
	h.lock("alice")
	h.post(fmt.Sprintf("/admin/users/%d/unlock", h.userID("alice")), nil, 200)
	if u, _ := h.st.GetUser(context.Background(), h.userID("alice")); !u.LockedUntil.IsZero() {
		t.Fatalf("alice still locked: %+v", u)
	}
	if n := h.auditCount(audit.UserUnlocked); n != 2 {
		t.Fatalf("user.unlocked audited %d times", n)
	}
}

func TestEndSessions(t *testing.T) {
	h := newHarness(t)
	h.setup()
	bob := h.viewer()
	resp, err := bob.Get(h.ts.URL + "/")
	h.check(resp, err, 200)
	body := h.post(fmt.Sprintf("/admin/users/%d/revoke-sessions", h.userID("bob")), nil, 200)
	if !strings.Contains(body, "Ended 1 session(s) for bob.") {
		t.Fatalf("flash\n%s", excerpt(body))
	}
	resp, err = bob.Get(h.ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Request.URL.Path != "/login" {
		t.Fatalf("bob not sent to /login: %s", resp.Request.URL.Path)
	}
	p, err := h.srv.Audit.List(context.Background(), audit.Filter{Types: []string{string(audit.UserUpdated)}, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range p.Records {
		if strings.Contains(fmt.Sprint(e.Details), "sessions ended") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no sessions ended audit: %+v", p.Records)
	}
	// Ending your own keeps the current session.
	h.post(fmt.Sprintf("/admin/users/%d/revoke-sessions", h.userID("alice")), nil, 200)
	h.get("/admin/users", 200)
}

func TestUsers2FAColumn(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.viewer()
	h.post(fmt.Sprintf("/admin/users/%d/require-2fa", h.userID("bob")), nil, 200)
	if body := h.get("/admin/users", 200); !strings.Contains(body, "required, not set up ⚠") {
		t.Fatalf("2FA column\n%s", excerpt(body))
	}
}
