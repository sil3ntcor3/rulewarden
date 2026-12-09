package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

func TestSessionTimeouts(t *testing.T) {
	tests := []struct {
		name  string
		steps []time.Duration // advance, then validate (each must succeed)
		final time.Duration   // advance, then validation must fail
	}{
		{"idle timeout", nil, 30 * time.Minute},
		{"activity slides idle", []time.Duration{29 * time.Minute, 29 * time.Minute, 29 * time.Minute}, 30 * time.Minute},
		{"absolute timeout despite activity", func() []time.Duration {
			var s []time.Duration
			for i := 0; i < 24; i++ {
				s = append(s, 29*time.Minute+30*time.Second)
			}
			return s
		}(), 15 * time.Minute},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.user(t, "alice", alicePassword, RoleAdmin)
			tok := e.login(t, "alice", alicePassword).Session.Token
			for i, d := range tc.steps {
				e.clock.Advance(d)
				if _, _, err := e.svc.ValidateSession(e.ctx, tok); err != nil {
					t.Fatalf("step %d: %v", i, err)
				}
			}
			e.clock.Advance(tc.final)
			if _, _, err := e.svc.ValidateSession(e.ctx, tok); !errors.Is(err, ErrSessionInvalid) {
				t.Fatalf("final validation = %v, want ErrSessionInvalid", err)
			}
			if _, err := e.st.GetSession(e.ctx, HashToken(tok)); !errors.Is(err, store.ErrNotFound) {
				t.Fatal("expired session not deleted")
			}
		})
	}
}

func TestSessionValidation(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, "alice", alicePassword, RoleAdmin)
	bob := e.user(t, "bob", bobPassword, RoleOperator)
	tok := e.login(t, "alice", alicePassword).Session.Token

	for _, bad := range []string{"", "short", tok[:42] + "x"} {
		if _, _, err := e.svc.ValidateSession(e.ctx, bad); !errors.Is(err, ErrSessionInvalid) {
			t.Errorf("ValidateSession(%q) = %v", bad, err)
		}
	}

	// Touch is rate limited to TouchInterval.
	e.clock.Advance(30 * time.Second)
	se, u, err := e.svc.ValidateSession(e.ctx, tok)
	if err != nil || u.ID != alice.ID {
		t.Fatal(err)
	}
	stored, _ := e.st.GetSession(e.ctx, HashToken(tok))
	if !stored.LastSeen.Equal(stored.CreatedAt) {
		t.Error("last_seen written before TouchInterval")
	}
	e.clock.Advance(31 * time.Second)
	se, _, _ = e.svc.ValidateSession(e.ctx, tok)
	stored, _ = e.st.GetSession(e.ctx, HashToken(tok))
	if !stored.LastSeen.Equal(e.clock.Now()) || !se.LastSeen.Equal(e.clock.Now()) {
		t.Error("last_seen not updated after TouchInterval")
	}

	// Rotation: old token dies, new one works, absolute expiry kept.
	rot, err := e.svc.RotateSession(e.ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.ValidateSession(e.ctx, tok); !errors.Is(err, ErrSessionInvalid) {
		t.Fatal("old token valid after rotation")
	}
	if !rot.Session.ExpiresAt.Equal(se.ExpiresAt) {
		t.Error("rotation changed absolute expiry")
	}
	if _, err := e.svc.RotateSession(e.ctx, tok); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("rotating dead token = %v", err)
	}

	// Role change revokes sessions (no session survives a privilege change).
	btok := e.login(t, "bob", bobPassword).Session.Token
	if err := e.svc.SetRole(e.ctx, bob.ID, RoleViewer); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.ValidateSession(e.ctx, btok); !errors.Is(err, ErrSessionInvalid) {
		t.Fatal("session survived role change")
	}
	if err := e.svc.SetRole(e.ctx, bob.ID, Role("root")); err == nil {
		t.Error("SetRole accepted unknown role")
	}
	if err := e.svc.SetRole(e.ctx, alice.ID, RoleViewer); !errors.Is(err, store.ErrLastAdmin) {
		t.Errorf("demoting last admin = %v", err)
	}

	// Disabled user's sessions die.
	btok = e.login(t, "bob", bobPassword).Session.Token
	if err := e.st.SetUserDisabled(e.ctx, bob.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.ValidateSession(e.ctx, btok); !errors.Is(err, ErrSessionInvalid) {
		t.Fatal("disabled user's session valid")
	}

	// Logout variants.
	t2 := e.login(t, "alice", alicePassword).Session.Token
	t3 := e.login(t, "alice", alicePassword).Session.Token
	if n, err := e.svc.LogoutOthers(e.ctx, alice.ID, t3); err != nil || n != 2 {
		t.Fatalf("LogoutOthers = %d, %v", n, err)
	}
	if _, _, err := e.svc.ValidateSession(e.ctx, t2); !errors.Is(err, ErrSessionInvalid) {
		t.Fatal("other session survived")
	}
	if err := e.svc.Logout(e.ctx, t3); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.ValidateSession(e.ctx, t3); !errors.Is(err, ErrSessionInvalid) {
		t.Fatal("logged-out session valid")
	}
	e.login(t, "alice", alicePassword)
	if n, err := e.svc.LogoutAll(e.ctx, alice.ID); err != nil || n != 1 {
		t.Fatalf("LogoutAll = %d, %v", n, err)
	}
	e.login(t, "alice", alicePassword)
	e.clock.Advance(13 * time.Hour)
	if n, err := e.svc.SweepSessions(e.ctx); err != nil || n != 1 {
		t.Fatalf("SweepSessions = %d, %v", n, err)
	}
}

func TestStateAndReauth(t *testing.T) {
	states := []struct {
		name string
		se   store.Session
		u    store.User
		want AuthState
	}{
		{"no 2fa", store.Session{}, store.User{}, StateAuthenticated},
		{"totp pending", store.Session{}, store.User{TOTPEnabled: true}, StateNeedsTOTP},
		{"totp passed", store.Session{MFAPassed: true}, store.User{TOTPEnabled: true}, StateAuthenticated},
		{"required, not enrolled", store.Session{}, store.User{Require2FA: true}, StateNeedsEnrollment},
		{"required and enrolled", store.Session{MFAPassed: true}, store.User{Require2FA: true, TOTPEnabled: true}, StateAuthenticated},
	}
	for _, tc := range states {
		if got := State(tc.se, tc.u, false); got != tc.want {
			t.Errorf("%s: State = %v, want %v", tc.name, got, tc.want)
		}
	}

	e := newEnv(t)
	now := e.clock.Now()
	reauth := []struct {
		name string
		at   time.Time
		want bool
	}{
		{"never", time.Time{}, false},
		{"now", now, true},
		{"9m59s ago", now.Add(-9*time.Minute - 59*time.Second), true},
		{"exactly 10m", now.Add(-10 * time.Minute), true},
		{"10m01s ago", now.Add(-10*time.Minute - time.Second), false},
		{"in the future", now.Add(time.Minute), false},
	}
	for _, tc := range reauth {
		if got := e.svc.RecentlyReauthenticated(store.Session{ReauthAt: tc.at}, 10*time.Minute); got != tc.want {
			t.Errorf("%s: RecentlyReauthenticated = %v", tc.name, got)
		}
	}
}

func TestCookies(t *testing.T) {
	c := SessionCookie("tok")
	if c.Name != "__Host-rulewarden_session" || c.Value != "tok" || c.Path != "/" || !c.Secure || !c.HttpOnly ||
		c.SameSite != http.SameSiteStrictMode || c.Domain != "" || c.MaxAge != 0 {
		t.Fatalf("cookie = %+v", c)
	}
	if err := c.Valid(); err != nil {
		t.Fatalf("cookie invalid: %v", err)
	}
	clr := ClearSessionCookie()
	if clr.MaxAge >= 0 || clr.Value != "" || !clr.Secure || clr.Path != "/" {
		t.Fatalf("clear cookie = %+v", clr)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if SessionTokenFromRequest(r) != "" {
		t.Error("token from empty request")
	}
	r.AddCookie(c)
	if SessionTokenFromRequest(r) != "tok" {
		t.Error("token not read from cookie")
	}
	if got := SessionRef([]byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8}); got != "deadbeef01020304" {
		t.Errorf("SessionRef = %s", got)
	}
	if got := SessionRef([]byte{1}); got != "01" {
		t.Errorf("SessionRef short = %s", got)
	}
	if got := truncate("ääää", 3); got != "ä" {
		t.Errorf("truncate = %q", got)
	}
	if _, err := newToken(errReader{}); err == nil {
		t.Error("token without entropy")
	}
}
