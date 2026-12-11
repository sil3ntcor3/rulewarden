package auth

import (
	"context"
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

func TestCreateUser(t *testing.T) {
	e := newEnv(t)
	tests := []struct {
		name string
		req  NewUserRequest
		want error
	}{
		{"ok", NewUserRequest{Username: "alice", Password: alicePassword, Role: RoleAdmin, Require2FA: true}, nil},
		{"duplicate", NewUserRequest{Username: "ALICE", Password: alicePassword, Role: RoleViewer}, store.ErrUsernameTaken},
		{"weak", NewUserRequest{Username: "bob", Password: "password1234", Role: RoleViewer}, ErrPasswordCommon},
		{"short", NewUserRequest{Username: "bob", Password: "short", Role: RoleViewer}, ErrPasswordTooShort},
		{"bad role", NewUserRequest{Username: "bob", Password: bobPassword, Role: "superuser"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u, err := e.svc.CreateUser(e.ctx, tc.req)
			if tc.name == "bad role" {
				if err == nil {
					t.Fatal("unknown role accepted")
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if err == nil && (u.PasswordHash == tc.req.Password || !u.Require2FA) {
				t.Fatalf("user = %+v", u)
			}
		})
	}
}

func TestTemporaryPasswordAndReset(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, "alice", alicePassword, RoleAdmin)
	bob := e.user(t, "bob", bobPassword, RoleOperator)

	re := regexp.MustCompile(`^([0-9a-hjkmnp-tv-z]{5}-){3}[0-9a-hjkmnp-tv-z]{5}$`)
	tmp, err := e.svc.GenerateTemporaryPassword()
	if err != nil || !re.MatchString(tmp) || e.svc.Policy().Check(tmp, "bob") != nil {
		t.Fatalf("temporary password %q, %v", tmp, err)
	}

	btok := e.login(t, "bob", bobPassword).Session.Token
	temp, err := e.svc.ResetPassword(e.ctx, bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.ValidateSession(e.ctx, btok); !errors.Is(err, ErrSessionInvalid) {
		t.Fatal("session survived password reset")
	}
	res := e.login(t, "bob", temp)
	if !res.User.MustChangePassword {
		t.Fatal("must-change flag not set")
	}
	if _, err := e.svc.ResetPassword(e.ctx, 999); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("reset missing = %v", err)
	}

	// Change password: current required, policy applied, other sessions revoked.
	other := e.login(t, "bob", temp).Session.Token
	if err := e.svc.ChangePassword(e.ctx, res.Session.Token, "wrong", "a lovely new passphrase"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong current = %v", err)
	}
	if err := e.svc.ChangePassword(e.ctx, res.Session.Token, temp, "password1234"); !errors.Is(err, ErrPasswordCommon) {
		t.Fatalf("weak new = %v", err)
	}
	if err := e.svc.ChangePassword(e.ctx, res.Session.Token, temp, "a lovely new passphrase"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.ValidateSession(e.ctx, res.Session.Token); err != nil {
		t.Fatal("current session revoked by password change")
	}
	if _, _, err := e.svc.ValidateSession(e.ctx, other); !errors.Is(err, ErrSessionInvalid) {
		t.Fatal("other session survived password change")
	}
	if u := e.login(t, "bob", "a lovely new passphrase").User; u.MustChangePassword {
		t.Fatal("must-change flag not cleared")
	}
	if err := e.svc.ChangePassword(e.ctx, "bogus", temp, "x"); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("bad token = %v", err)
	}

	// Unlock.
	for i := 0; i < 10; i++ {
		_, _ = e.svc.Login(e.ctx, LoginRequest{Username: "alice", Password: "nope nope nope", IP: "198.51.100.9"})
	}
	if u, _ := e.st.GetUser(e.ctx, alice.ID); !u.LockedAt(e.clock.Now()) {
		t.Fatal("alice not locked")
	}
	if err := e.svc.Unlock(e.ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute) // let the per-IP bucket refill a little
	e.login(t, "alice", alicePassword)
}

// A wrong setup token is refused before the password is hashed: with every hashing slot
// taken, the attempt still returns at once.
func TestSetupChecksTokenBeforeHashing(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.EnsureSetupToken(e.ctx); err != nil {
		t.Fatal(err)
	}
	r1, _ := e.svc.limiter.Acquire(e.ctx)
	r2, _ := e.svc.limiter.Acquire(e.ctx)
	defer r1()
	defer r2()
	ctx, cancel := context.WithTimeout(e.ctx, time.Second)
	defer cancel()
	_, _, err := e.svc.CompleteSetup(ctx, SetupRequest{Token: "wrong", Username: "alice", Password: alicePassword, IP: "192.0.2.1"})
	if !errors.Is(err, ErrSetupNotAvailable) {
		t.Fatalf("setup with a wrong token = %v, want ErrSetupNotAvailable", err)
	}
	if ctx.Err() != nil {
		t.Fatal("setup with a wrong token waited for a hashing slot")
	}
}

func TestFirstRunSetup(t *testing.T) {
	e := newEnv(t)
	if req, err := e.svc.SetupRequired(e.ctx); err != nil || !req {
		t.Fatalf("SetupRequired = %v, %v", req, err)
	}
	old, err := e.svc.EnsureSetupToken(e.ctx)
	if err != nil || len(old) != 43 {
		t.Fatalf("token = %q, %v", old, err)
	}
	// A restart generates a new token and invalidates the old one.
	tok, _ := e.svc.EnsureSetupToken(e.ctx)
	if tok == old {
		t.Fatal("token reused across starts")
	}
	checks := []struct {
		token string
		want  bool
	}{{old, false}, {tok, true}, {"", false}, {tok[:42], false}}
	for _, c := range checks {
		if ok, err := e.svc.CheckSetupToken(e.ctx, c.token); ok != c.want || err != nil {
			t.Errorf("CheckSetupToken(%q) = %v, %v", c.token, ok, err)
		}
	}

	req := SetupRequest{Token: old, Username: "alice", Password: alicePassword, IP: "192.0.2.1"}
	if _, _, err := e.svc.CompleteSetup(e.ctx, req); !errors.Is(err, ErrSetupNotAvailable) {
		t.Fatalf("setup with old token = %v", err)
	}
	req.Token, req.Password = tok, "password1234"
	if _, _, err := e.svc.CompleteSetup(e.ctx, req); !errors.Is(err, ErrPasswordCommon) {
		t.Fatalf("setup with weak password = %v", err)
	}

	// Expiry after 60 minutes.
	e.clock.Advance(61 * time.Minute)
	req.Password = alicePassword
	if _, _, err := e.svc.CompleteSetup(e.ctx, req); !errors.Is(err, ErrSetupNotAvailable) {
		t.Fatalf("setup with expired token = %v", err)
	}
	tok, _ = e.svc.EnsureSetupToken(e.ctx)
	req.Token = tok
	u, sess, err := e.svc.CompleteSetup(e.ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if u.Role != string(RoleAdmin) || sess.Token == "" {
		t.Fatalf("setup result = %+v", u)
	}
	if _, nu, err := e.svc.ValidateSession(e.ctx, sess.Token); err != nil || nu.ID != u.ID {
		t.Fatalf("setup session = %v", err)
	}
	// Single use, and no new tokens once a user exists.
	req.Username = "bob"
	if _, _, err := e.svc.CompleteSetup(e.ctx, req); !errors.Is(err, ErrSetupNotAvailable) {
		t.Fatalf("second setup = %v", err)
	}
	if again, err := e.svc.EnsureSetupToken(e.ctx); again != "" || err != nil {
		t.Fatalf("EnsureSetupToken after setup = %q, %v", again, err)
	}
	if ok, _ := e.svc.CheckSetupToken(e.ctx, tok); ok {
		t.Fatal("used token still valid")
	}
	if req, _ := e.svc.SetupRequired(e.ctx); req {
		t.Fatal("setup still required")
	}
}
