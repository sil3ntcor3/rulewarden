package auth

import (
	"errors"
	"testing"
	"time"
)

func TestSecurityValidate(t *testing.T) {
	if errs := DefaultSecurity().Validate(); len(errs) != 0 {
		t.Fatalf("defaults invalid: %v", errs)
	}
	cases := []struct {
		field string
		set   func(s *Security, v int)
		lo    int
		hi    int
	}{
		{"idle_minutes", func(s *Security, v int) { s.IdleMinutes = v }, 5, 240},
		{"lifetime_hours", func(s *Security, v int) { s.LifetimeHours = v }, 1, 72},
		{"lockout_threshold", func(s *Security, v int) { s.LockoutThreshold = v }, 5, 50},
		{"lockout_first_minutes", func(s *Security, v int) { s.LockoutFirstMinutes = v }, 1, 240},
		{"lockout_max_hours", func(s *Security, v int) { s.LockoutMaxHours = v }, 1, 72},
	}
	for _, tc := range cases {
		for _, v := range []int{tc.lo - 1, tc.hi + 1} {
			s := DefaultSecurity()
			tc.set(&s, v)
			errs := s.Validate()
			if len(errs) != 1 || errs[0].Field != tc.field || errs[0].Msg == "" {
				t.Errorf("%s=%d: errors = %v", tc.field, v, errs)
			}
		}
		for _, v := range []int{tc.lo, tc.hi} {
			s := DefaultSecurity()
			tc.set(&s, v)
			if tc.field == "lockout_first_minutes" {
				s.LockoutFirstMinutes = v
				s.LockoutMaxHours = 72
			}
			if errs := s.Validate(); len(errs) != 0 {
				t.Errorf("%s=%d should be valid: %v", tc.field, v, errs)
			}
		}
	}
	s := DefaultSecurity()
	s.LockoutFirstMinutes, s.LockoutMaxHours = 120, 1
	if errs := s.Validate(); len(errs) != 1 || errs[0].Field != "lockout_max_hours" {
		t.Errorf("max shorter than first lock: %v", errs)
	}
	s = DefaultSecurity()
	s.IdleMinutes = 1
	if errs := s.Validate(); len(errs) != 1 || errs[0].Msg != "Idle timeout: 5–240 minutes." {
		t.Errorf("message = %v", errs)
	}
}

func TestSecurityIsLive(t *testing.T) {
	e := newEnv(t)
	e.user(t, "alice", alicePassword, RoleAdmin)
	res := e.login(t, "alice", alicePassword)

	sec := DefaultSecurity()
	sec.IdleMinutes = 5
	if err := e.st.SetSetting(e.ctx, SettingSecurity, sec, 0); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(6 * time.Minute)
	if _, _, err := e.svc.ValidateSession(e.ctx, res.Session.Token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("idle session err = %v, want ErrSessionInvalid", err)
	}

	sec.LockoutThreshold = 5
	if err := e.st.SetSetting(e.ctx, SettingSecurity, sec, 0); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		_, _ = e.svc.Login(e.ctx, LoginRequest{Username: "alice", Password: "wrong password here", IP: "192.0.2.10"})
	}
	_, last := e.svc.Login(e.ctx, LoginRequest{Username: "alice", Password: alicePassword, IP: "192.0.2.10"})
	var te *ThrottledError
	if !errors.As(last, &te) || !te.Account {
		t.Fatalf("after 5 failures err = %v, want account throttle", last)
	}
}

func TestSecurityFallsBackToConfig(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.IdleTimeout = 2 * time.Minute })
	if got := e.svc.Security(e.ctx); got.IdleMinutes != 2 || got.LifetimeHours != 12 {
		t.Fatalf("missing setting: %+v", got)
	}
	bad := DefaultSecurity()
	bad.IdleMinutes = 1
	if err := e.st.SetSetting(e.ctx, SettingSecurity, bad, 0); err != nil {
		t.Fatal(err)
	}
	if got := e.svc.Security(e.ctx); got.IdleMinutes != 2 {
		t.Fatalf("invalid setting should fall back: %+v", got)
	}
}

func TestStateAdminsRequire2FA(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, "alice", alicePassword, RoleAdmin)
	bob := e.user(t, "bob", bobPassword, RoleOperator)
	se := e.login(t, "alice", alicePassword).Session.Session
	if got := State(se, alice, true); got != StateNeedsEnrollment {
		t.Errorf("admin, flag on = %v", got)
	}
	if got := State(se, alice, false); got != StateAuthenticated {
		t.Errorf("admin, flag off = %v", got)
	}
	for _, flag := range []bool{true, false} {
		if got := State(se, bob, flag); got != StateAuthenticated {
			t.Errorf("operator, flag %v = %v", flag, got)
		}
	}

	sec := DefaultSecurity()
	sec.AdminsRequire2FA = true
	if err := e.st.SetSetting(e.ctx, SettingSecurity, sec, 0); err != nil {
		t.Fatal(err)
	}
	if got := e.svc.SessionState(e.ctx, se, alice); got != StateNeedsEnrollment {
		t.Errorf("SessionState = %v", got)
	}
	alice.TOTPEnabled = true
	if err := e.svc.DisableTOTP(e.ctx, alice.ID); !errors.Is(err, ErrTwoFactorRequired) {
		t.Errorf("DisableTOTP admin with flag = %v", err)
	}
}
