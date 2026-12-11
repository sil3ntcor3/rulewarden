package store

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCreateAndGetUser(t *testing.T) {
	s, clk := openTest(t)
	ctx := context.Background()

	u, err := s.CreateUser(ctx, NewUser{Username: "alice", PasswordHash: "h1", Role: RoleAdmin, Require2FA: true, MustChangePassword: true})
	if err != nil {
		t.Fatal(err)
	}
	if u.ID == 0 || u.Username != "alice" || u.Role != RoleAdmin || !u.Require2FA || !u.MustChangePassword ||
		u.TOTPEnabled || u.Disabled || !u.CreatedAt.Equal(clk.Now()) || !u.Active() {
		t.Fatalf("unexpected user %+v", u)
	}
	byName, err := s.GetUserByUsername(ctx, "ALICE")
	if err != nil || byName.ID != u.ID {
		t.Fatalf("case-insensitive lookup = %+v, %v", byName, err)
	}
	if _, err := s.GetUser(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetUser(999) = %v", err)
	}
	if _, err := s.GetUserByUsername(ctx, "bob"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetUserByUsername(bob) = %v", err)
	}

	invalid := []struct {
		name string
		nu   NewUser
		want error
	}{
		{"duplicate (case)", NewUser{Username: "Alice", PasswordHash: "h", Role: RoleViewer}, ErrUsernameTaken},
		{"empty name", NewUser{Username: "", PasswordHash: "h", Role: RoleViewer}, ErrInvalid},
		{"padded name", NewUser{Username: " bob", PasswordHash: "h", Role: RoleViewer}, ErrInvalid},
		{"no hash", NewUser{Username: "bob", Role: RoleViewer}, ErrInvalid},
		{"bad role", NewUser{Username: "bob", PasswordHash: "h", Role: "root"}, ErrInvalid},
		{"name over 64 characters", NewUser{Username: strings.Repeat("b", 65), PasswordHash: "h", Role: RoleViewer}, ErrInvalid},
		{"name over 64 multi-byte characters", NewUser{Username: strings.Repeat("é", 65), PasswordHash: "h", Role: RoleViewer}, ErrInvalid},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.CreateUser(ctx, tc.nu); !errors.Is(err, tc.want) {
				t.Errorf("CreateUser = %v, want %v", err, tc.want)
			}
		})
	}

	mustUser(t, s, "bob", RoleViewer)
	users, err := s.ListUsers(ctx)
	if err != nil || len(users) != 2 || users[0].Username != "alice" || users[1].Username != "bob" {
		t.Fatalf("ListUsers = %+v, %v", users, err)
	}
	if n, _ := s.CountUsers(ctx); n != 2 {
		t.Errorf("CountUsers = %d", n)
	}
	if n, _ := s.CountActiveAdmins(ctx); n != 1 {
		t.Errorf("CountActiveAdmins = %d", n)
	}
}

func TestLastAdminGuard(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		op   func(s *Store, alice, bob User) error
		want error
	}{
		{"demote last admin", func(s *Store, a, _ User) error { return s.SetUserRole(ctx, a.ID, RoleOperator) }, ErrLastAdmin},
		{"disable last admin", func(s *Store, a, _ User) error { return s.SetUserDisabled(ctx, a.ID, true) }, ErrLastAdmin},
		{"delete last admin", func(s *Store, a, _ User) error { return s.DeleteUser(ctx, a.ID) }, ErrLastAdmin},
		{"promote bob then demote alice", func(s *Store, a, b User) error {
			if err := s.SetUserRole(ctx, b.ID, RoleAdmin); err != nil {
				return err
			}
			return s.SetUserRole(ctx, a.ID, RoleViewer)
		}, nil},
		{"disabled admin does not count", func(s *Store, a, b User) error {
			if err := s.SetUserRole(ctx, b.ID, RoleAdmin); err != nil {
				return err
			}
			if err := s.SetUserDisabled(ctx, b.ID, true); err != nil {
				return err
			}
			return s.SetUserRole(ctx, a.ID, RoleViewer)
		}, ErrLastAdmin},
		{"admin to admin is fine", func(s *Store, a, _ User) error { return s.SetUserRole(ctx, a.ID, RoleAdmin) }, nil},
		{"demote viewer", func(s *Store, _, b User) error { return s.SetUserRole(ctx, b.ID, RoleViewer) }, nil},
		{"bad role", func(s *Store, _, b User) error { return s.SetUserRole(ctx, b.ID, "root") }, ErrInvalid},
		{"missing user role", func(s *Store, _, _ User) error { return s.SetUserRole(ctx, 99, RoleViewer) }, ErrNotFound},
		{"missing user promote", func(s *Store, _, _ User) error { return s.SetUserRole(ctx, 99, RoleAdmin) }, ErrNotFound},
		{"missing user disable", func(s *Store, _, _ User) error { return s.SetUserDisabled(ctx, 99, true) }, ErrNotFound},
		{"missing user enable", func(s *Store, _, _ User) error { return s.SetUserDisabled(ctx, 99, false) }, ErrNotFound},
		{"missing user delete", func(s *Store, _, _ User) error { return s.DeleteUser(ctx, 99) }, ErrNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := openTest(t)
			alice := mustUser(t, s, "alice", RoleAdmin)
			bob := mustUser(t, s, "bob", RoleOperator)
			if err := tc.op(s, alice, bob); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if n, _ := s.CountActiveAdmins(ctx); n < 1 {
				t.Fatalf("no active admin left")
			}
		})
	}
}

func TestLastAdminGuardConcurrent(t *testing.T) {
	ctx := context.Background()
	for round := 0; round < 5; round++ {
		s, _ := openTest(t)
		admins := []User{mustUser(t, s, "alice", RoleAdmin), mustUser(t, s, "bob", RoleAdmin),
			mustUser(t, s, "bob2", RoleAdmin)}

		var wg sync.WaitGroup
		errs := make(chan error, 64)
		start := make(chan struct{})
		for i := 0; i < 8; i++ {
			for _, a := range admins {
				wg.Add(1)
				go func(id int64, op int) {
					defer wg.Done()
					<-start
					var err error
					switch op % 3 {
					case 0:
						err = s.SetUserRole(ctx, id, RoleViewer)
					case 1:
						err = s.SetUserDisabled(ctx, id, true)
					default:
						err = s.DeleteUser(ctx, id)
					}
					if err != nil && !errors.Is(err, ErrLastAdmin) && !errors.Is(err, ErrNotFound) {
						errs <- err
					}
				}(a.ID, i)
			}
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("unexpected error: %v", err)
		}
		if n, err := s.CountActiveAdmins(ctx); err != nil || n != 1 {
			t.Fatalf("round %d: active admins = %d, %v; want exactly 1", round, n, err)
		}
	}
}

func TestDeleteUser(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	mustUser(t, s, "alice", RoleAdmin)
	bob := mustUser(t, s, "bob", RoleOperator)
	bob2 := mustUser(t, s, "bob2", RoleViewer)

	if _, err := s.InsertVersion(ctx, NewVersion{Kind: KindApply, Status: StatusConfirmed, AuthorID: bob.ID}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, bob.ID); !errors.Is(err, ErrUserHasVersions) {
		t.Fatalf("DeleteUser(bob) = %v, want ErrUserHasVersions", err)
	}
	if err := s.CreateSession(ctx, Session{IDHash: []byte("c1"), UserID: bob2.ID, ExpiresAt: s.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveDraft(ctx, bob2.ID, 0, emptyChangeSet()); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, bob2.ID); err != nil {
		t.Fatalf("DeleteUser(bob2) = %v", err)
	}
	if _, err := s.GetSession(ctx, []byte("c1")); !errors.Is(err, ErrNotFound) {
		t.Errorf("session survived user deletion: %v", err)
	}
	if _, err := s.GetDraft(ctx, bob2.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("draft survived user deletion: %v", err)
	}
}

func TestDisableUserRevokesSessions(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	mustUser(t, s, "alice", RoleAdmin)
	bob := mustUser(t, s, "bob", RoleOperator)
	if err := s.CreateSession(ctx, Session{IDHash: []byte("b1"), UserID: bob.ID, ExpiresAt: s.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled(ctx, bob.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSession(ctx, []byte("b1")); !errors.Is(err, ErrNotFound) {
		t.Errorf("session survived disable: %v", err)
	}
	if u, _ := s.GetUser(ctx, bob.ID); !u.Disabled || u.Active() {
		t.Error("bob not disabled")
	}
	if err := s.SetUserDisabled(ctx, bob.ID, false); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.GetUser(ctx, bob.ID); u.Disabled {
		t.Error("bob still disabled")
	}
}

func TestUserCredentialUpdates(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	alice := mustUser(t, s, "alice", RoleAdmin)

	if err := s.SetPasswordHash(ctx, alice.ID, "newhash", true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPasswordHash(ctx, alice.ID, "", false); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty hash = %v", err)
	}
	if err := s.SetPasswordHash(ctx, 99, "x", false); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing user = %v", err)
	}
	if err := s.SetRequire2FA(ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	u, _ := s.GetUser(ctx, alice.ID)
	if u.PasswordHash != "newhash" || !u.MustChangePassword || !u.Require2FA {
		t.Fatalf("updates not stored: %+v", u)
	}

	// TOTP lifecycle.
	if ok, err := s.AdvanceTOTPStep(ctx, alice.ID, 5); ok || err != nil {
		t.Errorf("AdvanceTOTPStep before enrolment = %v, %v", ok, err)
	}
	if err := s.SetTOTPPending(ctx, alice.ID, []byte("pending")); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableTOTP(ctx, alice.ID, nil, 1, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("EnableTOTP(nil) = %v", err)
	}
	if err := s.EnableTOTP(ctx, 99, []byte("x"), 1, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("EnableTOTP(missing) = %v", err)
	}
	if err := s.EnableTOTP(ctx, alice.ID, []byte("sealed"), 100, []string{"r1", "r2"}); err != nil {
		t.Fatal(err)
	}
	u, _ = s.GetUser(ctx, alice.ID)
	if !u.TOTPEnabled || string(u.TOTPSecretEnc) != "sealed" || u.TOTPPendingEnc != nil || u.TOTPLastStep != 100 {
		t.Fatalf("TOTP not enabled: %+v", u)
	}
	steps := []struct {
		step int64
		want bool
	}{{100, false}, {99, false}, {101, true}, {101, false}, {103, true}, {102, false}}
	for _, st := range steps {
		ok, err := s.AdvanceTOTPStep(ctx, alice.ID, st.step)
		if err != nil || ok != st.want {
			t.Errorf("AdvanceTOTPStep(%d) = %v, %v; want %v", st.step, ok, err, st.want)
		}
	}
	if codes, _ := s.UnusedRecoveryCodes(ctx, alice.ID); len(codes) != 2 {
		t.Errorf("recovery codes = %d, want 2", len(codes))
	}
	if err := s.DisableTOTP(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DisableTOTP(ctx, 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("DisableTOTP(missing) = %v", err)
	}
	u, _ = s.GetUser(ctx, alice.ID)
	if u.TOTPEnabled || u.TOTPSecretEnc != nil || u.TOTPLastStep != 0 {
		t.Fatalf("TOTP not disabled: %+v", u)
	}
	if codes, _ := s.UnusedRecoveryCodes(ctx, alice.ID); len(codes) != 0 {
		t.Errorf("recovery codes after disable = %d", len(codes))
	}
}

func TestLockoutPolicyDuration(t *testing.T) {
	p := LockoutPolicy{Threshold: 10, Base: 15 * time.Minute, Max: 24 * time.Hour}
	tests := []struct {
		n    int
		want time.Duration
	}{
		{1, 15 * time.Minute},
		{2, 30 * time.Minute},
		{3, time.Hour},
		{4, 2 * time.Hour},
		{5, 4 * time.Hour},
		{6, 8 * time.Hour},
		{7, 16 * time.Hour},
		{8, 24 * time.Hour},
		{50, 24 * time.Hour},
	}
	for _, tc := range tests {
		if got := p.Duration(tc.n); got != tc.want {
			t.Errorf("Duration(%d) = %v, want %v", tc.n, got, tc.want)
		}
	}
	if got := (LockoutPolicy{Base: time.Minute}).Duration(5); got != time.Minute {
		t.Errorf("no-max Duration = %v, want base", got)
	}
}

func TestRecordLoginFailureEscalates(t *testing.T) {
	s, clk := openTest(t)
	ctx := context.Background()
	bob := mustUser(t, s, "bob", RoleOperator)
	p := LockoutPolicy{Threshold: 3, Base: 15 * time.Minute, Max: time.Hour}

	if _, err := s.RecordLoginFailure(ctx, bob.ID, LockoutPolicy{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("zero policy = %v", err)
	}
	if _, err := s.RecordLoginFailure(ctx, 99, p); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing user = %v", err)
	}

	wantLocks := []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, time.Hour}
	for i, want := range wantLocks {
		for j := 1; j <= p.Threshold; j++ {
			f, err := s.RecordLoginFailure(ctx, bob.ID, p)
			if err != nil {
				t.Fatal(err)
			}
			if j < p.Threshold {
				if f.Locked || f.FailedLogins != j {
					t.Fatalf("lockout %d failure %d: %+v", i+1, j, f)
				}
				continue
			}
			if !f.Locked || f.LockoutCount != i+1 || !f.LockedUntil.Equal(clk.Now().Add(want)) || f.FailedLogins != 0 {
				t.Fatalf("lockout %d: %+v, want %v", i+1, f, want)
			}
			u, _ := s.GetUser(ctx, bob.ID)
			if !u.LockedAt(clk.Now()) || u.LockedAt(clk.Now().Add(want)) {
				t.Fatalf("lockout %d: LockedAt wrong (until %v)", i+1, u.LockedUntil)
			}
		}
		clk.Advance(want)
	}

	if err := s.RecordLoginSuccess(ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	u, _ := s.GetUser(ctx, bob.ID)
	if u.FailedLogins != 0 || u.LockoutCount != 0 || !u.LockedUntil.IsZero() || !u.LastLoginAt.Equal(clk.Now()) {
		t.Fatalf("success did not reset: %+v", u)
	}

	// After a success the escalation restarts at the base duration.
	for j := 0; j < p.Threshold; j++ {
		_, _ = s.RecordLoginFailure(ctx, bob.ID, p)
	}
	u, _ = s.GetUser(ctx, bob.ID)
	if !u.LockedUntil.Equal(clk.Now().Add(15 * time.Minute)) {
		t.Fatalf("escalation not reset: %v", u.LockedUntil)
	}
	if err := s.UnlockUser(ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	u, _ = s.GetUser(ctx, bob.ID)
	if u.LockedAt(clk.Now()) || u.LockoutCount != 0 {
		t.Fatalf("unlock failed: %+v", u)
	}
	if err := s.UnlockUser(ctx, 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("UnlockUser(missing) = %v", err)
	}
	if err := s.RecordLoginSuccess(ctx, 99); !errors.Is(err, ErrNotFound) {
		t.Errorf("RecordLoginSuccess(missing) = %v", err)
	}
}

// A username is at most MaxUsernameLength characters (code points); setup uses the same rule.
func TestUsernameLength(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	if MaxUsernameLength != 64 {
		t.Fatalf("MaxUsernameLength = %d, want 64 (the forms' maxlength)", MaxUsernameLength)
	}
	if _, err := s.CreateUser(ctx, NewUser{Username: strings.Repeat("é", 64), PasswordHash: "h", Role: RoleViewer}); err != nil {
		t.Fatalf("64 characters: %v", err)
	}
	if _, err := s.CreateUser(ctx, NewUser{Username: strings.Repeat("c", 65), PasswordHash: "h", Role: RoleViewer}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("65 characters: %v, want ErrInvalid", err)
	}
}
