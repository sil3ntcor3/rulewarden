package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// holdHashSlots takes every hashing slot until the test ends.
func holdHashSlots(t *testing.T, e *env) {
	t.Helper()
	for i := 0; i < e.svc.limiter.Capacity(); i++ {
		release, err := e.svc.limiter.Acquire(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
	}
}

// A login that never gets a hashing slot is counted, not reported one by one: one report
// per window for the whole process, whatever the source address, and the per-IP map stays
// at its cap.
func TestLoginBusyReportedOncePerWindow(t *testing.T) {
	e := newEnv(t) // 5/min, burst 10: the window is 2 minutes
	e.svc.ipLimit.max = 5
	holdHashSlots(t, e)
	busy := func(ip, name string) *BusyError {
		t.Helper()
		ctx, cancel := context.WithTimeout(e.ctx, 100*time.Millisecond)
		defer cancel()
		_, err := e.svc.Login(ctx, LoginRequest{Username: name, Password: "not-the-password", IP: ip})
		var be *BusyError
		if !errors.As(err, &be) || !errors.Is(err, ErrBusy) {
			t.Fatalf("err = %v, want a BusyError", err)
		}
		r, ok := RefusalOf(err)
		if !ok || r.Reason != RefusedBusy || r.Report != be.Report || r.Refused != be.Refused {
			t.Fatalf("RefusalOf = %+v, %v", r, ok)
		}
		return be
	}
	for i := 0; i < 20; i++ {
		be := busy(fmt.Sprintf("2001:db8:%x::1", i+1), "carol")
		if want := i == 0; be.Report != want || (want && be.Refused != 1) || (!want && be.Refused != 0) {
			t.Fatalf("attempt %d: Report=%v Refused=%d", i+1, be.Report, be.Refused)
		}
	}
	if n := e.svc.ipLimit.Len(); n > 5 {
		t.Fatalf("per-IP map holds %d keys, cap 5", n)
	}
	// A name over the length limit is checked against the dummy hash, so it waits too.
	if be := busy("192.0.2.77", strings.Repeat("n", MaxUsernameLength+1)); be.Report {
		t.Fatal("over-long name reported inside the window")
	}
	e.clock.Advance(2*time.Minute - time.Second)
	if be := busy("192.0.2.78", "carol"); be.Report {
		t.Fatal("reported before the window ended")
	}
	e.clock.Advance(time.Second)
	if be := busy("192.0.2.79", "carol"); !be.Report || be.Refused != 22 {
		t.Fatalf("after the window: Report=%v Refused=%d, want true 22", be.Report, be.Refused)
	}
}

// Refusals because an account (or a phantom account) is locked do no password work. They
// share one process-wide count with the second-factor step, reported once per window.
func TestLockedRefusalsReportedOncePerWindow(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.LoginBurst = 20 }) // the window is 4 minutes
	e.user(t, "alice", alicePassword, RoleAdmin)
	e.enroll(t, "alice", alicePassword)
	pending := e.login(t, "alice", alicePassword)
	if pending.Next != StateNeedsTOTP {
		t.Fatalf("Next = %v", pending.Next)
	}
	for i := 0; i < 10; i++ { // lock alice with wrong passwords
		if _, err := e.svc.Login(e.ctx, LoginRequest{Username: "alice", Password: "wrong-wrong-wrong", IP: "192.0.2.10"}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("failure %d = %v", i+1, err)
		}
	}
	locked := func(err error, report bool, n int) {
		t.Helper()
		var te *ThrottledError
		if !errors.As(err, &te) || !te.Account {
			t.Fatalf("err = %v, want an account ThrottledError", err)
		}
		r, ok := RefusalOf(err)
		if !ok || r.Reason != RefusedLocked || r.Report != report || r.Refused != n {
			t.Fatalf("RefusalOf = %+v, %v; want report %v refused %d", r, ok, report, n)
		}
	}
	for i := 0; i < 5; i++ {
		_, err := e.svc.Login(e.ctx, LoginRequest{Username: "alice", Password: alicePassword, IP: fmt.Sprintf("198.51.100.%d", i+1)})
		if i == 0 {
			locked(err, true, 1)
		} else {
			locked(err, false, 0)
		}
	}
	_, err := e.svc.CompleteTOTP(e.ctx, pending.Session.Token, "000000")
	locked(err, false, 0)
	e.clock.Advance(4 * time.Minute) // inside the 10-minute second-factor window
	_, err = e.svc.CompleteRecoveryCode(e.ctx, pending.Session.Token, "aaaa-bbbb")
	locked(err, true, 6)
	// The per-IP limit is not a lock.
	if r, ok := RefusalOf(&ThrottledError{Report: true, Refused: 2}); !ok || r.Reason != RefusedIPLimit || !r.Report || r.Refused != 2 {
		t.Fatalf("per-IP RefusalOf = %+v, %v", r, ok)
	}
	if _, ok := RefusalOf(ErrInvalidCredentials); ok {
		t.Fatal("a password failure is not a refusal")
	}
}

// slowParams make one Argon2id run long enough to end the request while it runs.
var slowParams = Params{Memory: 32 * 1024, Time: 3, Threads: 1, SaltLen: 16, KeyLen: 32}

// duringHash runs f with a context that is cancelled as soon as f holds a hashing slot.
func duringHash(t *testing.T, e *env, f func(ctx context.Context) error) error {
	t.Helper()
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- f(ctx) }()
	for e.svc.limiter.InUse() == 0 {
		select {
		case err := <-done:
			t.Fatalf("finished before hashing: %v", err)
		default:
			runtime.Gosched()
		}
	}
	cancel()
	return <-done
}

// A request that ends while its password is being hashed is a busy refusal, for a known
// and an unknown name alike: the result of the hash is not used, nothing is counted against
// the account, and no store error escapes.
func TestRequestEndingDuringHashIsBusy(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.PasswordParams = slowParams })
	alice := e.user(t, "alice", alicePassword, RoleAdmin)
	login := func(name, password string) func(context.Context) error {
		return func(ctx context.Context) error {
			_, err := e.svc.Login(ctx, LoginRequest{Username: name, Password: password, IP: "192.0.2.60"})
			return err
		}
	}
	cases := []struct{ name, password string }{
		{"alice", "wrong-wrong-wrong"}, {"alice", alicePassword}, {"carol", "wrong-wrong-wrong"},
	}
	for i, c := range cases {
		err := duringHash(t, e, login(c.name, c.password))
		var be *BusyError
		if !errors.As(err, &be) {
			t.Fatalf("%s: err = %v, want a BusyError", c.name, err)
		}
		if be.Report != (i == 0) {
			t.Fatalf("%s: Report = %v", c.name, be.Report)
		}
	}
	// A request that ended before the lookup is busy too, known or not.
	ended, cancel := context.WithCancel(e.ctx)
	cancel()
	for _, name := range []string{"alice", "carol"} {
		var be *BusyError
		if _, err := e.svc.Login(ended, LoginRequest{Username: name, Password: "wrong-wrong-wrong", IP: "192.0.2.61"}); !errors.As(err, &be) {
			t.Fatalf("%s with an ended request: err = %v, want a BusyError", name, err)
		}
	}
	// Step-up and password change: the hash result is dropped and nothing is counted.
	tok := e.login(t, "alice", alicePassword).Session.Token
	if err := duringHash(t, e, func(ctx context.Context) error {
		_, err := e.svc.Reauthenticate(ctx, tok, "wrong-wrong-wrong", "")
		return err
	}); !errors.Is(err, ErrBusy) {
		t.Fatalf("step-up: err = %v, want ErrBusy", err)
	}
	if err := duringHash(t, e, func(ctx context.Context) error {
		return e.svc.ChangePassword(ctx, tok, "wrong-wrong-wrong", "a-new-password-for-alice")
	}); !errors.Is(err, ErrBusy) {
		t.Fatalf("password change: err = %v, want ErrBusy", err)
	}
	u, err := e.st.GetUser(e.ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u.FailedLogins != 0 {
		t.Fatalf("alice was charged %d failures for requests that ended", u.FailedLogins)
	}
}

// The recovery-code step is a busy refusal too when the request ends during a hash, and a
// request that has already ended never starts one.
func TestRecoveryCodeEndingDuringHashIsBusy(t *testing.T) {
	e := newEnv(t)
	bob := e.user(t, "bob", bobPassword, RoleOperator)
	e.enroll(t, "bob", bobPassword)
	slow, err := NewHasher(slowParams, e.svc.limiter, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, err := slow.Hash(e.ctx, "aaaa-bbbb-cccc")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReplaceRecoveryCodes(e.ctx, bob.ID, []string{h}); err != nil {
		t.Fatal(err)
	}
	pending := e.login(t, "bob", bobPassword)
	err = duringHash(t, e, func(ctx context.Context) error {
		_, err := e.svc.CompleteRecoveryCode(ctx, pending.Session.Token, "dddd-eeee-ffff")
		return err
	})
	if r, ok := RefusalOf(err); !ok || r.Reason != RefusedBusy || !r.Report {
		t.Fatalf("err = %v (%+v), want a reported busy refusal", err, r)
	}
	ended, cancel := context.WithCancel(e.ctx)
	cancel()
	for i := 0; i < 50; i++ { // a free slot must not win against an ended request
		if release, err := e.svc.limiter.Acquire(ended); !errors.Is(err, ErrBusy) {
			if release != nil {
				release()
			}
			t.Fatalf("Acquire with an ended context = %v, want ErrBusy", err)
		}
	}
}

// A finished check is counted under the policy in force even if the request has ended since,
// and an unknown name locks exactly like a real account.
func TestFailureAfterRequestEndsUsesThePolicyInForce(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, "alice", alicePassword, RoleAdmin)
	sec := Security{IdleMinutes: 30, LifetimeHours: 12, LockoutThreshold: 5, LockoutFirstMinutes: 20, LockoutMaxHours: 24}
	if err := e.st.SetSetting(e.ctx, SettingSecurity, sec, 0); err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(e.ctx)
	cancel()
	now := e.svc.now()
	for i := 1; i <= 5; i++ {
		known := LoginResult{User: alice}
		unknown := LoginResult{}
		if err := e.svc.loginFailed(ended, &known, "alice", now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("known failure %d = %v", i, err)
		}
		if err := e.svc.loginFailed(ended, &unknown, "carol", now); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("unknown failure %d = %v", i, err)
		}
		if known.LockedNow != unknown.LockedNow || !known.LockedUntil.Equal(unknown.LockedUntil) {
			t.Fatalf("failure %d: known locked %v until %v, unknown locked %v until %v",
				i, known.LockedNow, known.LockedUntil, unknown.LockedNow, unknown.LockedUntil)
		}
		if want := i == 5; known.LockedNow != want {
			t.Fatalf("failure %d: locked = %v, want %v (threshold 5)", i, known.LockedNow, want)
		}
	}
}
