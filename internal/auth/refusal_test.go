package auth

import (
	"context"
	"errors"
	"fmt"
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
