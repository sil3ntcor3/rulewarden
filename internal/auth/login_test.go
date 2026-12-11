package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

func TestClientKey(t *testing.T) {
	tests := []struct{ in, want string }{
		{"192.0.2.10", "192.0.2.10"},
		{"192.0.2.10:52314", "192.0.2.10"},
		{"::ffff:192.0.2.10", "192.0.2.10"},
		{"2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"},
		{"[2001:db8:1:2::9]:443", "2001:db8:1:2::/64"},
		{"not-an-ip", "not-an-ip"},
	}
	for _, tc := range tests {
		if got := clientKey(tc.in); got != tc.want {
			t.Errorf("clientKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIPLimiter(t *testing.T) {
	clk := newFakeClock()
	l := NewIPLimiter(rate.Every(time.Minute/5), 10, clk)
	for i := 0; i < 10; i++ {
		if ok, _ := l.Allow("192.0.2.1"); !ok {
			t.Fatalf("attempt %d denied within burst", i+1)
		}
	}
	ok, retry := l.Allow("192.0.2.1")
	if ok || retry <= 0 || retry > 12*time.Second {
		t.Fatalf("11th attempt = %v, retry %v", ok, retry)
	}
	if ok, _ := l.Allow("198.51.100.1"); !ok {
		t.Fatal("other IP throttled")
	}
	clk.Advance(12 * time.Second)
	if ok, _ := l.Allow("192.0.2.1"); !ok {
		t.Fatal("token not refilled after 12s")
	}
	if ok, _ := l.Allow("192.0.2.1"); ok {
		t.Fatal("more than one token refilled")
	}
	// The same /64 shares a bucket.
	for i := 0; i < 10; i++ {
		l.Allow(fmt.Sprintf("2001:db8::%x", i+1))
	}
	if ok, _ := l.Allow("2001:db8::ffff"); ok {
		t.Fatal("IPv6 /64 rotation evaded the limit")
	}
	if zero := NewIPLimiter(0, 0, clk); zero != nil {
		if ok, _ := zero.Allow("192.0.2.9"); ok {
			t.Error("zero-burst limiter allowed a request")
		}
	}
}

func TestIPLimiterBounded(t *testing.T) {
	clk := newFakeClock()
	l := NewIPLimiter(rate.Every(time.Minute/5), 10, clk)
	l.max = 5
	for i := 0; i < 5; i++ {
		l.Allow(fmt.Sprintf("192.0.2.%d", i))
		clk.Advance(time.Second)
	}
	l.Allow("198.51.100.1")
	if l.Len() != 5 {
		t.Fatalf("len = %d, want 5 (LRU eviction)", l.Len())
	}
	clk.Advance(time.Hour)
	l.Allow("198.51.100.2")
	if l.Len() != 1 {
		t.Fatalf("len = %d, want 1 (refilled buckets pruned)", l.Len())
	}
}

func TestPhantomLockouts(t *testing.T) {
	p := newPhantomLockouts()
	p.max = 3
	now := newFakeClock().Now()
	pol := store.LockoutPolicy{Threshold: 2, Base: time.Minute, Max: time.Hour}
	if f := p.fail("ghost", now, pol); f.Locked {
		t.Fatal("locked after one failure")
	}
	f := p.fail("GHOST", now, pol)
	if !f.Locked || !f.LockedUntil.Equal(now.Add(time.Minute)) {
		t.Fatalf("second failure = %+v", f)
	}
	if got := p.lockedUntil("Ghost", now); !got.Equal(now.Add(time.Minute)) {
		t.Fatalf("lockedUntil = %v", got)
	}
	if got := p.lockedUntil("ghost", now.Add(time.Minute)); !got.IsZero() {
		t.Fatal("still locked after expiry")
	}
	for i := 0; i < 5; i++ {
		p.fail(fmt.Sprintf("u%d", i), now.Add(time.Duration(i)*time.Second), pol)
	}
	if len(p.entries) > 3 {
		t.Fatalf("phantom map grew to %d", len(p.entries))
	}
	p.prune(now.Add(48 * time.Hour))
	if len(p.entries) != 0 {
		t.Fatalf("prune left %d entries", len(p.entries))
	}
}

func TestLoginSuccessAndGenericFailures(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, "alice", alicePassword, RoleAdmin)
	bob := e.user(t, "bob", bobPassword, RoleOperator)
	if err := e.st.SetUserDisabled(e.ctx, bob.ID, true); err != nil {
		t.Fatal(err)
	}

	res := e.login(t, "Alice", alicePassword)
	if res.User.ID != alice.ID || res.Next != StateAuthenticated || len(res.Session.Token) != 43 {
		t.Fatalf("login = %+v", res)
	}
	stored, err := e.st.GetSession(e.ctx, HashToken(res.Session.Token))
	if err != nil || stored.UserID != alice.ID || stored.MFAPassed || stored.IP != "192.0.2.10" {
		t.Fatalf("stored session = %+v, %v", stored, err)
	}
	if _, err := e.st.GetSession(e.ctx, []byte(res.Session.Token)); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("session stored under its plaintext id")
	}

	failures := []struct {
		name, user, pass string
		wantUserID       int64
	}{
		{"wrong password", "alice", "wrong password!!", alice.ID},
		{"unknown user", "mallory", alicePassword, 0},
		{"disabled user, right password", "bob", bobPassword, bob.ID},
		{"empty", "", "", 0},
		{"oversized password", "alice", strings.Repeat("x", 5000), alice.ID},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			res, err := e.svc.Login(e.ctx, LoginRequest{Username: tc.user, Password: tc.pass, IP: "192.0.2.20"})
			if err != ErrInvalidCredentials {
				t.Fatalf("err = %v, want exactly ErrInvalidCredentials", err)
			}
			if res.User.ID != tc.wantUserID || res.Session.Token != "" {
				t.Fatalf("result = %+v", res)
			}
		})
	}
}

func TestLoginRateLimitedBeforeHashing(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.LoginBurst = 2 })
	e.user(t, "alice", alicePassword, RoleAdmin)
	for i := 0; i < 2; i++ {
		if _, err := e.svc.Login(e.ctx, LoginRequest{Username: "alice", Password: "nope-nope-nope", IP: "203.0.113.5"}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d = %v", i, err)
		}
	}
	// Saturate the hashing limiter: a throttled attempt must return without waiting for it.
	r1, _ := e.svc.limiter.Acquire(e.ctx)
	r2, _ := e.svc.limiter.Acquire(e.ctx)
	defer r1()
	defer r2()
	ctx, cancel := context.WithTimeout(e.ctx, time.Second)
	defer cancel()
	_, err := e.svc.Login(ctx, LoginRequest{Username: "alice", Password: alicePassword, IP: "203.0.113.5"})
	var te *ThrottledError
	if !errors.As(err, &te) || te.Account || te.RetryAfter <= 0 || !errors.Is(err, ErrTooManyAttempts) {
		t.Fatalf("err = %v, want IP ThrottledError", err)
	}
	if ctx.Err() != nil {
		t.Fatal("throttled login waited for a hashing slot")
	}
	if !strings.Contains(err.Error(), "retry") {
		t.Errorf("message %q", err.Error())
	}
}

// A throttled client is reported once when its bucket runs dry and at most once per refill
// period (burst/rate) after that, with the number of attempts refused since the last report.
func TestLoginThrottleReportedOncePerWindow(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.LoginBurst = 2 }) // 5/min, so the window is 24 s
	e.user(t, "alice", alicePassword, RoleAdmin)
	try := func(ip string) error {
		t.Helper()
		_, err := e.svc.Login(e.ctx, LoginRequest{Username: "alice", Password: "nope-nope-nope", IP: ip})
		return err
	}
	refused := func(ip string, report bool, n int) {
		t.Helper()
		var te *ThrottledError
		if err := try(ip); !errors.As(err, &te) || te.Account {
			t.Fatalf("err = %v, want an IP ThrottledError", err)
		}
		if te.Report != report || te.Refused != n {
			t.Fatalf("Report=%v Refused=%d, want %v %d", te.Report, te.Refused, report, n)
		}
	}
	failed := func(ip string) {
		t.Helper()
		if err := try(ip); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("err = %v, want ErrInvalidCredentials", err)
		}
	}
	failed("192.0.2.40")
	failed("192.0.2.40")
	refused("192.0.2.40", true, 1) // first refusal: reported
	refused("192.0.2.40", false, 0)
	refused("192.0.2.40", false, 0)
	e.clock.Advance(12 * time.Second) // one token
	failed("192.0.2.40")
	refused("192.0.2.40", false, 0) // 12 s after the report: still in the window
	e.clock.Advance(13 * time.Second)
	failed("192.0.2.40")
	refused("192.0.2.40", true, 4) // 25 s: reported again, with the three held back
	// Another client has its own report.
	failed("198.51.100.40")
	failed("198.51.100.40")
	refused("198.51.100.40", true, 1)
}

func TestLoginLockoutEscalation(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.LoginBurst = 10000 })
	alice := e.user(t, "alice", alicePassword, RoleAdmin)

	fail := func() (LoginResult, error) {
		return e.svc.Login(e.ctx, LoginRequest{Username: "alice", Password: "not the password", IP: "192.0.2.30"})
	}
	durations := []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour,
		8 * time.Hour, 16 * time.Hour, 24 * time.Hour, 24 * time.Hour}
	for n, want := range durations {
		for i := 1; i <= 10; i++ {
			res, err := fail()
			if !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("lockout %d attempt %d: %v", n+1, i, err)
			}
			if res.LockedNow != (i == 10) {
				t.Fatalf("lockout %d attempt %d: LockedNow = %v", n+1, i, res.LockedNow)
			}
			if i == 10 && !res.LockedUntil.Equal(e.clock.Now().Add(want)) {
				t.Fatalf("lockout %d: until %v, want +%v", n+1, res.LockedUntil, want)
			}
		}
		// While locked even the right password is refused, without a hash.
		_, err := e.svc.Login(e.ctx, LoginRequest{Username: "alice", Password: alicePassword, IP: "192.0.2.30"})
		var te *ThrottledError
		if !errors.As(err, &te) || !te.Account || te.RetryAfter != want {
			t.Fatalf("lockout %d: login while locked = %v", n+1, err)
		}
		e.clock.Advance(want - time.Second)
		if _, err := fail(); !errors.Is(err, ErrTooManyAttempts) {
			t.Fatalf("lockout %d: still locked 1s before expiry? %v", n+1, err)
		}
		e.clock.Advance(time.Second)
	}

	// Success resets the escalation.
	e.login(t, "alice", alicePassword)
	u, _ := e.st.GetUser(e.ctx, alice.ID)
	if u.FailedLogins != 0 || u.LockoutCount != 0 {
		t.Fatalf("counters not reset: %+v", u)
	}
	for i := 0; i < 10; i++ {
		_, _ = fail()
	}
	u, _ = e.st.GetUser(e.ctx, alice.ID)
	if !u.LockedUntil.Equal(e.clock.Now().Add(15 * time.Minute)) {
		t.Fatalf("after reset first lockout = %v", u.LockedUntil)
	}
	// Admin unlock.
	if err := e.svc.Unlock(e.ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	e.login(t, "alice", alicePassword)
}

func TestLoginLockoutUnknownUserLooksTheSame(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.LoginBurst = 10000 })
	e.user(t, "alice", alicePassword, RoleAdmin)
	for _, name := range []string{"alice", "mallory"} {
		var last LoginResult
		for i := 0; i < 10; i++ {
			last, _ = e.svc.Login(e.ctx, LoginRequest{Username: name, Password: "not the password", IP: "192.0.2.40"})
		}
		if !last.LockedNow {
			t.Fatalf("%s: not locked after 10 failures", name)
		}
		_, err := e.svc.Login(e.ctx, LoginRequest{Username: name, Password: "whatever-whatever", IP: "192.0.2.40"})
		var te *ThrottledError
		if !errors.As(err, &te) || !te.Account || te.RetryAfter != 15*time.Minute {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

func TestLoginRehashAndPreviousSession(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, "alice", alicePassword, RoleAdmin)
	first := e.login(t, "alice", alicePassword)

	// Upgrade the parameters: the next login re-hashes with them.
	stronger := cheapParams
	stronger.Time = 2
	h, _ := NewHasher(stronger, e.svc.limiter, e.svc.cfg.Rand)
	e.svc.passwords = h
	res, err := e.svc.Login(e.ctx, LoginRequest{Username: "alice", Password: alicePassword, IP: "192.0.2.10", PreviousToken: first.Session.Token})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := e.st.GetUser(e.ctx, alice.ID)
	if !strings.Contains(u.PasswordHash, ",t=2,") {
		t.Fatalf("hash not upgraded: %s", u.PasswordHash)
	}
	if _, _, err := e.svc.ValidateSession(e.ctx, first.Session.Token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatal("pre-login session survived login")
	}
	if _, _, err := e.svc.ValidateSession(e.ctx, res.Session.Token); err != nil {
		t.Fatalf("new session invalid: %v", err)
	}

	// A corrupt stored hash fails like a wrong password.
	if err := e.st.SetPasswordHash(e.ctx, alice.ID, "corrupt", false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Login(e.ctx, LoginRequest{Username: "alice", Password: alicePassword, IP: "192.0.2.10"}); err != ErrInvalidCredentials {
		t.Fatalf("corrupt hash login = %v", err)
	}
}

func TestNewServiceValidation(t *testing.T) {
	e := newEnv(t)
	if _, err := New(nil, nil, Config{}); err == nil {
		t.Error("New without store succeeded")
	}
	box, _ := NewSecretBox(testKey, errReader{})
	if _, err := New(e.st, box, Config{PasswordParams: Params{Memory: 1}}); err == nil {
		t.Error("New with bad params succeeded")
	}
	if _, err := New(e.st, box, Config{PasswordParams: cheapParams, RecoveryParams: Params{Memory: 1}}); err == nil {
		t.Error("New with bad recovery params succeeded")
	}
	if _, err := New(e.st, box, Config{PasswordParams: cheapParams, RecoveryParams: cheapParams, Rand: errReader{}}); err == nil {
		t.Error("New without entropy succeeded")
	}
	cfg := e.svc.Config()
	if cfg.IdleTimeout != 30*time.Minute || cfg.AbsoluteTimeout != 12*time.Hour || cfg.Lockout.Threshold != 10 ||
		cfg.Lockout.Base != 15*time.Minute || cfg.Lockout.Max != 24*time.Hour || cfg.LoginBurst != 10 ||
		cfg.MaxConcurrentHashes != 2 || cfg.SetupTokenTTL != time.Hour || cfg.TOTPIssuer != "rulewarden" {
		t.Errorf("defaults = %+v", cfg)
	}
	if e.svc.Policy() == nil || e.svc.Hasher() == nil {
		t.Error("accessors returned nil")
	}
	var c Config
	c.setDefaults()
	if c.PasswordParams != DefaultParams() || c.RecoveryParams != DefaultRecoveryParams() || c.Clock == nil || c.Rand == nil {
		t.Error("zero config defaults not production values")
	}
}

// An over-long username can name no account. It costs a token from the per-IP bucket, fails
// generically, and leaves no entry in the phantom-lockout map.
func TestLoginRejectsOverLongUsername(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.LoginBurst = 2 })
	long := strings.Repeat("u", MaxUsernameLength+1)
	for i := 0; i < 2; i++ {
		if _, err := e.svc.Login(e.ctx, LoginRequest{Username: long, Password: "x", IP: "198.51.100.4"}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d = %v, want ErrInvalidCredentials", i, err)
		}
	}
	if n := len(e.svc.phantoms.entries); n != 0 {
		t.Fatalf("phantom entries = %d, want 0", n)
	}
	if _, err := e.svc.Login(e.ctx, LoginRequest{Username: long, Password: "x", IP: "198.51.100.4"}); !errors.Is(err, ErrTooManyAttempts) {
		t.Fatalf("third attempt = %v, want the per-IP limit", err)
	}
	if got := BoundUsername(strings.Repeat("é", 100)); got != strings.Repeat("é", MaxUsernameLength) {
		t.Fatalf("BoundUsername kept %d characters", len([]rune(got)))
	}
	if got := BoundUsername("alice"); got != "alice" {
		t.Fatalf("BoundUsername(alice) = %q", got)
	}
}
