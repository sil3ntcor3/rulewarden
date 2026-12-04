package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// fakeClock is a manually advanced clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// errReader always fails.
type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("entropy exhausted") }

// cheapParams keep Argon2id fast in tests; production defaults are tested separately.
var cheapParams = Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

const (
	alicePassword = "correct horse battery staple"
	bobPassword   = "tangerine-submarine-42"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

type env struct {
	svc   *Service
	st    *store.Store
	clock *fakeClock
	ctx   context.Context
}

func newEnv(t *testing.T, mutate ...func(*Config)) *env {
	t.Helper()
	clk := newFakeClock()
	st, err := store.OpenWithOptions(filepath.Join(t.TempDir(), "rw.db"), store.Options{Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	box, err := NewSecretBox(testKey, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{PasswordParams: cheapParams, RecoveryParams: cheapParams, Clock: clk}
	for _, m := range mutate {
		m(&cfg)
	}
	svc, err := New(st, box, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &env{svc: svc, st: st, clock: clk, ctx: context.Background()}
}

func (e *env) user(t *testing.T, name, password string, role Role) store.User {
	t.Helper()
	u, err := e.svc.CreateUser(e.ctx, NewUserRequest{Username: name, Password: password, Role: role})
	if err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	return u
}

func (e *env) login(t *testing.T, name, password string) LoginResult {
	t.Helper()
	res, err := e.svc.Login(e.ctx, LoginRequest{Username: name, Password: password, IP: "192.0.2.10"})
	if err != nil {
		t.Fatalf("login %s: %v", name, err)
	}
	return res
}

// enroll runs the full TOTP enrolment for a fresh login and returns the secret, the
// recovery codes and the rotated session token.
func (e *env) enroll(t *testing.T, name, password string) (secret string, codes []string, token string) {
	t.Helper()
	res := e.login(t, name, password)
	en, err := e.svc.BeginTOTPEnrollment(e.ctx, res.Session.Token)
	if err != nil {
		t.Fatalf("begin enrolment: %v", err)
	}
	code, _ := totpCodeAt(en.Secret, e.clock.Now())
	out, err := e.svc.ConfirmTOTPEnrollment(e.ctx, res.Session.Token, code)
	if err != nil {
		t.Fatalf("confirm enrolment: %v", err)
	}
	return en.Secret, out.RecoveryCodes, out.Session.Token
}
