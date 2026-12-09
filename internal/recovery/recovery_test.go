package recovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/auth"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

var cheap = auth.Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

type env struct {
	t   *testing.T
	d   Deps
	ctx context.Context
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "rw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	box, err := auth.NewSecretBox(key, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	as, err := auth.New(st, box, auth.Config{PasswordParams: cheap, RecoveryParams: cheap})
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, ctx: context.Background(), d: Deps{Store: st, Auth: as, Audit: audit.New(st, store.SystemClock{})}}
}

func (e *env) user(name string, role auth.Role) store.User {
	e.t.Helper()
	u, err := e.d.Auth.CreateUser(e.ctx, auth.NewUserRequest{Username: name, Password: "correct horse battery staple 42", Role: role})
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func (e *env) run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(e.ctx, e.d, args, &out, &errb)
	return code, out.String(), errb.String()
}

func (e *env) events() []audit.Record {
	e.t.Helper()
	p, err := e.d.Audit.List(e.ctx, audit.Filter{})
	if err != nil {
		e.t.Fatal(err)
	}
	return p.Records
}

func (e *env) oneEvent(typ audit.Type, target string) map[string]any {
	e.t.Helper()
	recs := e.events()
	if len(recs) != 1 {
		e.t.Fatalf("want 1 audit event, got %d: %+v", len(recs), recs)
	}
	r := recs[0]
	if r.Type != typ || r.Target != target || r.ActorID != 0 || r.ActorName != "recover" || r.ActorIP != "" {
		e.t.Fatalf("unexpected event %+v", r)
	}
	var d map[string]any
	if err := json.Unmarshal(r.Details, &d); err != nil {
		e.t.Fatal(err)
	}
	if d["via"] != "recover" {
		e.t.Fatalf("details lack via=recover: %s", r.Details)
	}
	return d
}

func TestRecoverUnlock(t *testing.T) {
	e := newEnv(t)
	u := e.user("alice", auth.RoleAdmin)
	if _, err := e.d.Store.RecordLoginFailure(e.ctx, u.ID, store.LockoutPolicy{Threshold: 1, Base: time.Hour, Max: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.d.Store.GetUser(e.ctx, u.ID); got.LockedUntil.IsZero() {
		t.Fatal("setup: user should be locked")
	}
	code, out, errs := e.run("unlock", "alice")
	if code != 0 || !strings.Contains(out, "Unlocked alice.") || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if got, _ := e.d.Store.GetUser(e.ctx, u.ID); !got.LockedUntil.IsZero() || got.FailedLogins != 0 {
		t.Fatalf("still locked: %+v", got)
	}
	e.oneEvent(audit.UserUnlocked, "alice")
}

func TestRecoverReset2FA(t *testing.T) {
	e := newEnv(t)
	u := e.user("alice", auth.RoleAdmin)
	if err := e.d.Store.EnableTOTP(e.ctx, u.ID, []byte("sealed"), 1, []string{"h"}); err != nil {
		t.Fatal(err)
	}
	if err := e.d.Store.CreateSession(e.ctx, store.Session{IDHash: []byte("s1"), UserID: u.ID, CreatedAt: time.Now(), LastSeen: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	code, out, _ := e.run("reset-2fa", "alice")
	if code != 0 || !strings.Contains(out, "alice") {
		t.Fatalf("code=%d out=%q", code, out)
	}
	if got, _ := e.d.Store.GetUser(e.ctx, u.ID); got.TOTPEnabled {
		t.Fatal("TOTP still enabled")
	}
	if ss, _ := e.d.Store.ListUserSessions(e.ctx, u.ID); len(ss) != 0 {
		t.Fatalf("sessions remain: %d", len(ss))
	}
	if d := e.oneEvent(audit.UserUpdated, "alice"); d["change"] != "2fa reset" {
		t.Fatalf("details %v", d)
	}
}

func TestRecoverResetPassword(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	code, out, errs := e.run("reset-password", "alice")
	if code != 0 || errs != "" {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	var pw string
	for _, l := range strings.Split(out, "\n") {
		if p, ok := strings.CutPrefix(l, "Temporary password for alice: "); ok {
			pw = p
		}
	}
	if pw == "" || !strings.Contains(out, "must be changed at next sign-in") {
		t.Fatalf("stdout %q", out)
	}
	if _, err := e.d.Auth.Login(e.ctx, auth.LoginRequest{Username: "alice", Password: "correct horse battery staple 42", IP: "192.0.2.1"}); err == nil {
		t.Fatal("old password still works")
	}
	res, err := e.d.Auth.Login(e.ctx, auth.LoginRequest{Username: "alice", Password: pw, IP: "192.0.2.1"})
	if err != nil {
		t.Fatalf("temporary password rejected: %v", err)
	}
	if !res.User.MustChangePassword {
		t.Fatal("user must change the password")
	}
	d := e.oneEvent(audit.UserUpdated, "alice")
	if d["change"] != "password reset" {
		t.Fatalf("details %v", d)
	}
	if strings.Contains(string(e.events()[0].Details), pw) {
		t.Fatal("password leaked into audit")
	}
}

func TestRecoverSecurityDefaults(t *testing.T) {
	e := newEnv(t)
	bad := auth.DefaultSecurity()
	bad.AdminsRequire2FA = true
	bad.IdleMinutes = 5
	if err := e.d.Store.SetSetting(e.ctx, auth.SettingSecurity, bad, 0); err != nil {
		t.Fatal(err)
	}
	code, out, _ := e.run("security-defaults")
	if code != 0 || out == "" {
		t.Fatalf("code=%d out=%q", code, out)
	}
	var got auth.Security
	if err := e.d.Store.GetSetting(e.ctx, auth.SettingSecurity, &got); err != nil || got != auth.DefaultSecurity() {
		t.Fatalf("setting %+v err=%v", got, err)
	}
	d := e.oneEvent(audit.SettingsChanged, auth.SettingSecurity)
	if d["area"] != "security" || d["new"] == nil {
		t.Fatalf("details %v", d)
	}
}

func TestRecoverListAdmins(t *testing.T) {
	e := newEnv(t)
	e.user("alice", auth.RoleAdmin)
	e.user("bob", auth.RoleViewer)
	code, out, _ := e.run("list-admins")
	if code != 0 {
		t.Fatal(code)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "alice\toff\t-\tno") || strings.Contains(out, "bob") {
		t.Fatalf("output %q", out)
	}
	if n := len(e.events()); n != 0 {
		t.Fatalf("list-admins audited %d events", n)
	}
}

func TestRecoverUsage(t *testing.T) {
	e := newEnv(t)
	for _, args := range [][]string{nil, {"bogus"}, {"unlock"}, {"unlock", "alice", "bob"}} {
		code, out, errs := e.run(args...)
		if code != 2 || out != "" || !strings.Contains(errs, "Usage") {
			t.Fatalf("%v: code=%d out=%q err=%q", args, code, out, errs)
		}
	}
}

func TestNoGrantSubcommands(t *testing.T) {
	e := newEnv(t)
	for _, args := range [][]string{{"create-user", "alice"}, {"set-role", "bob", "admin"}} {
		code, _, errs := e.run(args...)
		if code != 2 || !strings.Contains(errs, "Usage") {
			t.Fatalf("%v: code=%d err=%q", args, code, errs)
		}
	}
	if n, _ := e.d.Store.CountUsers(e.ctx); n != 0 {
		t.Fatal("a user was created")
	}
}

func TestRecoverUnknownUser(t *testing.T) {
	e := newEnv(t)
	for _, c := range []string{"unlock", "reset-2fa", "reset-password"} {
		code, out, errs := e.run(c, "bob")
		if code != 1 || out != "" || !strings.Contains(errs, `no user "bob"`) {
			t.Fatalf("%s: code=%d out=%q err=%q", c, code, out, errs)
		}
	}
	if n := len(e.events()); n != 0 {
		t.Fatalf("audited %d events", n)
	}
}
