package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

// fakeClock is a manually advanced Clock.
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

func openTest(t *testing.T) (*Store, *fakeClock) {
	t.Helper()
	clk := newFakeClock()
	s, err := OpenWithOptions(filepath.Join(t.TempDir(), "rw.db"), Options{Clock: clk})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, clk
}

func mustUser(t *testing.T, s *Store, name, role string) User {
	t.Helper()
	u, err := s.CreateUser(context.Background(), NewUser{Username: name, PasswordHash: "$argon2id$x", Role: role})
	if err != nil {
		t.Fatalf("create user %s: %v", name, err)
	}
	return u
}

func TestOpenConfiguresDatabase(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()

	pragmas := []struct {
		name string
		want string
	}{
		{"journal_mode", "wal"},
		{"foreign_keys", "1"},
		{"busy_timeout", "5000"},
	}
	for _, p := range pragmas {
		var got string
		if err := s.w.QueryRowContext(ctx, "PRAGMA "+p.name).Scan(&got); err != nil {
			t.Fatalf("pragma %s: %v", p.name, err)
		}
		if got != p.want {
			t.Errorf("writer pragma %s = %q, want %q", p.name, got, p.want)
		}
		if err := s.r.QueryRowContext(ctx, "PRAGMA "+p.name).Scan(&got); err != nil {
			t.Fatalf("reader pragma %s: %v", p.name, err)
		}
		if got != p.want {
			t.Errorf("reader pragma %s = %q, want %q", p.name, got, p.want)
		}
	}

	if _, err := s.r.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ('x', '1', 'now')`); err == nil {
		t.Error("reader pool accepted a write; want query_only")
	}

	v, err := s.SchemaVersion(ctx)
	if err != nil || v != 4 {
		t.Fatalf("SchemaVersion = %d, %v; want 4", v, err)
	}
	for _, table := range []string{"users", "sessions", "recovery_codes", "drafts", "versions", "applies",
		"templates", "audit_events", "drift_events", "settings", "setup_tokens", "tool_edits", "native_tables", "native_changes", "schema_migrations"} {
		var n int
		if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n); err != nil || n != 1 {
			t.Errorf("table %s missing (n=%d, err=%v)", table, n, err)
		}
	}
	if s.Clock() == nil || !s.Now().Equal(newFakeClock().Now()) {
		t.Error("store clock not used")
	}
}

func TestOpenRejectsBadPath(t *testing.T) {
	for _, p := range []string{"", "a?b.db", "a#b.db"} {
		if _, err := Open(p); err == nil {
			t.Errorf("Open(%q) succeeded", p)
		}
	}
	if _, err := Open(filepath.Join(t.TempDir(), "missing-dir", "x.db")); err == nil {
		t.Error("Open in a missing directory succeeded")
	}
}

func TestOpenDefaultOptionsAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rw.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	mustUser(t, s, "alice", RoleAdmin)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s.Close()
	if n, _ := s.CountUsers(context.Background()); n != 1 {
		t.Errorf("CountUsers after reopen = %d, want 1", n)
	}
}

func TestOpenRefusesNewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rw.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.Exec(`INSERT INTO schema_migrations (version, name, applied_at) VALUES (9999, '9999_future.sql', 'x')`); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if _, err := Open(path); !errors.Is(err, ErrSchemaTooNew) {
		t.Fatalf("Open = %v, want ErrSchemaTooNew", err)
	}
}

func TestLoadMigrations(t *testing.T) {
	tests := []struct {
		name    string
		fs      fstest.MapFS
		want    []int
		wantErr bool
	}{
		{
			name: "ordered with gaps, non-sql ignored",
			fs: fstest.MapFS{
				"m/0010_b.sql":  {Data: []byte("SELECT 1;")},
				"m/0002_a.sql":  {Data: []byte("SELECT 1;")},
				"m/README.md":   {Data: []byte("x")},
				"m/sub/0001.go": {Data: []byte("x")},
			},
			want: []int{2, 10},
		},
		{name: "bad name", fs: fstest.MapFS{"m/init.sql": {Data: []byte("x")}}, wantErr: true},
		{name: "zero version", fs: fstest.MapFS{"m/0000_x.sql": {Data: []byte("x")}}, wantErr: true},
		{name: "duplicate", fs: fstest.MapFS{"m/0001_a.sql": {}, "m/1_b.sql": {}}, wantErr: true},
		{name: "missing dir", fs: fstest.MapFS{}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ms, err := loadMigrations(tc.fs, "m")
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			var got []int
			for _, m := range ms {
				got = append(got, m.version)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("versions = %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("versions = %v, want %v", got, tc.want)
				}
			}
		})
	}
}

func TestApplyMigrationsIsTransactional(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	ms := []migration{
		{version: 5, name: "0005_ok.sql", sql: "CREATE TABLE extra_ok (x INTEGER);"},
		{version: 6, name: "0006_bad.sql", sql: "CREATE TABLE extra_bad (x INTEGER); THIS IS NOT SQL;"},
	}
	if err := s.applyMigrations(ctx, ms); err == nil {
		t.Fatal("bad migration applied without error")
	}
	v, _ := s.SchemaVersion(ctx)
	if v != 5 {
		t.Fatalf("schema version = %d, want 5 (bad migration only the bad one rolled back)", v)
	}
	var n int
	_ = s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE name = 'extra_bad'`).Scan(&n)
	if n != 0 {
		t.Error("table from failed migration exists")
	}
}

func TestPageBounds(t *testing.T) {
	tests := []struct{ limit, offset, wantL, wantO int }{
		{0, 0, 50, 0},
		{-1, -5, 50, 0},
		{10, 3, 10, 3},
		{10000, 0, 500, 0},
	}
	for _, tc := range tests {
		l, o := pageBounds(tc.limit, tc.offset, 50, 500)
		if l != tc.wantL || o != tc.wantO {
			t.Errorf("pageBounds(%d,%d) = %d,%d want %d,%d", tc.limit, tc.offset, l, o, tc.wantL, tc.wantO)
		}
	}
}

func TestTimeHelpers(t *testing.T) {
	loc := time.FixedZone("X", 3600)
	in := time.Date(2026, 1, 2, 3, 4, 5, 600, loc)
	s := fmtTime(in)
	if s != "2026-01-02T02:04:05.000000600Z" {
		t.Fatalf("fmtTime = %s", s)
	}
	back, err := parseTime(s)
	if err != nil || !back.Equal(in) || back.Location() != time.UTC {
		t.Fatalf("parseTime = %v, %v", back, err)
	}
	if _, err := parseTime("yesterday"); err == nil {
		t.Error("parseTime accepted garbage")
	}
	if fmtNullTime(time.Time{}) != nil {
		t.Error("fmtNullTime(zero) != nil")
	}
	if got := likePattern(`50%_a\b`); got != `%50\%\_a\\b%` {
		t.Errorf("likePattern = %s", got)
	}
}

func TestBackup(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	mustUser(t, s, "alice", RoleAdmin)
	dest := filepath.Join(t.TempDir(), "backup.db")
	if err := s.Backup(ctx, dest); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if fi, err := os.Stat(dest); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode = %v, %v; want 0600", fi.Mode().Perm(), err)
	}
	if err := s.Backup(ctx, dest); err == nil {
		t.Error("Backup overwrote an existing file")
	}
	if err := s.Backup(ctx, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("Backup(\"\") = %v", err)
	}
	if err := s.Backup(ctx, filepath.Join(t.TempDir(), "nodir", "b.db")); err == nil {
		t.Error("Backup into missing dir succeeded")
	}
	b, err := Open(dest)
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	defer b.Close()
	if _, err := b.GetUserByUsername(ctx, "alice"); err != nil {
		t.Errorf("backup lacks alice: %v", err)
	}
}
