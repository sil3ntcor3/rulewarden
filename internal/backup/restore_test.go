package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/archive"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

type fakePeer struct {
	st  *executor.Status
	err error
}

func (f fakePeer) Status(context.Context) (*executor.Status, error) { return f.st, f.err }

var downPeer = fakePeer{err: fmt.Errorf("cannot reach executor: %w", &net.OpError{Op: "dial", Net: "unix", Err: os.NewSyscallError("connect", syscall.ENOENT)})}

// makeArchive builds a backup archive from a store holding alice, a confirmed version, a
// draft and a session.
func makeArchive(t *testing.T) []byte {
	t.Helper()
	ctx := context.Background()
	s := openStore(t)
	alice, err := s.CreateUser(ctx, store.NewUser{Username: "alice", PasswordHash: "$argon2id$x", Role: store.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.InsertVersion(ctx, store.NewVersion{Kind: store.KindApply, Status: store.StatusConfirmed, AuthorID: alice.ID, Comment: "open 192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveDraft(ctx, alice.ID, v.ID, rules.ChangeSet{Family: rules.FamilyIPv4}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, store.Session{IDHash: []byte("s1"), UserID: alice.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := Create(ctx, deps(t, s, &fakeExporter{exports: []*executor.ExportState{goodExport()}}), &buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func noRestoreTemp(t *testing.T, dir string) {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, ".restore-*"))
	if len(m) != 0 {
		t.Errorf("temp files left: %v", m)
	}
}

func TestRestoreWebRoundTrip(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "tls"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls", "cert.pem"), []byte("cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := RestoreWeb(ctx, bytes.NewReader(makeArchive(t)), dir, false, downPeer)
	if err != nil {
		t.Fatal(err)
	}
	if m == nil || m.RulewardenVersion != "v-test" {
		t.Errorf("manifest = %+v", m)
	}
	db := filepath.Join(dir, "rulewarden.db")
	fi, err := os.Stat(db)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("db stat = %v, %v", fi, err)
	}
	s, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	alice, err := s.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s.LatestVersion(ctx, store.StatusConfirmed); err != nil || v.Comment != "open 192.0.2.0/24" {
		t.Errorf("version = %+v, %v", v, err)
	}
	if _, err := s.GetDraft(ctx, alice.ID); err != nil {
		t.Errorf("draft: %v", err)
	}
	if ss, err := s.ListUserSessions(ctx, alice.ID); err != nil || len(ss) != 0 {
		t.Errorf("sessions = %v, %v", ss, err)
	}
	if got := readFile(t, filepath.Join(dir, "tls", "cert.pem")); got != "cert" {
		t.Errorf("tls changed: %q", got)
	}
	noRestoreTemp(t, dir)
}

func TestRestoreWebRefusesNonEmpty(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "rulewarden.db")
	if err := os.WriteFile(db, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := RestoreWeb(context.Background(), bytes.NewReader(makeArchive(t)), dir, false, downPeer)
	if !errors.Is(err, ErrNotEmpty) || !strings.Contains(err.Error(), "--replace") {
		t.Fatalf("err = %v", err)
	}
	if readFile(t, db) != "old" {
		t.Error("db changed")
	}
	noRestoreTemp(t, dir)
}

func TestRestoreWebRefusesWalOnly(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "rulewarden.db-wal"), []byte("w"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := RestoreWeb(context.Background(), bytes.NewReader(makeArchive(t)), dir, false, downPeer)
	if !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("err = %v", err)
	}
}

func TestRestoreWebReplace(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"rulewarden.db", "rulewarden.db-wal", "rulewarden.db-shm"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := RestoreWeb(context.Background(), bytes.NewReader(makeArchive(t)), dir, true, downPeer); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"rulewarden.db-wal", "rulewarden.db-shm"} {
		if _, err := os.Stat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Errorf("%s still there: %v", n, err)
		}
	}
	s, err := store.Open(filepath.Join(dir, "rulewarden.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.GetUserByUsername(context.Background(), "alice"); err != nil {
		t.Error(err)
	}
	noRestoreTemp(t, dir)
}

func TestRestoreWebRefusesWhileExecutorAnswers(t *testing.T) {
	dir := t.TempDir()
	_, err := RestoreWeb(context.Background(), bytes.NewReader(makeArchive(t)), dir, true, fakePeer{st: &executor.Status{}})
	if !errors.Is(err, ErrPeerRunning) {
		t.Fatalf("err = %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("dir not empty: %v", ents)
	}
}

// An executor that answers with an error reply (for example "peer not allowed" when the
// restore runs as another uid) is still running: the restore must refuse.
func TestRestoreWebRefusesWhenExecutorRepliesWithError(t *testing.T) {
	for _, code := range []string{executor.CodeBadRequest, executor.CodeInternal} {
		dir := t.TempDir()
		peer := fakePeer{err: &executor.Error{Code: code, Message: "peer not allowed"}}
		_, err := RestoreWeb(context.Background(), bytes.NewReader(makeArchive(t)), dir, true, peer)
		if !errors.Is(err, ErrPeerRunning) {
			t.Fatalf("%s: err = %v, want ErrPeerRunning", code, err)
		}
		if ents, _ := os.ReadDir(dir); len(ents) != 0 {
			t.Errorf("%s: dir not empty: %v", code, ents)
		}
	}
}

// dbArchive writes an archive of a fresh database with the given manifest schema.
func dbArchive(t *testing.T, schema int) []byte {
	t.Helper()
	s := openStore(t)
	p := filepath.Join(t.TempDir(), "copy.db")
	if err := s.Backup(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_, err := archive.Write(&buf, archive.Manifest{CreatedAt: time.Now(), RulewardenVersion: "v-test", SchemaVersion: schema},
		[]archive.Member{{Name: archive.MemberDB, Open: func() (io.ReadCloser, error) { return os.Open(p) }}}) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRestoreWebRefusesNewerSchema(t *testing.T) {
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	_, err = RestoreWeb(context.Background(), bytes.NewReader(dbArchive(t, latest+1)), dir, false, downPeer)
	if !errors.Is(err, ErrTooNew) {
		t.Fatalf("err = %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("dir not empty: %v", ents)
	}
}

func TestRestoreWebSchemaMismatch(t *testing.T) {
	dir := t.TempDir()
	_, err := RestoreWeb(context.Background(), bytes.NewReader(dbArchive(t, 1)), dir, false, downPeer)
	if !errors.Is(err, archive.ErrCorrupt) {
		t.Fatalf("err = %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("dir not empty: %v", ents)
	}
}

func TestRestoreWebFailureLeavesExistingDB(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "rulewarden.db")
	if err := os.WriteFile(db, []byte("existing database"), 0o600); err != nil {
		t.Fatal(err)
	}
	data := makeArchive(t)
	i := bytes.Index(data, []byte("SQLite format 3"))
	if i < 0 {
		t.Fatal("no database in archive")
	}
	data[i+200] ^= 0xff
	_, err := RestoreWeb(context.Background(), bytes.NewReader(data), dir, true, downPeer)
	if !errors.Is(err, archive.ErrCorrupt) {
		t.Fatalf("err = %v", err)
	}
	if readFile(t, db) != "existing database" {
		t.Error("existing db changed")
	}
	noRestoreTemp(t, dir)
}

func TestRestoreWebRejectsGarbage(t *testing.T) {
	dir := t.TempDir()
	if _, err := RestoreWeb(context.Background(), strings.NewReader("not a tar"), dir, false, downPeer); err == nil {
		t.Fatal("want error")
	}
	noRestoreTemp(t, dir)
}

// shortSocketDir returns a directory short enough for a Unix socket path.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "rwsock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// Only a socket that is missing or refuses connections means the executor is stopped. Any
// other outcome of the status call (permission denied, a timeout, a malformed reply, any
// other error) might be a running executor, so the restore refuses: it fails closed.
func TestRestoreWebFailsClosedUnlessExecutorIsClearlyDown(t *testing.T) {
	ctx := context.Background()

	// A socket file nobody listens on: connection refused.
	refusedPath := filepath.Join(shortSocketDir(t), "executor.sock")
	l, err := net.Listen("unix", refusedPath)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = l.Close()

	// A listener that answers with something that is not a response.
	garbagePath := filepath.Join(shortSocketDir(t), "executor.sock")
	gl, err := net.Listen("unix", garbagePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gl.Close() })
	go func() {
		for {
			c, err := gl.Accept()
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, c)
			_, _ = c.Write([]byte("not json"))
			_ = c.Close()
		}
	}()

	// A listener that accepts and never answers.
	silentPath := filepath.Join(shortSocketDir(t), "executor.sock")
	sl, err := net.Listen("unix", silentPath)
	if err != nil {
		t.Fatal(err)
	}
	held := make(chan net.Conn, 4)
	t.Cleanup(func() {
		_ = sl.Close()
		close(held)
		for c := range held {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := sl.Accept()
			if err != nil {
				return
			}
			held <- c
		}
	}()

	cases := []struct {
		name    string
		peer    Peer
		running bool
	}{
		{"socket missing", executor.Client{Path: filepath.Join(shortSocketDir(t), "executor.sock")}, false},
		{"connection refused", executor.Client{Path: refusedPath}, false},
		{"malformed reply", executor.Client{Path: garbagePath, Timeout: 5 * time.Second}, true},
		{"timeout", executor.Client{Path: silentPath, Timeout: 100 * time.Millisecond}, true},
		{"permission denied", fakePeer{err: fmt.Errorf("cannot reach executor: %w", &net.OpError{Op: "dial", Net: "unix", Err: os.NewSyscallError("connect", syscall.EACCES)})}, true},
		{"other error", fakePeer{err: errors.New("something else")}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := RestoreWeb(ctx, bytes.NewReader(makeArchive(t)), dir, false, c.peer)
			if c.running {
				if !errors.Is(err, ErrPeerRunning) {
					t.Fatalf("err = %v, want ErrPeerRunning", err)
				}
				if ents, _ := os.ReadDir(dir); len(ents) != 0 {
					t.Errorf("dir not empty: %v", ents)
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v, want the restore to go ahead", err)
			}
		})
	}
}
