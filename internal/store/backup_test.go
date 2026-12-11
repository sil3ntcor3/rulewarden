package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBackupEmptiesSessions(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	alice := mustUser(t, s, "alice", RoleAdmin)
	if err := s.CreateSession(ctx, Session{IDHash: []byte("s1"), UserID: alice.ID, ExpiresAt: s.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveDraft(ctx, alice.ID, 0, sampleChangeSet()); err != nil {
		t.Fatal(err)
	}
	live, err := s.SchemaVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(t.TempDir(), "copy.db")
	if err := s.Backup(ctx, dest); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if v, err := CheckBackupFile(ctx, dest); err != nil || v != live {
		t.Fatalf("CheckBackupFile = %d, %v; want %d", v, err, live)
	}
	fi, err := os.Stat(dest)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, %v", fi, err)
	}
	for _, suf := range []string{"-wal", "-journal", "-shm"} {
		if _, err := os.Stat(dest + suf); err == nil {
			t.Errorf("unexpected %s file", suf)
		}
	}

	c, err := Open(dest)
	if err != nil {
		t.Fatalf("open copy: %v", err)
	}
	defer func() { _ = c.Close() }()
	u, err := c.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("alice in copy: %v", err)
	}
	if _, err := c.GetSession(ctx, []byte("s1")); !errors.Is(err, ErrNotFound) {
		t.Errorf("copy session err = %v, want ErrNotFound", err)
	}
	if ss, err := c.ListUserSessions(ctx, u.ID); err != nil || len(ss) != 0 {
		t.Errorf("copy sessions = %v, %v", ss, err)
	}
	if _, err := c.GetDraft(ctx, u.ID); err != nil {
		t.Errorf("draft in copy: %v", err)
	}
	if _, err := s.GetSession(ctx, []byte("s1")); err != nil {
		t.Errorf("source lost its session: %v", err)
	}
}

func TestBackupRefusesExistingDestination(t *testing.T) {
	s, _ := openTest(t)
	dest := filepath.Join(t.TempDir(), "copy.db")
	if err := os.WriteFile(dest, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(context.Background(), dest); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
	if b, _ := os.ReadFile(dest); !bytes.Equal(b, []byte("keep me")) {
		t.Fatalf("destination changed: %q", b)
	}
}

func TestLatestSchemaVersion(t *testing.T) {
	s, _ := openTest(t)
	want, err := s.SchemaVersion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got, err := LatestSchemaVersion()
	if err != nil || got != want || got == 0 {
		t.Fatalf("LatestSchemaVersion = %d, %v; want %d", got, err, want)
	}
}

func TestCheckBackupFileRejects(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	junk := filepath.Join(dir, "junk.db")
	if err := os.WriteFile(junk, bytes.Repeat([]byte("not sqlite "), 500), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckBackupFile(ctx, junk); !errors.Is(err, ErrInvalid) {
		t.Errorf("non-sqlite err = %v, want ErrInvalid", err)
	}
	if _, err := CheckBackupFile(ctx, filepath.Join(dir, "x?y.db")); !errors.Is(err, ErrInvalid) {
		t.Errorf("? path err = %v, want ErrInvalid", err)
	}

	s, _ := openTest(t)
	good := filepath.Join(dir, "good.db")
	if err := s.Backup(ctx, good); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(good)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(good, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	const page = 4096
	if _, err := f.WriteAt(make([]byte, page), fi.Size()-page); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := CheckBackupFile(ctx, good); !errors.Is(err, ErrInvalid) {
		t.Errorf("corrupt err = %v, want ErrInvalid", err)
	}
}
