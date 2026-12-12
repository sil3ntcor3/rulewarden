package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/archive"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// fakeExporter returns scripted exports, one per call; the last one repeats.
type fakeExporter struct {
	exports []*executor.ExportState
	errs    []error
	calls   int
}

func (f *fakeExporter) ExportState(context.Context) (*executor.ExportState, error) {
	i := f.calls
	f.calls++
	if i < len(f.errs) && f.errs[i] != nil {
		return nil, f.errs[i]
	}
	if i >= len(f.exports) {
		i = len(f.exports) - 1
	}
	e := *f.exports[i]
	return &e, nil
}

const confirmedRules = "*filter\n:RW-INPUT - [0:0]\n-A RW-INPUT -s 192.0.2.0/24 -p tcp -j ACCEPT\nCOMMIT\n"

func goodExport() *executor.ExportState {
	return &executor.ExportState{
		LastConfirmed: confirmedRules, HasConfirmed: true,
		OutcomesJSON: `[{"apply_id":"a1"},{"apply_id":"a2"}]`,
		StateHash:    "h1", LatestOutcome: "a2",
	}
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "rw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func deps(t *testing.T, s *store.Store, ex Exporter) Deps {
	t.Helper()
	return Deps{Store: s, Exec: ex, Version: "v-test", TempDir: t.TempDir(),
		Now: func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }}
}

func noTemp(t *testing.T, dir string) {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, ".backup-*"))
	if len(m) != 0 {
		t.Errorf("temp files left: %v", m)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCreate(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	alice, err := s.CreateUser(ctx, store.NewUser{Username: "alice", PasswordHash: "$argon2id$x", Role: store.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, store.Session{IDHash: []byte("s1"), UserID: alice.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	d := deps(t, s, &fakeExporter{exports: []*executor.ExportState{goodExport()}})
	var buf bytes.Buffer
	m, err := Create(ctx, d, &buf)
	if err != nil {
		t.Fatal(err)
	}
	live, _ := s.SchemaVersion(ctx)
	if m.SchemaVersion != live || m.RulewardenVersion != "v-test" || !m.CreatedAt.Equal(d.Now()) {
		t.Errorf("manifest = %+v", m)
	}
	out := t.TempDir()
	x, err := archive.Extract(&buf, out, archive.MemberDB, archive.MemberLastConfirmed, archive.MemberOutcomes)
	if err != nil {
		t.Fatal(err)
	}
	if len(x.Files) != 3 {
		t.Fatalf("members = %v", x.Files)
	}
	if v, err := store.CheckBackupFile(ctx, x.Files[archive.MemberDB]); err != nil || v != live {
		t.Errorf("CheckBackupFile = %d, %v", v, err)
	}
	c, err := store.Open(x.Files[archive.MemberDB])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if ss, err := c.ListUserSessions(ctx, alice.ID); err != nil || len(ss) != 0 {
		t.Errorf("sessions in copy = %v, %v", ss, err)
	}
	if got := readFile(t, x.Files[archive.MemberLastConfirmed]); got != confirmedRules {
		t.Errorf("last-confirmed = %q", got)
	}
	if got := readFile(t, x.Files[archive.MemberOutcomes]); got != goodExport().OutcomesJSON {
		t.Errorf("outcomes = %q", got)
	}
	noTemp(t, d.TempDir)
}

func TestCreateWithoutConfirmedState(t *testing.T) {
	e := goodExport()
	e.HasConfirmed, e.LastConfirmed = false, ""
	d := deps(t, openStore(t), &fakeExporter{exports: []*executor.ExportState{e}})
	var buf bytes.Buffer
	if _, err := Create(context.Background(), d, &buf); err != nil {
		t.Fatal(err)
	}
	x, err := archive.Extract(&buf, t.TempDir(), archive.MemberLastConfirmed, archive.MemberOutcomes)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Remove()
	if _, ok := x.Files[archive.MemberLastConfirmed]; ok {
		t.Error("last-confirmed member present")
	}
	if _, ok := x.Files[archive.MemberOutcomes]; !ok {
		t.Error("outcomes member missing")
	}
}

func TestCreateRefusesExecutorPending(t *testing.T) {
	e := goodExport()
	e.Pending, e.PendingWhat = true, "apply ap-9"
	d := deps(t, openStore(t), &fakeExporter{exports: []*executor.ExportState{e}})
	var buf bytes.Buffer
	_, err := Create(context.Background(), d, &buf)
	if !errors.Is(err, ErrPending) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "apply ap-9") || !strings.Contains(err.Error(), "confirm it or roll it back, then run the backup again") {
		t.Errorf("message = %v", err)
	}
	if buf.Len() != 0 {
		t.Error("wrote output")
	}
	noTemp(t, d.TempDir)
}

func TestCreateRefusesStorePending(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	alice, _ := s.CreateUser(ctx, store.NewUser{Username: "alice", PasswordHash: "$argon2id$x", Role: store.RoleAdmin})
	v, err := s.InsertVersion(ctx, store.NewVersion{Kind: store.KindApply, Status: store.StatusPending, AuthorID: alice.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InsertApply(ctx, store.Apply{ApplyID: "ap-1", VersionID: v.ID, RequestedBy: alice.ID, RollbackSeconds: 60, Deadline: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	d := deps(t, s, &fakeExporter{exports: []*executor.ExportState{goodExport()}})
	var buf bytes.Buffer
	if _, err := Create(ctx, d, &buf); !errors.Is(err, ErrPending) {
		t.Fatalf("err = %v", err)
	}
	if buf.Len() != 0 {
		t.Error("wrote output")
	}
	noTemp(t, d.TempDir)
}

func TestCreateRefusesApplyStartedAfterCheck(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	alice, _ := s.CreateUser(ctx, store.NewUser{Username: "alice", PasswordHash: "$argon2id$x", Role: store.RoleAdmin})
	d := deps(t, s, &fakeExporter{exports: []*executor.ExportState{goodExport(), goodExport()}})
	d.afterPendingCheck = func() {
		v, err := s.InsertVersion(ctx, store.NewVersion{Kind: store.KindApply, Status: store.StatusPending, AuthorID: alice.ID})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.InsertApply(ctx, store.Apply{ApplyID: "ap-late", VersionID: v.ID, RequestedBy: alice.ID, RollbackSeconds: 60, Deadline: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if _, err := Create(ctx, d, &buf); !errors.Is(err, ErrPending) {
		t.Fatalf("err = %v", err)
	}
	if buf.Len() != 0 {
		t.Error("wrote output")
	}
	noTemp(t, d.TempDir)
}

func TestCreateDetectsChange(t *testing.T) {
	cases := map[string]func(*executor.ExportState){
		"hash":    func(e *executor.ExportState) { e.StateHash = "h2" },
		"outcome": func(e *executor.ExportState) { e.LatestOutcome = "a3" },
		"pending": func(e *executor.ExportState) { e.Pending, e.PendingWhat = true, "apply x" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			second := goodExport()
			mut(second)
			d := deps(t, openStore(t), &fakeExporter{exports: []*executor.ExportState{goodExport(), second}})
			var buf bytes.Buffer
			if _, err := Create(context.Background(), d, &buf); !errors.Is(err, ErrChanged) {
				t.Fatalf("err = %v", err)
			}
			if buf.Len() != 0 {
				t.Error("wrote output")
			}
			noTemp(t, d.TempDir)
		})
	}
}

func TestCreateOldExecutor(t *testing.T) {
	ee := &executor.Error{Code: executor.CodeBadRequest, Message: `unknown op "export-state"`}
	d := deps(t, openStore(t), &fakeExporter{exports: []*executor.ExportState{nil}, errs: []error{ee}})
	var buf bytes.Buffer
	if _, err := Create(context.Background(), d, &buf); !errors.Is(err, ErrOldExecutor) {
		t.Fatalf("err = %v", err)
	}
	if buf.Len() != 0 {
		t.Error("wrote output")
	}
}

func TestCreateExecutorUnreachable(t *testing.T) {
	boom := errors.New("dial: no such file")
	for name, errs := range map[string][]error{"first": {boom}, "second": {nil, boom}} {
		t.Run(name, func(t *testing.T) {
			d := deps(t, openStore(t), &fakeExporter{exports: []*executor.ExportState{goodExport()}, errs: errs})
			var buf bytes.Buffer
			_, err := Create(context.Background(), d, &buf)
			if !errors.Is(err, boom) || errors.Is(err, ErrOldExecutor) {
				t.Fatalf("err = %v", err)
			}
			if buf.Len() != 0 {
				t.Error("wrote output")
			}
			noTemp(t, d.TempDir)
		})
	}
}

func TestCreateTempDirUnwritable(t *testing.T) {
	d := deps(t, openStore(t), &fakeExporter{exports: []*executor.ExportState{goodExport()}})
	d.TempDir = filepath.Join(d.TempDir, "missing")
	var buf bytes.Buffer
	if _, err := Create(context.Background(), d, &buf); err == nil {
		t.Fatal("want error")
	}
	if buf.Len() != 0 {
		t.Error("wrote output")
	}
}
