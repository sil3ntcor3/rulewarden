package executor

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/archive"
)

const restoreRules = "*filter\n:INPUT ACCEPT [0:0]\n:RW-IN - [0:0]\n-A INPUT -j RW-IN\n-A RW-IN -s 192.0.2.10/32 -j ACCEPT\nCOMMIT\n"
const restoreOutcomes = `[{"apply_id":"a1","actor":"alice","result":"confirmed","at":"2026-01-02T03:04:05Z"}]`

func strMember(name, content string) archive.Member {
	return archive.Member{Name: name, Open: func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(content)), nil
	}}
}

func buildArchive(t *testing.T, members ...archive.Member) []byte {
	t.Helper()
	var buf bytes.Buffer
	m := archive.Manifest{CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), RulewardenVersion: "v0.0.1", SchemaVersion: 1}
	if _, err := archive.Write(&buf, m, members); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func fullArchive(t *testing.T) []byte {
	return buildArchive(t, strMember(archive.MemberLastConfirmed, restoreRules), strMember(archive.MemberOutcomes, restoreOutcomes))
}

func listDir(t *testing.T, dir string) map[string]string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range ents {
		if e.Name() == ".lock" { // the lock file is not data
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(b)
	}
	return out
}

func put(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreStateIntoEmptyDir(t *testing.T) {
	dir := t.TempDir()
	m, err := RestoreState(dir, bytes.NewReader(fullArchive(t)), false)
	if err != nil {
		t.Fatal(err)
	}
	if m.RulewardenVersion != "v0.0.1" {
		t.Errorf("manifest = %+v", m)
	}
	for name, want := range map[string]string{"last-confirmed.rules": restoreRules, "outcomes.json": restoreOutcomes} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v", name, fi.Mode())
		}
		got, _ := os.ReadFile(filepath.Join(dir, name))
		if string(got) != want {
			t.Errorf("%s = %q", name, got)
		}
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".restore-") {
			t.Errorf("leftover %s", e.Name())
		}
	}
}

func TestRestoreStateRefusesNonEmpty(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "outcomes.json", "[]")
	_, err := RestoreState(dir, bytes.NewReader(fullArchive(t)), false)
	if !errors.Is(err, ErrStateNotEmpty) {
		t.Fatalf("err = %v", err)
	}
	if got := listDir(t, dir); len(got) != 1 || got["outcomes.json"] != "[]" {
		t.Errorf("dir = %v", got)
	}
}

func TestRestoreStateReplace(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "outcomes.json", "[]")
	if _, err := RestoreState(dir, bytes.NewReader(fullArchive(t)), true); err != nil {
		t.Fatal(err)
	}
	if got := listDir(t, dir); got["outcomes.json"] != restoreOutcomes || got["last-confirmed.rules"] != restoreRules {
		t.Errorf("dir = %v", got)
	}
}

func TestRestoreStateReplaceRemovesStaleConfirmed(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, "last-confirmed.rules", restoreRules)
	a := buildArchive(t, strMember(archive.MemberOutcomes, restoreOutcomes))
	if _, err := RestoreState(dir, bytes.NewReader(a), true); err != nil {
		t.Fatal(err)
	}
	got := listDir(t, dir)
	if _, ok := got["last-confirmed.rules"]; ok {
		t.Errorf("stale last-confirmed.rules remains: %v", got)
	}
	if got["outcomes.json"] != restoreOutcomes {
		t.Errorf("dir = %v", got)
	}
}

func TestRestoreStateRefusesJournal(t *testing.T) {
	for _, name := range []string{"pending.json", "repair.json"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			put(t, dir, name, "{}")
			put(t, dir, "outcomes.json", "[]")
			before := listDir(t, dir)
			_, err := RestoreState(dir, bytes.NewReader(fullArchive(t)), true)
			if !errors.Is(err, ErrJournalPresent) {
				t.Fatalf("err = %v", err)
			}
			after := listDir(t, dir)
			if len(after) != len(before) {
				t.Errorf("before %v after %v", before, after)
			}
			for k, v := range before {
				if after[k] != v {
					t.Errorf("%s changed", k)
				}
			}
		})
	}
}

func TestRestoreStateRefusesWhileLocked(t *testing.T) {
	dir := t.TempDir()
	release, err := LockStateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	_, err = RestoreState(dir, bytes.NewReader(fullArchive(t)), false)
	if !errors.Is(err, ErrStateDirLocked) {
		t.Fatalf("err = %v", err)
	}
}

func TestRestoreStateTamperedWritesNothing(t *testing.T) {
	dir := t.TempDir()
	a := fullArchive(t)
	i := bytes.Index(a, []byte(restoreOutcomes))
	if i < 0 {
		t.Fatal("outcomes not found in archive")
	}
	a[i+2] ^= 0x01
	before := listDir(t, dir)
	_, err := RestoreState(dir, bytes.NewReader(a), false)
	if !errors.Is(err, archive.ErrCorrupt) {
		t.Fatalf("err = %v", err)
	}
	after := listDir(t, dir)
	if len(before) != len(after) {
		t.Errorf("before %v after %v", before, after)
	}
}

func TestRestoreStateRejectsBadContent(t *testing.T) {
	for name, a := range map[string][]byte{
		"outcomes":  buildArchive(t, strMember(archive.MemberLastConfirmed, restoreRules), strMember(archive.MemberOutcomes, "{")),
		"confirmed": buildArchive(t, strMember(archive.MemberLastConfirmed, "*filter\n-A NOPE -j ACCEPT\nCOMMIT\n"), strMember(archive.MemberOutcomes, "[]")),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			put(t, dir, "outcomes.json", "[]")
			if _, err := RestoreState(dir, bytes.NewReader(a), true); err == nil {
				t.Fatal("want an error")
			}
			for k, v := range listDir(t, dir) {
				if k != "outcomes.json" || v != "[]" {
					t.Errorf("unexpected %s = %q", k, v)
				}
			}
		})
	}
}

func TestLockStateDirReleases(t *testing.T) {
	dir := t.TempDir()
	release, err := LockStateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LockStateDir(dir); !errors.Is(err, ErrStateDirLocked) {
		t.Fatalf("second lock err = %v", err)
	}
	release()
	release2, err := LockStateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	release2()
}
