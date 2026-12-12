package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/archive"
)

const cmdOutcomes = `[{"apply_id":"a1","actor":"alice","result":"confirmed","at":"2026-01-02T03:04:05Z"}]`

func cmdArchive(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	mk := func(name, s string) archive.Member {
		return archive.Member{Name: name, Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(s)), nil }}
	}
	m := archive.Manifest{CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), RulewardenVersion: "v0.0.1", SchemaVersion: 1}
	if _, err := archive.Write(&buf, m, []archive.Member{mk(archive.MemberOutcomes, cmdOutcomes)}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRestoreCmd(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RULEWARDEN_STATE_DIR", dir)
	var out, errb bytes.Buffer

	if rc := restoreCmd([]string{"--bogus"}, bytes.NewReader(nil), &out, &errb); rc != 2 {
		t.Errorf("unknown flag rc = %d", rc)
	}

	bad := cmdArchive(t)
	bad[len(bad)/2] ^= 0xff
	errb.Reset()
	if rc := restoreCmd(nil, bytes.NewReader(bad), &out, &errb); rc != 1 || !strings.Contains(errb.String(), "corrupt") {
		t.Errorf("tampered rc = %d, stderr = %q", rc, errb.String())
	}

	out.Reset()
	errb.Reset()
	if rc := restoreCmd(nil, bytes.NewReader(cmdArchive(t)), &out, &errb); rc != 0 {
		t.Fatalf("rc = %d, stderr = %q", rc, errb.String())
	}
	want := "restored the executor state from an archive made 2026-01-02T03:04:05Z by rulewarden v0.0.1"
	if !strings.Contains(out.String(), want) {
		t.Errorf("stdout = %q", out.String())
	}

	// Without --replace a second restore is refused; with it, accepted.
	errb.Reset()
	if rc := restoreCmd(nil, bytes.NewReader(cmdArchive(t)), &out, &errb); rc != 1 || !strings.Contains(errb.String(), "--replace") {
		t.Errorf("non-empty rc = %d, stderr = %q", rc, errb.String())
	}
	if rc := restoreCmd([]string{"--replace"}, bytes.NewReader(cmdArchive(t)), &out, &errb); rc != 0 {
		t.Errorf("--replace rc = %d", rc)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "outcomes.json")); string(b) != cmdOutcomes {
		t.Errorf("outcomes = %q", b)
	}
}
