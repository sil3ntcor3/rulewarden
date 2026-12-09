package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// exportLines returns n real audit events as NDJSON lines.
func exportLines(t *testing.T, n int) []string {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "rw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	log := audit.New(st, store.SystemClock{})
	for i := 0; i < n; i++ {
		if _, err := log.Append(context.Background(), audit.Event{ActorID: 1, ActorName: "alice", ActorIP: "192.0.2.10",
			Type: audit.UserUpdated, Target: "bob", Details: map[string]any{"n": i}}); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := log.Export(context.Background(), &buf, audit.Filter{}); err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(buf.String()), "\n")
}

func syslogged(lines []string) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString("<109>1 2026-03-01T12:00:00Z rw rulewarden - audit - " + l + "\n")
	}
	return b.String()
}

func runVerify(t *testing.T, in string) (code int, out, errs string) {
	t.Helper()
	var o, e bytes.Buffer
	code = verifyAuditCmd(nil, strings.NewReader(in), &o, &e)
	return code, o.String(), e.String()
}

func TestVerifyAuditCmd(t *testing.T) {
	var out, errb bytes.Buffer
	if code := verifyAuditCmd([]string{"a", "b"}, nil, &out, &errb); code != 2 {
		t.Fatalf("usage code = %d", code)
	}
	if code := verifyAuditCmd([]string{"/nonexistent/copy.log"}, nil, &out, &errb); code != 2 {
		t.Fatalf("missing file code = %d", code)
	}

	lines := exportLines(t, 5)

	// Positive case through a real file.
	path := filepath.Join(t.TempDir(), "copy.log")
	if err := os.WriteFile(path, []byte(syslogged(lines)), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := verifyAuditCmd([]string{path}, nil, &out, &errb); code != 0 || out.String() != "Audit copy verified: 5 events (#1–#5).\n" {
		t.Fatalf("file = %d %q", code, out.String())
	}

	// A copy that starts after #1 is fine; skipped lines are reported.
	code, o, _ := runVerify(t, "collector banner\n"+syslogged(lines[2:]))
	if code != 0 || o != "Audit copy verified: 3 events (#3–#5).\nSkipped 1 lines that are not audit events.\n" {
		t.Fatalf("starts at #3 = %d %q", code, o)
	}

	// A lost event.
	gap := []string{lines[0], lines[1], lines[3], lines[4]}
	code, o, _ = runVerify(t, syslogged(gap))
	if code != 3 || o != "Audit copy intact but incomplete: 4 events (#1–#5), missing #3.\n" {
		t.Fatalf("gap = %d %q", code, o)
	}

	// Hash mismatch.
	code, o, _ = runVerify(t, strings.Replace(syslogged(lines), `"n":1`, `"n":9`, 1))
	if code != 1 || o != "Audit copy broken at event #2.\n" {
		t.Fatalf("altered = %d %q", code, o)
	}

	// Conflicting duplicate: same id, altered details, hash untouched.
	dup := strings.Replace(lines[2], `"n":2`, `"n":7`, 1)
	if dup == lines[2] {
		t.Fatal("duplicate not altered")
	}
	code, o, _ = runVerify(t, syslogged(append(append([]string{}, lines...), dup)))
	if code != 1 || o != "Audit copy broken at event #3.\n" {
		t.Fatalf("conflict = %d %q", code, o)
	}
	// Identical duplicates stay fine.
	code, o, _ = runVerify(t, syslogged(append(append([]string{}, lines...), lines[2])))
	if code != 0 || o != "Audit copy verified: 5 events (#1–#5).\n" {
		t.Fatalf("identical dup = %d %q", code, o)
	}

	// A JSON-wrapped collector file has no audit events to check.
	wrapped := `{"message":"<109>1 2026-03-01T12:00:00Z rw rulewarden - audit - ` +
		strings.ReplaceAll(lines[0], `"`, `\"`) + `"}` + "\n"
	code, o, e := runVerify(t, wrapped)
	if code != 2 || o != "" || e != "No audit events found. If your collector wraps each line (for example in JSON), extract the message field first.\n" {
		t.Fatalf("wrapped = %d %q %q", code, o, e)
	}

	// Empty and no-brace input.
	for _, in := range []string{"", "no events here\n"} {
		code, o, e = runVerify(t, in)
		if code != 2 || o != "" || !strings.HasPrefix(e, "No audit events found.") {
			t.Fatalf("input %q = %d %q %q", in, code, o, e)
		}
	}
	if _, _, e = runVerify(t, ""); e != "No audit events found.\n" {
		t.Fatalf("empty stderr = %q", e)
	}
}

func TestFormatRanges(t *testing.T) {
	m := []audit.IDRange{{From: 17, To: 17}, {From: 40, To: 45}}
	if got := formatMissing(m); got != "missing #17, #40–#45" {
		t.Fatalf("got %q", got)
	}
	var many []audit.IDRange
	for i := int64(0); i < 25; i++ {
		many = append(many, audit.IDRange{From: 10 + i*2, To: 10 + i*2})
	}
	got := formatMissing(many)
	if !strings.HasSuffix(got, ", … and 5 more") || strings.Count(got, "#") != 20 {
		t.Fatalf("got %q", got)
	}
}
