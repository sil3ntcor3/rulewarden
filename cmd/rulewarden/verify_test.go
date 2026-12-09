package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVerifyAuditCmd(t *testing.T) {
	var out, errb bytes.Buffer
	if code := verifyAuditCmd(nil, strings.NewReader("no events here\n"), &out, &errb); code != 0 || out.String() != "Audit copy verified: 0 events.\n" {
		t.Fatalf("empty = %d %q %q", code, out.String(), errb.String())
	}
	out.Reset()
	if code := verifyAuditCmd([]string{"a", "b"}, nil, &out, &errb); code != 2 {
		t.Fatalf("usage code = %d", code)
	}
	if code := verifyAuditCmd([]string{"/nonexistent/copy.log"}, nil, &out, &errb); code != 2 {
		t.Fatalf("missing file code = %d", code)
	}
	bad := `<109>1 - - - - - - {"id":1,"ts":"2026-03-01T12:00:00Z","type":"x","details":{},"prev_hash":"` + strings.Repeat("0", 64) + `","hash":"` + strings.Repeat("1", 64) + `"}`
	out.Reset()
	if code := verifyAuditCmd([]string{"-"}, strings.NewReader(bad), &out, &errb); code != 1 || out.String() != "Audit copy broken at event #1.\n" {
		t.Fatalf("broken = %d %q", code, out.String())
	}
}
