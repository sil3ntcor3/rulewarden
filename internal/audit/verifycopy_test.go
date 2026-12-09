package audit

import (
	"bytes"
	"strings"
	"testing"
)

func TestVerifyCopy(t *testing.T) {
	e := newEnv(t)
	e.appendN(t, 4)
	var buf bytes.Buffer
	if err := e.log.Export(e.ctx, &buf, Filter{}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	prefix := "<109>1 2026-03-01T12:00:00Z rw rulewarden - audit - "
	var syslog []string
	for _, l := range lines {
		syslog = append(syslog, prefix+l)
	}

	if ok, n, _, err := VerifyCopy(strings.NewReader(strings.Join(syslog, "\n") + "\n\n")); !ok || n != 4 || err != nil {
		t.Fatalf("prefixed copy = %v, %d, %v", ok, n, err)
	}
	dup := append(append([]string{}, syslog[:3]...), syslog[2:]...)
	if ok, n, _, err := VerifyCopy(strings.NewReader(strings.Join(dup, "\n"))); !ok || n != 4 || err != nil {
		t.Fatalf("duplicated copy = %v, %d, %v", ok, n, err)
	}
	bad := strings.Replace(strings.Join(syslog, "\n"), `"role":"operator"`, `"role":"admin"`, 1)
	if ok, _, at, _ := VerifyCopy(strings.NewReader(bad)); ok || at != 1 {
		t.Fatalf("altered copy = %v, %d", ok, at)
	}
}
