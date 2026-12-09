package audit

import (
	"bytes"
	"strings"
	"testing"
)

func copyLines(t *testing.T, n int) []string {
	t.Helper()
	e := newEnv(t)
	e.appendN(t, n)
	var buf bytes.Buffer
	if err := e.log.Export(e.ctx, &buf, Filter{}); err != nil {
		t.Fatal(err)
	}
	prefix := "<109>1 2026-03-01T12:00:00Z rw rulewarden - audit - "
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		out = append(out, prefix+l)
	}
	return out
}

func TestVerifyCopy(t *testing.T) {
	syslog := copyLines(t, 5)
	join := func(l []string) *strings.Reader { return strings.NewReader(strings.Join(l, "\n") + "\n\n") }

	res, err := VerifyCopy(join(syslog))
	if err != nil || res.Events != 5 || res.First != 1 || res.Last != 5 || res.BrokenAt != 0 || len(res.Missing) != 0 || res.Skipped != 0 {
		t.Fatalf("full copy = %+v, %v", res, err)
	}

	dup := append(append([]string{}, syslog[:3]...), syslog[2:]...)
	if res, _ := VerifyCopy(join(dup)); res.Events != 5 || res.BrokenAt != 0 || len(res.Missing) != 0 {
		t.Fatalf("identical duplicates = %+v", res)
	}

	if res, _ := VerifyCopy(join(syslog[2:])); res.Events != 3 || res.First != 3 || res.Last != 5 || res.BrokenAt != 0 || len(res.Missing) != 0 {
		t.Fatalf("copy starting at #3 = %+v", res)
	}

	gap := []string{syslog[0], syslog[1], syslog[3], syslog[4]}
	res, _ = VerifyCopy(join(gap))
	if res.BrokenAt != 0 || len(res.Missing) != 1 || res.Missing[0] != (IDRange{3, 3}) || res.Events != 4 {
		t.Fatalf("gap = %+v", res)
	}

	shuffled := []string{syslog[3], syslog[0], syslog[4], syslog[2], syslog[1]}
	if res, _ := VerifyCopy(join(shuffled)); res.Events != 5 || res.BrokenAt != 0 || len(res.Missing) != 0 {
		t.Fatalf("out of order = %+v", res)
	}

	bad := strings.Replace(strings.Join(syslog, "\n"), `"role":"operator"`, `"role":"admin"`, 1)
	if res, _ := VerifyCopy(strings.NewReader(bad)); res.BrokenAt != 1 {
		t.Fatalf("altered copy = %+v", res)
	}

	// Same id, altered details, hash left alone: a conflicting duplicate.
	altered := strings.Replace(syslog[2], `"type":`, `"type":"x","was":`, 1)
	if altered == syslog[2] {
		t.Fatal("test line not altered")
	}
	if res, _ := VerifyCopy(join(append(append([]string{}, syslog...), altered))); res.BrokenAt != 3 {
		t.Fatalf("conflicting duplicate = %+v", res)
	}
}

func TestVerifyCopySkipsNonEvents(t *testing.T) {
	wrapped := `{"message":"<109>1 - - - - - - {\"id\":1,\"hash\":\"aa\",\"prev_hash\":\"bb\"}"}`
	res, err := VerifyCopy(strings.NewReader(wrapped + "\nplain text\n\n{\"id\":0,\"hash\":\"a\",\"prev_hash\":\"b\"}\n"))
	if err != nil || res.Events != 0 || res.Skipped != 3 || res.BrokenAt != 0 {
		t.Fatalf("non-events = %+v, %v", res, err)
	}
}
