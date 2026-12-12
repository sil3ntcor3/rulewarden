package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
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

type env struct {
	log   *Log
	st    *store.Store
	clock *fakeClock
	path  string
	ctx   context.Context
}

func newEnv(t *testing.T) *env {
	t.Helper()
	clk := &fakeClock{t: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
	path := filepath.Join(t.TempDir(), "rw.db")
	st, err := store.OpenWithOptions(path, store.Options{Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return &env{log: New(st, clk), st: st, clock: clk, path: path, ctx: context.Background()}
}

// raw opens a second, independent connection to the database, as an attacker with write
// access to the volume would.
func (e *env) raw(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", e.path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func (e *env) appendN(t *testing.T, n int) []Record {
	t.Helper()
	var out []Record
	for i := 0; i < n; i++ {
		r, err := e.log.Append(e.ctx, Event{ActorID: 1, ActorName: "alice", ActorIP: "192.0.2.10", Type: UserUpdated,
			Target: fmt.Sprintf("bob-%d", i), Details: map[string]any{"role": "operator", "n": i}})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
		e.clock.Advance(time.Second)
	}
	return out
}

func TestCanonicalHashMatchesSpec(t *testing.T) {
	e := newEnv(t)
	when := time.Date(2026, 3, 1, 13, 0, 0, 500, time.FixedZone("CET", 3600))
	rec, err := e.log.Append(e.ctx, Event{
		ActorID: 1, ActorName: "alice", ActorIP: "192.0.2.10", Session: "deadbeef01020304",
		Type: UserCreated, Target: "bob",
		Details: map[string]any{"role": "viewer", "b": map[string]any{"z": 1, "a": true}, "note": "<a&b>", "at": when, "ratio": 1.5},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"actor_id":1,"actor_ip":"192.0.2.10","actor_name":"alice",` +
		`"details":{"at":"2026-03-01T12:00:00.0000005Z","b":{"a":true,"z":1},"note":"<a&b>","ratio":1.5,"role":"viewer"},` +
		`"id":1,"session":"deadbeef01020304","target":"bob","ts":"2026-03-01T12:00:00Z","type":"user.created"}`
	got, err := canonicalEvent(rec)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("canonical event\n got %s\nwant %s", got, want)
	}
	sum := sha256.Sum256(append(make([]byte, 32), []byte(want)...))
	if !bytes.Equal(rec.Hash, sum[:]) || !bytes.Equal(rec.PrevHash, make([]byte, 32)) {
		t.Fatalf("hash = %x, want %x", rec.Hash, sum)
	}
	if string(rec.Details) != `{"at":"2026-03-01T12:00:00.0000005Z","b":{"a":true,"z":1},"note":"<a&b>","ratio":1.5,"role":"viewer"}` {
		t.Fatalf("stored details = %s", rec.Details)
	}

	e.clock.Advance(time.Second)
	second, err := e.log.Append(e.ctx, Event{Type: ExecutorEvent, Target: "executor"})
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := canonicalEvent(second)
	want2 := `{"actor_id":0,"actor_ip":"","actor_name":"","details":{},"id":2,"session":"","target":"executor","ts":"2026-03-01T12:00:01Z","type":"executor.event"}`
	if string(c2) != want2 {
		t.Fatalf("second canonical = %s", c2)
	}
	sum2 := sha256.Sum256(append(append([]byte(nil), rec.Hash...), []byte(want2)...))
	if !bytes.Equal(second.PrevHash, rec.Hash) || !bytes.Equal(second.Hash, sum2[:]) {
		t.Fatal("second event does not chain onto the first")
	}
}

func TestAppendValidation(t *testing.T) {
	e := newEnv(t)
	if _, err := e.log.Append(e.ctx, Event{Type: "auth.hacked"}); !errors.Is(err, ErrUnknownType) {
		t.Errorf("unknown type = %v", err)
	}
	if _, err := e.log.Append(e.ctx, Event{Type: AuthLogin, Details: map[string]any{"bad": make(chan int)}}); err == nil {
		t.Error("unencodable details accepted")
	}
	if ok, at, err := e.log.Verify(e.ctx); !ok || at != 0 || err != nil {
		t.Errorf("empty log Verify = %v, %d, %v", ok, at, err)
	}
	if h, err := e.log.Head(e.ctx); err != nil || h.ID != 0 {
		t.Errorf("empty Head = %+v, %v", h, err)
	}
	if New(e.st, nil).clock == nil {
		t.Error("nil clock not defaulted")
	}
}

func TestSecretsAreRedacted(t *testing.T) {
	const secret = "hunter2-hunter2-SECRET-VALUE"
	tests := []struct {
		name    string
		details map[string]any
		paths   []string
	}{
		{"password", map[string]any{"password": secret}, []string{"password"}},
		{"mixed case", map[string]any{"NewPassword": secret}, []string{"NewPassword"}},
		{"totp", map[string]any{"totp": secret}, []string{"totp"}},
		{"totp secret", map[string]any{"totp_secret": secret}, []string{"totp_secret"}},
		{"secret", map[string]any{"secret": secret}, []string{"secret"}},
		{"dashed token", map[string]any{"setup-token": secret}, []string{"setup-token"}},
		{"recovery code", map[string]any{"recovery_code": secret}, []string{"recovery_code"}},
		{"nested", map[string]any{"user": map[string]any{"name": "bob", "password": secret}}, []string{"user.password"}},
		{"in array", map[string]any{"changes": []any{map[string]any{"secret_key": secret}}}, []string{"changes.secret_key"}},
		{"struct value", map[string]any{"form": struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}{"bob", secret}}, []string{"form.password"}},
		{"whole object under sensitive key", map[string]any{"secrets": map[string]any{"a": secret}}, []string{"secrets"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			rec, err := e.log.Append(e.ctx, Event{Type: UserUpdated, Target: "bob", Details: tc.details})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(rec.Details), secret) {
				t.Fatalf("secret in details: %s", rec.Details)
			}
			if !strings.Contains(string(rec.Details), redacted) {
				t.Fatalf("no redaction marker: %s", rec.Details)
			}
			if fmt.Sprint(rec.Redacted) != fmt.Sprint(tc.paths) {
				t.Fatalf("redacted paths = %v, want %v", rec.Redacted, tc.paths)
			}
			var buf bytes.Buffer
			if err := e.log.Export(e.ctx, &buf, Filter{}); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(buf.String(), secret) {
				t.Fatal("secret in export")
			}
			if ok, _, _ := e.log.Verify(e.ctx); !ok {
				t.Fatal("chain with redacted event does not verify")
			}
		})
	}
	for _, k := range []string{"username", "role", "target", "session_ref", "footprint", "ip"} {
		if isSensitiveKey(k) {
			t.Errorf("%q wrongly treated as sensitive", k)
		}
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	tests := []struct {
		name   string
		sql    string
		broken int64
	}{
		{"edit details", `UPDATE audit_events SET details = '{"role":"admin","n":2}' WHERE id = 3`, 3},
		{"edit actor", `UPDATE audit_events SET actor_name = 'mallory' WHERE id = 2`, 2},
		{"edit type", `UPDATE audit_events SET type = 'user.created' WHERE id = 4`, 4},
		{"edit timestamp", `UPDATE audit_events SET ts = '2020-01-01T00:00:00.000000000Z' WHERE id = 5`, 5},
		{"edit target of last", `UPDATE audit_events SET target = 'bob2' WHERE id = 6`, 6},
		{"delete middle row", `DELETE FROM audit_events WHERE id = 3`, 4},
		{"delete first row", `DELETE FROM audit_events WHERE id = 1`, 2},
		{"delete newest row", `DELETE FROM audit_events WHERE id = 6`, 6},
		{"delete two newest rows", `DELETE FROM audit_events WHERE id >= 5`, 5},
		{"replace hash", `UPDATE audit_events SET hash = zeroblob(32) WHERE id = 2`, 2},
		{"replace prev_hash", `UPDATE audit_events SET prev_hash = zeroblob(32) WHERE id = 4`, 4},
		{"renumber", `UPDATE audit_events SET id = 60 WHERE id = 6`, 60},
		{"delete everything", `DELETE FROM audit_events`, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.appendN(t, 6)
			if ok, _, err := e.log.Verify(e.ctx); !ok || err != nil {
				t.Fatalf("untampered chain: %v, %v", ok, err)
			}
			if _, err := e.raw(t).Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			ok, at, err := e.log.Verify(e.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if ok || at != tc.broken {
				t.Fatalf("Verify = %v, brokenAt %d; want false, %d", ok, at, tc.broken)
			}
		})
	}
}

func TestVerifyDetectsRechainedRow(t *testing.T) {
	// An attacker who edits a row and recomputes its own hash still breaks the next link.
	e := newEnv(t)
	recs := e.appendN(t, 4)
	forged := recs[1]
	forged.Details = json.RawMessage(`{"n":1,"role":"admin"}`)
	h, err := computeHash(forged.PrevHash, forged)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.raw(t).Exec(`UPDATE audit_events SET details = ?, hash = ? WHERE id = 2`, string(forged.Details), h); err != nil {
		t.Fatal(err)
	}
	if ok, at, _ := e.log.Verify(e.ctx); ok || at != 3 {
		t.Fatalf("Verify = %v, %d; want false, 3", ok, at)
	}
}

func TestVerifyAfterRestartAndCorruptDetails(t *testing.T) {
	e := newEnv(t)
	e.appendN(t, 3)
	// A fresh Log (process restart) has no remembered head but still verifies the chain.
	fresh := New(e.st, e.clock)
	if ok, _, err := fresh.Verify(e.ctx); !ok || err != nil {
		t.Fatalf("fresh Verify = %v, %v", ok, err)
	}
	if _, err := e.raw(t).Exec(`UPDATE audit_events SET details = 'not json' WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	if ok, at, err := fresh.Verify(e.ctx); ok || at != 2 || err != nil {
		t.Fatalf("corrupt details Verify = %v, %d, %v", ok, at, err)
	}
}

func TestConcurrentAppendsFormLinearChain(t *testing.T) {
	e := newEnv(t)
	const workers, each = 8, 25
	var wg sync.WaitGroup
	errs := make(chan error, workers*each)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			// Two Log instances share the store, like two handlers in one process.
			l := e.log
			if w%2 == 1 {
				l = New(e.st, e.clock)
			}
			for i := 0; i < each; i++ {
				if _, err := l.Append(e.ctx, Event{Type: AuthLogin, ActorName: fmt.Sprintf("w%d", w), Target: fmt.Sprint(i)}); err != nil {
					errs <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	ok, at, err := e.log.Verify(e.ctx)
	if !ok || err != nil {
		t.Fatalf("Verify after concurrent appends = %v, %d, %v", ok, at, err)
	}
	page, _ := e.log.List(e.ctx, Filter{Limit: 1000})
	if page.Total != workers*each {
		t.Fatalf("total = %d", page.Total)
	}
	for i, r := range page.Records {
		if r.ID != int64(i+1) {
			t.Fatalf("record %d has id %d", i, r.ID)
		}
	}
}

func TestListExportAndOfflineVerify(t *testing.T) {
	e := newEnv(t)
	events := []Event{
		{ActorID: 1, ActorName: "alice", ActorIP: "192.0.2.10", Type: AuthLogin, Target: "alice"},
		{ActorName: "", ActorIP: "203.0.113.9", Type: AuthLoginFailed, Target: "mallory"},
		{ActorID: 1, ActorName: "alice", Type: ApplyConfirmed, Target: "v7", Details: map[string]any{"diff": "+-A RW-INPUT -s 198.51.100.0/24 -j ACCEPT"}},
		{ActorID: 2, ActorName: "bob", Type: ApplyRolledBack, Target: "v8", Details: map[string]any{"reason": "timer"}},
		{ActorID: 1, ActorName: "alice", Type: TwoFAEnabled, Target: "alice"},
	}
	for _, ev := range events {
		if _, err := e.log.Append(e.ctx, ev); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(time.Minute)
	}
	t0 := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		f    Filter
		ids  []int64
	}{
		{"all newest first", Filter{Newest: true}, []int64{5, 4, 3, 2, 1}},
		{"actor", Filter{ActorID: 1}, []int64{1, 3, 5}},
		{"category auth", Filter{Types: CategoryTypes("auth")}, []int64{1, 2}},
		{"category confirm+rollback", Filter{Types: append(CategoryTypes("confirm"), CategoryTypes("rollback")...)}, []int64{3, 4}},
		{"category 2fa", Filter{Types: CategoryTypes("2fa")}, []int64{5}},
		{"time range", Filter{Since: t0.Add(time.Minute), Until: t0.Add(3 * time.Minute)}, []int64{2, 3}},
		{"text in details", Filter{Text: "198.51.100"}, []int64{3}},
		{"text ip", Filter{Text: "203.0.113.9"}, []int64{2}},
		{"paging", Filter{Limit: 2, Offset: 2}, []int64{3, 4}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := e.log.List(e.ctx, tc.f)
			if err != nil {
				t.Fatal(err)
			}
			var got []int64
			for _, r := range p.Records {
				got = append(got, r.ID)
			}
			if fmt.Sprint(got) != fmt.Sprint(tc.ids) {
				t.Fatalf("ids = %v, want %v", got, tc.ids)
			}
		})
	}
	head, err := e.log.Head(e.ctx)
	if err != nil || head.ID != 5 || head.Type != TwoFAEnabled {
		t.Fatalf("Head = %+v, %v", head, err)
	}

	var buf bytes.Buffer
	if err := e.log.Export(e.ctx, &buf, Filter{}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("export has %d lines", len(lines))
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first["prev_hash"] != strings.Repeat("0", 64) || len(first["hash"].(string)) != 64 || first["ts"] != "2026-03-01T12:00:00Z" {
		t.Fatalf("first line = %v", first)
	}
	if ok, at, err := VerifyNDJSON(strings.NewReader(buf.String())); !ok || err != nil {
		t.Fatalf("VerifyNDJSON = %v, %d, %v", ok, at, err)
	}

	tampered := strings.Replace(buf.String(), `"reason":"timer"`, `"reason":"manual"`, 1)
	if ok, at, _ := VerifyNDJSON(strings.NewReader(tampered)); ok || at != 4 {
		t.Fatalf("tampered export = %v, %d", ok, at)
	}
	dropped := strings.Join(append(append([]string{}, lines[:2]...), lines[3:]...), "\n")
	if ok, _, _ := VerifyNDJSON(strings.NewReader(dropped)); !ok {
		// A gap in ids is allowed (filtered export); each line still verifies.
		t.Fatal("export with an id gap rejected")
	}
	swapped := strings.Join([]string{lines[0], lines[1], strings.Replace(lines[2], `"id":3`, `"id":2`, 1)}, "\n")
	if ok, _, _ := VerifyNDJSON(strings.NewReader(swapped)); ok {
		t.Fatal("renumbered export accepted")
	}
	badLines := []string{
		"not json",
	}
	for _, l := range badLines {
		if _, _, err := VerifyNDJSON(strings.NewReader(l)); err == nil {
			t.Errorf("VerifyNDJSON(%q) no error", l)
		}
	}
	brokenFields := []struct{ old, new string }{
		{`"ts":"2026-03-01T12:00:00Z"`, `"ts":"yesterday"`},
		{`"prev_hash":"` + strings.Repeat("0", 64), `"prev_hash":"zz` + strings.Repeat("0", 62)},
	}
	for _, bf := range brokenFields {
		if ok, at, _ := VerifyNDJSON(strings.NewReader(strings.Replace(lines[0], bf.old, bf.new, 1))); ok || at != 1 {
			t.Errorf("broken %q: %v, %d", bf.new, ok, at)
		}
	}
	// A forged first line with a non-genesis prev_hash.
	fake := Record{ID: 1, TS: t0, Type: AuthLogin}
	prev := bytes.Repeat([]byte{1}, 32)
	h, _ := computeHash(prev, fake)
	forged := fmt.Sprintf(`{"id":1,"ts":"2026-03-01T12:00:00Z","actor_id":0,"actor_name":"","actor_ip":"","session":"","type":"auth.login","target":"","details":{},"prev_hash":"%x","hash":"%x"}`, prev, h)
	if ok, at, _ := VerifyNDJSON(strings.NewReader(forged + "\n\n")); ok || at != 1 {
		t.Errorf("non-genesis start accepted: %v %d", ok, at)
	}

	buf.Reset()
	if err := e.log.Export(e.ctx, &buf, Filter{Types: CategoryTypes("apply"), Newest: true}); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(buf.String(), "\n"); n != 2 {
		t.Fatalf("filtered export lines = %d", n)
	}
	if ok, _, _ := VerifyNDJSON(&buf); !ok {
		t.Fatal("filtered export does not verify per line")
	}
	ctx, cancel := context.WithCancel(e.ctx)
	cancel()
	if err := e.log.Export(ctx, &bytes.Buffer{}, Filter{}); err == nil {
		t.Error("export with cancelled context succeeded")
	}
	if _, err := e.log.List(ctx, Filter{}); err == nil {
		t.Error("list with cancelled context succeeded")
	}
	if _, _, err := e.log.Verify(ctx); err == nil {
		t.Error("verify with cancelled context succeeded")
	}
}

func TestTypes(t *testing.T) {
	if len(Types()) != 38 || !DriftDismissed.Valid() || !AuthLoginThrottled.Valid() || AuthLoginThrottled.Category() != "auth" {
		t.Fatalf("%d types", len(Types()))
	}
	if tt := CategoryTypes("template"); len(tt) != 1 || tt[0] != "template.*" {
		t.Fatalf("template types %v", tt)
	}
	seen := map[Type]bool{}
	for _, ty := range Types() {
		if !ty.Valid() || seen[ty] || !strings.Contains(string(ty), ".") {
			t.Errorf("bad type %q", ty)
		}
		seen[ty] = true
	}
	if Type("auth.nope").Valid() {
		t.Error("unknown type valid")
	}
	if TwoFARecoveryUsed.Category() != "2fa" || ApplyRolledBack.Category() != "apply" {
		t.Error("Category wrong")
	}
	tests := []struct {
		cat  string
		want []string
	}{
		{"auth", []string{"auth.*"}},
		{"audit", []string{"audit.*"}},
		{"confirm", []string{"apply.confirmed"}},
		{"rollback", []string{"apply.rolled_back"}},
		{"nonsense", nil},
	}
	for _, tc := range tests {
		if got := CategoryTypes(tc.cat); fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("CategoryTypes(%q) = %v", tc.cat, got)
		}
	}
	// Every category maps to at least one real type.
	for _, ty := range Types() {
		if CategoryTypes(ty.Category()) == nil {
			t.Errorf("category of %q has no filter", ty)
		}
	}
}

func TestCanonicalHelpers(t *testing.T) {
	if _, err := decodeJSON([]byte(`{} {}`)); err == nil {
		t.Error("trailing data accepted")
	}
	if _, err := decodeJSON([]byte(`{`)); err == nil {
		t.Error("truncated JSON accepted")
	}
	var nilTime *time.Time
	got := normalizeTimes(map[string]any{"a": []any{nilTime, time.Unix(0, 0)}, "b": &time.Time{}})
	b, _ := json.Marshal(got)
	if string(b) != `{"a":[null,"1970-01-01T00:00:00Z"],"b":"0001-01-01T00:00:00Z"}` {
		t.Errorf("normalizeTimes = %s", b)
	}
	d, red, err := canonicalDetails(nil)
	if string(d) != "{}" || red != nil || err != nil {
		t.Errorf("canonicalDetails(nil) = %s, %v, %v", d, red, err)
	}
}

func TestExportLineMatchesExport(t *testing.T) {
	e := newEnv(t)
	for _, ev := range []Event{
		{ActorID: 1, ActorName: "alice", ActorIP: "192.0.2.10", Type: AuthLogin, Target: "alice"},
		{Type: SettingsChanged, Target: "syslog", Details: map[string]any{"html": "<a&b>", "host": "logs.example.com"}},
	} {
		if _, err := e.log.Append(e.ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := e.log.Export(e.ctx, &buf, Filter{}); err != nil {
		t.Fatal(err)
	}
	var want []string
	err := e.st.EachAudit(e.ctx, store.AuditFilter{}, func(r store.AuditRow) error {
		line, err := ExportLine(recordFromRow(r))
		if err != nil {
			return err
		}
		if bytes.HasSuffix(line, []byte("\n")) {
			t.Errorf("line %d ends in a newline", r.ID)
		}
		want = append(want, string(line)+"\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := buf.String(); got != strings.Join(want, "") {
		t.Fatalf("Export:\n%s\nExportLine:\n%s", got, strings.Join(want, ""))
	}
	if !strings.Contains(buf.String(), `"<a&b>"`) {
		t.Errorf("HTML escaped: %s", buf.String())
	}
	// A record without details exports {} like Export does.
	line, err := ExportLine(Record{ID: 9, TS: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC), Type: AuthLogin})
	if err != nil || !strings.Contains(string(line), `"details":{}`) {
		t.Fatalf("empty details: %s %v", line, err)
	}
}

func TestOnAppend(t *testing.T) {
	e := newEnv(t)
	var calls int
	var mu sync.Mutex
	e.log.OnAppend(func() {
		mu.Lock()
		calls++
		mu.Unlock()
		// The event is committed before the hook runs.
		if h, err := e.st.GetAuditHead(e.ctx); err != nil || h.ID != int64(calls) {
			t.Errorf("hook ran before commit: head %d calls %d err %v", h.ID, calls, err)
		}
	})
	for range 3 {
		if _, err := e.log.Append(e.ctx, Event{Type: AuthLogin, Target: "alice"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.log.Append(e.ctx, Event{Type: "nope"}); err == nil {
		t.Fatal("unknown type accepted")
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 3 {
		t.Fatalf("hook called %d times, want 3", calls)
	}
}

// A second process (rulewarden recover) appends to the same database. The first process's
// tail-truncation check must not take that for a break.
func TestVerifyAfterForeignAppend(t *testing.T) {
	e := newEnv(t)
	other, err := store.OpenWithOptions(e.path, store.Options{Clock: e.clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	b := New(other, e.clock)
	ev := Event{Type: UserUnlocked, Target: "alice"}
	if _, err := e.log.Append(e.ctx, ev); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Append(e.ctx, ev); err != nil {
		t.Fatal(err)
	}
	if ok, at, err := e.log.Verify(e.ctx); err != nil || !ok {
		t.Fatalf("verify: ok=%v at=%d err=%v", ok, at, err)
	}
}
