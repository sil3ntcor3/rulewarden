package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

const unitBase = `*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
COMMIT
`

type call struct {
	payload string
	test    bool
}

// fakeRunner returns scripted iptables-save outputs and injects restore failures.
type fakeRunner struct {
	mu            sync.Mutex
	saves         []string // consumed in order; the last one repeats
	saveErr       error
	fail          func(n int, payload string, test bool) error // n counts restore calls from 1
	calls         []call
	nft           string
	statelessFail map[string]bool                     // "family name" -> NftListTableStateless fails
	onApply       func(f *fakeRunner, payload string) // called (locked) after each real restore
}

func (f *fakeRunner) SetMatchReady() bool                      { return true }
func (f *fakeRunner) SetNames(context.Context) (string, error) { return "", nil }
func (f *fakeRunner) SaveSet(context.Context, string) (string, error) {
	return "", errors.New("unexpected set read")
}
func (f *fakeRunner) RestoreSets(context.Context, string) error {
	return errors.New("unexpected set write")
}
func (f *fakeRunner) Save(context.Context, bool) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.saveErr != nil {
		return "", f.saveErr
	}
	s := f.saves[0]
	if len(f.saves) > 1 {
		f.saves = f.saves[1:]
	}
	return s, nil
}

func (f *fakeRunner) Restore(_ context.Context, payload string, test bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call{payload, test})
	if f.fail != nil {
		if err := f.fail(len(f.calls), payload, test); err != nil {
			return err
		}
	}
	if !test && f.onApply != nil {
		f.onApply(f, payload)
	}
	return nil
}

func (f *fakeRunner) Version(context.Context) (string, error) {
	return "iptables v1.8.11 (nf_tables)", nil
}
func (f *fakeRunner) NftListTables(context.Context) (string, error) {
	if f.nft == "" {
		return "", errors.New("no nft")
	}
	return f.nft, nil
}
func (f *fakeRunner) NftListTable(_ context.Context, family, name string) (string, error) {
	return "table " + family + " " + name + " {}\n", nil
}

func (f *fakeRunner) NftListTableStateless(_ context.Context, family, name string) (string, error) {
	if f.statelessFail[family+" "+name] {
		return "", errors.New("stateless listing failed")
	}
	return "table " + family + " " + name + " { stateless }\n", nil
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func unitEngine(t *testing.T, f *fakeRunner, mod func(*Config)) *Engine {
	t.Helper()
	cfg := Config{StateDir: t.TempDir(), ForeignEdits: true, Backend: BackendNFT, Log: quietLog(), Version: "test"}
	if mod != nil {
		mod(&cfg)
	}
	return NewEngine(cfg, f)
}

// change adds RW-INPUT and hooks it; after is the matching live state.
func change(t *testing.T) (rules.ChangeSet, string) {
	t.Helper()
	base, err := rules.Parse(unitBase)
	if err != nil {
		t.Fatal(err)
	}
	in := base.Lookup("filter", "INPUT")
	d := in.Clone()
	hook, _ := rules.ParseRule("-j RW-INPUT")
	d.Rules = append([]*rules.Rule{hook}, d.Rules...)
	r443, _ := rules.ParseRule("-p tcp -m tcp --dport 443 -j ACCEPT")
	cs := rules.ChangeSet{Family: rules.FamilyIPv4, Changes: []rules.ChainChange{
		{Table: "filter", Chain: "RW-INPUT", Op: rules.OpCreate, Desired: &rules.Chain{Name: "RW-INPUT", Rules: []*rules.Rule{r443}}},
		{Table: "filter", Chain: "INPUT", Op: rules.OpReplace, BaseHash: rules.ChainHash("filter", in), Desired: d},
	}}
	after, issues := rules.ApplyChangeSet(base, cs)
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	return cs, rules.Render(after)
}

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestApplyRequestChecks(t *testing.T) {
	cs, _ := change(t)
	ctx := context.Background()
	f := &fakeRunner{saves: []string{unitBase}}
	e := unitEngine(t, f, nil)
	for name, tc := range map[string]struct {
		id    string
		cs    rules.ChangeSet
		timer time.Duration
		want  string
	}{
		"timer too short": {"apply-0001", cs, time.Second, CodeBadRequest},
		"timer too long":  {"apply-0001", cs, time.Hour, CodeBadRequest},
		"bad id":          {"BAD ID", cs, time.Minute, CodeBadRequest},
		"short id":        {"abc", cs, time.Minute, CodeBadRequest},
		"ipv6":            {"apply-0001", rules.ChangeSet{Family: "ipv6", Changes: cs.Changes}, time.Minute, CodeBadRequest},
		"empty":           {"apply-0001", rules.ChangeSet{}, time.Minute, CodeBadRequest},
	} {
		if _, err := e.Apply(ctx, tc.id, "alice", tc.cs, tc.timer); code(err) != tc.want {
			t.Errorf("%s: err = %v, want %s", name, err, tc.want)
		}
	}
	if len(f.calls) != 0 {
		t.Fatal("restore called for a rejected request")
	}

	ro := unitEngine(t, f, func(c *Config) { c.ReadOnly = "test" })
	if _, err := ro.Apply(ctx, "apply-0001", "alice", cs, time.Minute); code(err) != CodeReadOnly {
		t.Errorf("read-only: %v", err)
	}
	if st := ro.Status(ctx); !st.ReadOnly || st.ReadOnlyReason != "test" || st.MinTimer != 15 || st.MaxTimer != 600 || st.IptablesVersion == "" {
		t.Errorf("status = %+v", st)
	}

	bad := unitEngine(t, &fakeRunner{saveErr: errors.New("boom")}, nil)
	if _, err := bad.Apply(ctx, "", "alice", cs, time.Minute); code(err) != CodeInternal {
		t.Errorf("save error: %v", err)
	}
	if _, err := bad.Snapshot(ctx, false); code(err) != CodeInternal {
		t.Errorf("snapshot save error: %v", err)
	}
	garbage := unitEngine(t, &fakeRunner{saves: []string{"*filter\n-A NOPE garbage\n"}}, nil)
	if _, err := garbage.Apply(ctx, "", "alice", cs, time.Minute); code(err) != CodeInternal {
		t.Errorf("unparsable live: %v", err)
	}
}

func TestApplyHappyPathAndConfirm(t *testing.T) {
	cs, after := change(t)
	ctx := context.Background()
	f := &fakeRunner{saves: []string{unitBase, after}}
	e := unitEngine(t, f, nil)
	res, err := e.Apply(ctx, "", "alice", cs, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !validID(res.ApplyID) || res.ObservedText != after {
		t.Fatalf("result = %+v", res)
	}
	// --test of apply, --test of rollback, real apply.
	if len(f.calls) != 3 || !f.calls[0].test || !f.calls[1].test || f.calls[2].test {
		t.Fatalf("calls = %+v", f.calls)
	}
	if !strings.Contains(f.calls[0].payload, "RW-INPUT") {
		t.Errorf("payload: %s", f.calls[0].payload)
	}
	p, err := Journal{Dir: e.cfg.StateDir}.Read()
	if err != nil || p == nil || p.AfterText != after || p.Rollback == "" {
		t.Fatalf("journal = %+v, %v", p, err)
	}
	if st := e.Status(ctx); st.Pending == nil || st.Pending.ApplyID != res.ApplyID {
		t.Fatalf("status pending = %+v", st.Pending)
	}
	if _, err := e.Confirm(ctx, "other-0001", "alice"); code(err) != CodeNotPending {
		t.Fatalf("confirm wrong id: %v", err)
	}
	if _, err := e.Rollback(ctx, "other-0001", "alice", ""); code(err) != CodeNotPending {
		t.Fatalf("rollback wrong id: %v", err)
	}
	o, err := e.Confirm(ctx, res.ApplyID, "bob")
	if err != nil || o.Result != "confirmed" || o.Actor != "bob" {
		t.Fatalf("confirm = %+v %v", o, err)
	}
	if b, err := os.ReadFile(filepath.Join(e.cfg.StateDir, "last-confirmed.rules")); err != nil || string(b) != after {
		t.Fatalf("last-confirmed: %v", err)
	}
	// Outcomes survive a restart.
	e2 := unitEngine(t, &fakeRunner{saves: []string{after}}, func(c *Config) { c.StateDir = e.cfg.StateDir })
	if err := e2.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if st := e2.Status(ctx); len(st.Recent) != 1 || st.Recent[0].Result != "confirmed" {
		t.Fatalf("recent = %+v", st.Recent)
	}
}

func TestApplyFailures(t *testing.T) {
	cs, after := change(t)
	ctx := context.Background()
	failOn := func(want int) func(int, string, bool) error {
		return func(n int, _ string, _ bool) error {
			if n == want {
				return errors.New("iptables-restore: line 3 failed")
			}
			return nil
		}
	}
	cases := map[string]struct {
		fail  func(int, string, bool) error
		saves []string
		want  string
	}{
		"test of apply fails":    {failOn(1), []string{unitBase}, CodeValidation},
		"test of rollback fails": {failOn(2), []string{unitBase}, CodeInternal},
		"kernel rejects":         {failOn(3), []string{unitBase}, CodeKernelRejected},
		"verify fails":           {nil, []string{unitBase, unitBase}, CodeVerifyFailed},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := &fakeRunner{saves: tc.saves, fail: tc.fail}
			e := unitEngine(t, f, nil)
			_, err := e.Apply(ctx, "apply-fail1", "alice", cs, time.Minute)
			if code(err) != tc.want {
				t.Fatalf("err = %v, want %s", err, tc.want)
			}
			if e.Status(ctx).Pending != nil {
				t.Fatal("left pending")
			}
			if p, _ := (Journal{Dir: e.cfg.StateDir}).Read(); p != nil {
				t.Fatal("journal left behind")
			}
		})
	}
	_ = after

	// Journal cannot be written: nothing applied.
	dir := t.TempDir()
	blocker := filepath.Join(dir, "state")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeRunner{saves: []string{unitBase}}
	e := unitEngine(t, f, func(c *Config) { c.StateDir = blocker })
	if _, err := e.Apply(ctx, "apply-fail2", "alice", cs, time.Minute); code(err) != CodeInternal {
		t.Fatalf("journal failure: %v", err)
	}
	for _, c := range f.calls {
		if !c.test {
			t.Fatal("kernel touched without a journal")
		}
	}

	// Tool-owned edit with the host gate closed.
	dock := `*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER-USER - [0:0]
-A FORWARD -j DOCKER-USER
-A DOCKER-USER -j RETURN
COMMIT
`
	base, _ := rules.Parse(dock)
	du := base.Lookup("filter", "DOCKER-USER")
	d := du.Clone()
	d.Rules = nil
	tcs := rules.ChangeSet{Changes: []rules.ChainChange{{Table: "filter", Chain: "DOCKER-USER", Op: rules.OpReplace, BaseHash: rules.ChainHash("filter", du), Desired: d}}}
	deny := unitEngine(t, &fakeRunner{saves: []string{dock}}, func(c *Config) { c.ForeignEdits = false })
	_, err := deny.Apply(ctx, "apply-fail3", "alice", tcs, time.Minute)
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != CodeForbiddenOwner || len(ee.Details) != 1 || ee.Details[0] != "docker" {
		t.Fatalf("deny: %v", err)
	}
	if !strings.Contains(ee.Error(), "forbidden_owner") && ee.Error() == "" {
		t.Fatal("error string")
	}
}

func TestRollbackFallbacks(t *testing.T) {
	cs, after := change(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		failFrom int // restore calls numbered after the 3 apply calls
		failTo   int
		fallback string
		result   string
	}{
		{"merged ok", 0, 0, "", "rolled_back"},
		{"merged --test fails, plain ok", 4, 4, "plain", "rolled_back"},
		{"merged apply fails twice, plain ok", 5, 6, "plain", "rolled_back"},
		{"merged apply fails once, retry ok", 5, 5, "", "rolled_back"},
		{"plain fails, minimal safe", 4, 5, "minimal-safe", "rolled_back"},
		{"everything fails", 4, 99, "minimal-safe", "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeRunner{saves: []string{unitBase, after}}
			f.fail = func(n int, _ string, test bool) error {
				if n >= tc.failFrom && n <= tc.failTo && tc.failFrom > 0 {
					return errors.New("restore failed")
				}
				return nil
			}
			e := unitEngine(t, f, nil)
			res, err := e.Apply(ctx, "apply-rb01", "alice", cs, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			o, err := e.Rollback(ctx, res.ApplyID, "bob", "")
			if err != nil {
				t.Fatal(err)
			}
			if o.Fallback != tc.fallback || o.Result != tc.result || !strings.Contains(o.Reason, "manual by bob") {
				t.Fatalf("outcome = %+v", o)
			}
			if tc.fallback == "minimal-safe" {
				last := f.calls[len(f.calls)-1].payload
				if !strings.Contains(last, "-D INPUT -j RW-INPUT") {
					t.Errorf("minimal safe payload: %s", last)
				}
			}
			if e.Status(ctx).Pending != nil {
				t.Fatal("still pending")
			}
		})
	}
}

func TestTimerFiresWithFakeClock(t *testing.T) {
	cs, after := change(t)
	f := &fakeRunner{saves: []string{unitBase, after}}
	e := unitEngine(t, f, func(c *Config) { c.MinTimer = time.Millisecond })
	if _, err := e.Apply(context.Background(), "apply-tim1", "alice", cs, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.Status(context.Background()).Pending != nil {
		if time.Now().After(deadline) {
			t.Fatal("timer did not fire")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st := e.Status(context.Background()); st.Recent[0].Reason != "timeout" {
		t.Fatalf("%+v", st.Recent)
	}
}

func TestSnapshotNative(t *testing.T) {
	f := &fakeRunner{saves: []string{unitBase}, nft: "table ip filter\ntable inet vpnclient\n"}
	e := unitEngine(t, f, nil)
	s, err := e.Snapshot(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.NativeTables) != 1 || s.NativeTables[0].Name != "vpnclient" || !strings.Contains(s.NativeText["inet vpnclient"], "vpnclient") {
		t.Fatalf("%+v", s)
	}
}

func TestSnapshotFillsNativeStateless(t *testing.T) {
	f := &fakeRunner{saves: []string{unitBase}, nft: "table ip filter\ntable inet vendor\n"}
	e := unitEngine(t, f, nil)
	s, err := e.Snapshot(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.NativeStateless["inet vendor"]; !strings.Contains(got, "stateless") {
		t.Fatalf("NativeStateless = %v", s.NativeStateless)
	}
	if got := s.NativeText["inet vendor"]; got == "" || strings.Contains(got, "stateless") {
		t.Fatalf("NativeText = %v", s.NativeText)
	}
}

func TestSnapshotStatelessFailureOmitsTable(t *testing.T) {
	f := &fakeRunner{saves: []string{unitBase}, nft: "table inet vendor\ntable inet other\n",
		statelessFail: map[string]bool{"inet vendor": true}}
	e := unitEngine(t, f, nil)
	s, err := e.Snapshot(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.NativeStateless["inet vendor"]; ok {
		t.Fatalf("failed table present: %v", s.NativeStateless)
	}
	if _, ok := s.NativeStateless["inet other"]; !ok {
		t.Fatalf("other table missing: %v", s.NativeStateless)
	}
	if _, ok := s.NativeText["inet vendor"]; !ok {
		t.Fatalf("NativeText should still hold the table: %v", s.NativeText)
	}
}

func TestNftListTableStatelessRejectsBadIdent(t *testing.T) {
	if _, err := (ExecRunner{}).NftListTableStateless(context.Background(), "inet", "a b;rm"); err == nil {
		t.Fatal("want error for unsafe identifier")
	}
}

func TestDecide(t *testing.T) {
	for name, tc := range map[string]struct {
		in   DetectInput
		want Backend
		err  string
	}{
		"nft evidence":           {DetectInput{Configured: "auto", NftRules: 3}, BackendNFT, ""},
		"legacy evidence":        {DetectInput{LegacyRules: 3}, BackendLegacy, ""},
		"both":                   {DetectInput{NftRules: 1, LegacyRules: 1}, "", "BOTH"},
		"configured mismatch":    {DetectInput{Configured: "nft", LegacyRules: 2}, "", "mismatch"},
		"alternatives mismatch":  {DetectInput{AlternativesTo: "/usr/sbin/iptables-legacy", NftRules: 2}, "", "mismatch"},
		"alternatives decides":   {DetectInput{AlternativesTo: "/usr/sbin/iptables-legacy"}, BackendLegacy, ""},
		"configured decides":     {DetectInput{Configured: "LEGACY"}, BackendLegacy, ""},
		"invalid":                {DetectInput{Configured: "pf"}, "", "invalid"},
		"nothing: default nft":   {DetectInput{}, BackendNFT, ""},
		"alternatives agree nft": {DetectInput{AlternativesTo: "/usr/sbin/iptables-nft", NftRules: 1}, BackendNFT, ""},
	} {
		got, _, err := Decide(tc.in)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: err = %v", name, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s: got %s %v", name, got, err)
		}
	}
	if n := CountRules("*filter\n-A INPUT -j ACCEPT\n[1:2] -A INPUT -j DROP\n# -A no\nCOMMIT\n"); n != 2 {
		t.Errorf("CountRules = %d", n)
	}
	if inc := IncompatibleTables("# Table `filter' is incompatible, use 'nft' tool.\n*nat\n"); len(inc) != 1 {
		t.Errorf("IncompatibleTables = %v", inc)
	}
	dir := t.TempDir()
	if err := os.Symlink("/usr/sbin/iptables-legacy", filepath.Join(dir, "iptables")); err != nil {
		t.Fatal(err)
	}
	if ReadAlternative(dir) != "/usr/sbin/iptables-legacy" || ReadAlternative("") != "" || ReadAlternative("/nonexistent") != "" {
		t.Error("ReadAlternative")
	}
	nft := &fakeRunner{saves: []string{unitBase}}
	legacy := &fakeRunner{saveErr: errors.New("no legacy")}
	if b, _, err := DetectBackend(context.Background(), "auto", dir, nft, legacy); err == nil || b != "" {
		t.Errorf("DetectBackend with legacy alternative but nft rules: %s %v", b, err)
	}
}

func TestJournalAndIDs(t *testing.T) {
	j := Journal{Dir: t.TempDir()}
	if p, err := j.Read(); p != nil || err != nil {
		t.Fatalf("empty journal: %v %v", p, err)
	}
	p := &Pending{ApplyID: "apply-j001", Actor: "alice", Phase1: "x"}
	if err := j.Write(p); err != nil {
		t.Fatal(err)
	}
	got, err := j.Read()
	if err != nil || got.ApplyID != "apply-j001" {
		t.Fatalf("%+v %v", got, err)
	}
	if err := j.Delete(); err != nil {
		t.Fatal(err)
	}
	if err := j.Delete(); err != nil {
		t.Fatalf("second delete: %v", err)
	}
	if err := os.WriteFile(filepath.Join(j.Dir, "pending.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := j.Read(); err == nil {
		t.Fatal("corrupt journal read without error")
	}
	if validID("a") || validID(strings.Repeat("a", 65)) || validID("UPPER-CASE") || !validID(newID()) {
		t.Fatal("validID")
	}
	for in, ok := range map[string]bool{"vpnclient": true, "x_y-1": true, "": false, "a b": false, "a;b": false} {
		if safeNftIdent(in) != ok {
			t.Errorf("safeNftIdent(%q)", in)
		}
	}
}

func TestDispatch(t *testing.T) {
	cs, after := change(t)
	f := &fakeRunner{saves: []string{unitBase, after}}
	s := &Server{Engine: unitEngine(t, f, nil), Log: quietLog()}
	ctx := context.Background()
	if r := s.dispatch(ctx, Request{V: 2, Op: OpStatus}); r.Error == nil || r.Error.Code != CodeBadRequest {
		t.Fatalf("version: %+v", r)
	}
	if r := s.dispatch(ctx, Request{V: 1, Op: OpApply}); r.Error == nil {
		t.Fatal("apply without change set")
	}
	r := s.dispatch(ctx, Request{V: 1, Op: OpApply, ApplyID: "apply-d001", Actor: "alice", ChangeSet: &cs, RollbackSeconds: 60})
	if r.Error != nil || r.Apply == nil {
		t.Fatalf("apply: %+v", r.Error)
	}
	if r := s.dispatch(ctx, Request{V: 1, Op: OpRollback, ApplyID: "apply-d001", Actor: "alice"}); r.Error != nil || r.Outcome == nil {
		t.Fatalf("rollback: %+v", r.Error)
	}
	if r := s.dispatch(ctx, Request{V: 1, Op: OpConfirm, ApplyID: "apply-d001"}); r.Error == nil || r.Error.Code != CodeNotPending {
		t.Fatalf("confirm after rollback: %+v", r)
	}
	if r := s.dispatch(ctx, Request{V: 1, Op: OpSnapshot}); r.Error != nil || r.Snapshot == nil {
		t.Fatalf("snapshot: %+v", r.Error)
	}
}

func TestSnapshotStatelessZeroTablesIsEmptyNotNil(t *testing.T) {
	f := &fakeRunner{saves: []string{unitBase}, nft: "table ip filter\n"}
	e := unitEngine(t, f, nil)
	s, err := e.Snapshot(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if s.NativeStateless == nil || len(s.NativeStateless) != 0 {
		t.Fatalf("NativeStateless = %#v, want empty non-nil", s.NativeStateless)
	}
}

func TestSnapshotStatelessJSON(t *testing.T) {
	for name, tc := range map[string]struct {
		in      map[string]string
		want    string
		wantNil bool
	}{
		"empty": {map[string]string{}, `"native_stateless":{}`, false},
		"nil":   {nil, `"native_stateless":null`, true},
	} {
		b, err := json.Marshal(Snapshot{NativeStateless: tc.in})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), tc.want) {
			t.Errorf("%s: %s lacks %s", name, b, tc.want)
		}
		var back Snapshot
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		if (back.NativeStateless == nil) != tc.wantNil {
			t.Errorf("%s: nil=%v after round trip", name, back.NativeStateless == nil)
		}
	}
}
