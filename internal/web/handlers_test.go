package web

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/auth"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/owners"
	"github.com/sil3ntcor3/rulewarden/internal/persist"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// fixture is a small Docker host: SSH allowed, one published port, INPUT policy ACCEPT.
const fixture = `*raw
:PREROUTING ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -s 198.51.100.0/24 ! -o docker0 -j MASQUERADE
-A DOCKER -i docker0 -j RETURN
-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 198.51.100.2:80
COMMIT
*filter
:INPUT ACCEPT [10:1000]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER - [0:0]
:DOCKER-USER - [0:0]
:RW-INPUT - [0:0]
-A INPUT -j RW-INPUT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A FORWARD -j DOCKER-USER
-A FORWARD -o docker0 -j DOCKER
-A DOCKER -d 198.51.100.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT
-A DOCKER-USER -j RETURN
-A RW-INPUT -s 203.0.113.0/24 -j DROP
COMMIT
`

// fakeExec applies change sets to an in-memory ruleset, like the executor does to the kernel.
type fakeExec struct {
	mu        sync.Mutex
	text      string
	before    string
	pending   *executor.PendingInfo
	recent    []executor.Outcome
	applyErr  error
	statusErr error // Status fails while set
	// persistence
	status     executor.Status // PersistMode, PersistDetected, PersistFile, HasConfirmed
	persistErr error
	persisted  int
	// hook repair: repairFn answers RepairHooks (nil: nothing repaired); calls are recorded.
	repairFn    func(actor string, hooks []string) (*executor.Outcome, error)
	repairCalls []repairCall
	snapshotErr error // Snapshot fails while set
	// native nftables tables, their `nft list table` text and the executor's extra prefixes
	native     []owners.NativeTable
	nativeText map[string]string
	// nativeStateless is the `nft --stateless list table` text per table; nil means the
	// executor returned no listing.
	nativeStateless map[string]string
	extra           []owners.Prefix
	// phase 2: chains the pending apply deletes, removed (-X) on confirm unless phase2Err
	// is set, which leaves them empty, as a failed phase 2 does in the executor.
	deletes   []rules.ChainChange
	phase2Err bool
}

type repairCall struct {
	actor string
	hooks []string
}

func (f *fakeExec) Status(context.Context) (*executor.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	st := &executor.Status{Version: "test", Backend: "nft", IptablesVersion: "v1.8.11 (nf_tables)",
		ForeignEdits: true, PersistMode: f.status.PersistMode, PersistDetected: f.status.PersistDetected,
		PersistFile: f.status.PersistFile, ExtraPrefixes: f.extra, HasConfirmed: f.status.HasConfirmed, MinTimer: 15, MaxTimer: 600, Recent: f.recent}
	if st.PersistMode == "" {
		st.PersistMode = executor.PersistNone
	}
	if f.pending != nil {
		p := *f.pending
		st.Pending = &p
	}
	return st, nil
}

func (f *fakeExec) Snapshot(context.Context, bool) (*executor.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.snapshotErr != nil {
		return nil, f.snapshotErr
	}
	return &executor.Snapshot{Taken: time.Now(), SaveText: f.text, NativeTables: f.native, NativeText: f.nativeText, NativeStateless: f.nativeStateless}, nil
}

func (f *fakeExec) Apply(_ context.Context, id, actor string, cs rules.ChangeSet, secs int) (*executor.ApplyResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.applyErr != nil {
		return nil, f.applyErr
	}
	if f.pending != nil {
		return nil, errors.New("another apply is pending")
	}
	rs, err := rules.Parse(f.text)
	if err != nil {
		return nil, err
	}
	next, issues := rules.ApplyChangeSet(rs, cs)
	if len(issues) > 0 {
		return nil, &rules.IssuesError{Issues: issues}
	}
	// Phase 1 only flushes a deleted chain; -X runs in phase 2 when the apply is confirmed.
	f.deletes = nil
	for _, ch := range cs.Changes {
		if ch.Op == rules.OpDelete {
			keepFlushed(rs, next, ch.Table, ch.Chain)
			f.deletes = append(f.deletes, ch)
		}
	}
	f.before, f.text = f.text, rules.Render(next)
	now := time.Now()
	f.pending = &executor.PendingInfo{ApplyID: id, Actor: actor, Started: now, Deadline: now.Add(time.Duration(secs) * time.Second)}
	return &executor.ApplyResult{ApplyID: id, Deadline: f.pending.Deadline, ObservedText: f.text}, nil
}

func (f *fakeExec) finish(id, actor, result string) (*executor.Outcome, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pending == nil || f.pending.ApplyID != id {
		return nil, errors.New("no such pending apply")
	}
	if result == "rolled_back" {
		f.text = f.before
	}
	if result == "confirmed" && len(f.deletes) > 0 && !f.phase2Err {
		rs, err := rules.Parse(f.text)
		if err != nil {
			return nil, err
		}
		for _, ch := range f.deletes {
			t := rs.Table(ch.Table)
			for i, c := range t.Chains {
				if c.Name == ch.Chain {
					t.Chains = append(t.Chains[:i], t.Chains[i+1:]...)
					break
				}
			}
		}
		f.text = rules.Render(rs)
	}
	f.deletes = nil
	o := executor.Outcome{ApplyID: id, Actor: actor, Result: result, At: time.Now()}
	f.pending = nil
	f.recent = append([]executor.Outcome{o}, f.recent...)
	return &o, nil
}

// keepFlushed puts chain back into next, empty and at its position in base, the way the
// executor's phase 1 leaves a chain the change set deletes. The position is right after the
// nearest chain before it in base that next still has, so several deletes, in any order and
// next to chains the change set created, all land where base had them.
func keepFlushed(base, next *rules.Ruleset, table, chain string) {
	bt, nt := base.Table(table), next.Table(table)
	if bt == nil || nt == nil {
		return
	}
	at := slices.IndexFunc(bt.Chains, func(c *rules.Chain) bool { return c.Name == chain })
	if at < 0 {
		return
	}
	pos := 0
	for i := at - 1; i >= 0; i-- {
		name := bt.Chains[i].Name
		if j := slices.IndexFunc(nt.Chains, func(c *rules.Chain) bool { return c.Name == name }); j >= 0 {
			pos = j + 1
			break
		}
	}
	flushed := &rules.Chain{Name: chain, Rules: []*rules.Rule{}}
	nt.Chains = append(nt.Chains[:pos], append([]*rules.Chain{flushed}, nt.Chains[pos:]...)...)
}

func (f *fakeExec) Confirm(_ context.Context, id, actor string) (*executor.Outcome, error) {
	return f.finish(id, actor, "confirmed")
}

func (f *fakeExec) Rollback(_ context.Context, id, actor, _ string) (*executor.Outcome, error) {
	return f.finish(id, actor, "rolled_back")
}

func (f *fakeExec) Persist(_ context.Context, actor, expectHash string) (*executor.Outcome, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.persistErr != nil {
		return nil, f.persistErr
	}
	rs, err := rules.ParseLive(f.text)
	if err != nil {
		return nil, err
	}
	if persist.StateHash(rs) != expectHash {
		return nil, &executor.Error{Code: executor.CodeConflict, Message: "the live ruleset changed since it was reviewed"}
	}
	f.persisted++
	return &executor.Outcome{ApplyID: "persist-1", Actor: actor, Result: "persisted", At: time.Now(), Persisted: f.status.PersistDetected}, nil
}

func (f *fakeExec) RewriteBootFile(_ context.Context, actor string) (*executor.Outcome, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.status.PersistDetected {
		return nil, &executor.Error{Code: executor.CodeBadRequest, Message: "netfilter-persistent is not in use on this host"}
	}
	f.status.PersistFile = "intact"
	return &executor.Outcome{ApplyID: "rewrite-1", Actor: actor, Result: "boot-file-rewritten", At: time.Now(), Persisted: true}, nil
}

func (f *fakeExec) RepairHooks(_ context.Context, actor string, hooks []string) (*executor.Outcome, error) {
	f.mu.Lock()
	f.repairCalls = append(f.repairCalls, repairCall{actor: actor, hooks: append([]string(nil), hooks...)})
	fn := f.repairFn
	f.mu.Unlock()
	if fn == nil {
		return &executor.Outcome{Actor: actor, Result: "hooks-repaired", At: time.Now()}, nil
	}
	return fn(actor, hooks) // without f.mu: fn may change the fake ruleset
}

type harness struct {
	t    *testing.T
	srv  *Server
	ts   *httptest.Server
	c    *http.Client
	exec *fakeExec
	st   *store.Store
	auth *auth.Service
	clk  *testClock
}

// testClock is a settable clock shared by auth and audit in the harness.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock() *testClock { return &testClock{t: time.Now().UTC()} }

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

var cheap = auth.Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessFull(t, fixture, nil)
}

// newHarnessText is newHarness with live as the fake kernel's ruleset at bootstrap.
func newHarnessText(t *testing.T, live string) *harness {
	t.Helper()
	return newHarnessFull(t, live, nil)
}

// newHarnessWith is newHarness with a hook to change the auth configuration.
func newHarnessWith(t *testing.T, mutate func(*auth.Config)) *harness {
	t.Helper()
	return newHarnessFull(t, fixture, mutate)
}

// newHarnessFull builds the harness with live as the fake kernel's ruleset and mutate, when not
// nil, applied to the auth configuration.
func newHarnessFull(t *testing.T, live string, mutate func(*auth.Config)) *harness {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "rw.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	box, err := auth.NewSecretBox(key, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clk := newTestClock()
	acfg := auth.Config{PasswordParams: cheap, RecoveryParams: cheap, Clock: clk}
	if mutate != nil {
		mutate(&acfg)
	}
	as, err := auth.New(st, box, acfg)
	if err != nil {
		t.Fatal(err)
	}
	fe := &fakeExec{text: live}
	cfg := Config{Listen: "127.0.0.1:9473", DataDir: dir, SSHPorts: []uint16{22}, HostLabel: "test", Version: "test"}
	srv, err := New(Deps{Cfg: cfg, Store: st, Auth: as, Audit: audit.New(st, clk), Exec: fe,
		Log: slog.New(slog.NewTextHandler(tWriter{t}, &slog.HandlerOptions{Level: slog.LevelWarn}))})
	if err != nil {
		t.Fatal(err)
	}
	srv.backoff.now = clk.Now
	srv.bootstrapVersion(context.Background())
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(ts.Close)
	c := ts.Client()
	c.Jar, _ = cookiejar.New(nil)
	return &harness{t: t, srv: srv, ts: ts, c: c, exec: fe, st: st, auth: as, clk: clk}
}

var templateErr = regexp.MustCompile(`template: |html/template|<no value>|%!`)

func (h *harness) check(resp *http.Response, err error, want int) string {
	h.t.Helper()
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	body := string(b)
	if resp.StatusCode != want {
		h.t.Fatalf("%s %s: status %d, want %d\n%s", resp.Request.Method, resp.Request.URL.Path, resp.StatusCode, want, excerpt(body))
	}
	if m := templateErr.FindString(body); m != "" {
		h.t.Fatalf("%s: template problem %q\n%s", resp.Request.URL.Path, m, excerpt(body))
	}
	return body
}

func excerpt(s string) string {
	if i := strings.Index(s, `<main`); i >= 0 {
		s = s[i:]
	}
	if len(s) > 3000 {
		s = s[:3000]
	}
	return s
}

func (h *harness) get(path string, want int) string {
	h.t.Helper()
	resp, err := h.c.Get(h.ts.URL + path)
	return h.check(resp, err, want)
}

func (h *harness) post(path string, form url.Values, want int) string {
	h.t.Helper()
	resp, err := h.c.PostForm(h.ts.URL+path, form)
	return h.check(resp, err, want)
}

const pw = "orchid-lantern-basalt-42"

func (h *harness) setup() {
	h.t.Helper()
	tok, err := h.auth.EnsureSetupToken(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	h.get("/", http.StatusOK) // redirected to /setup
	h.post("/setup", url.Values{"token": {tok}, "username": {"alice"}, "password": {pw}, "password2": {pw}}, http.StatusOK)
}

func TestPagesRenderAndApplyFlow(t *testing.T) {
	h := newHarness(t)
	if body := h.get("/", http.StatusOK); !strings.Contains(body, "setup") {
		t.Fatalf("expected setup page, got\n%s", excerpt(body))
	}
	h.setup()
	if body := h.get("/", http.StatusOK); !strings.Contains(body, "Dashboard") && !strings.Contains(body, "dashboard") {
		t.Fatalf("expected dashboard after setup\n%s", excerpt(body))
	}

	for _, p := range []string{
		"/ruleset/filter", "/ruleset/filter/INPUT", "/ruleset/filter/INPUT?counters=1", "/ruleset/filter/DOCKER",
		"/ruleset/nat/DOCKER", "/ruleset/raw/PREROUTING", "/ruleset/nft", "/ruleset/filter/RW-INPUT/rules/new",
		"/ruleset/filter/RW-INPUT/rules/1/edit", "/draft", "/apply", "/history", "/history/1", "/coexistence",
		"/audit", "/audit?verify=1", "/admin/users", "/admin/settings", "/account", "/account/password",
	} {
		h.get(p, http.StatusOK)
	}
	h.get("/ruleset/filter/NOPE", http.StatusNotFound)

	// Locked Docker chain: edits are refused.
	body := h.post("/ruleset/filter/DOCKER/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"81"}, "target": {"ACCEPT"}}, http.StatusForbidden)
	if !strings.Contains(body, "read-only until an admin unlocks") {
		t.Fatalf("expected a lock message\n%s", excerpt(body))
	}

	// Preview fragment.
	body = h.post("/ruleset/filter/RW-INPUT/rules/preview", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}, "comment": {"web"}}, http.StatusOK)
	if !strings.Contains(body, "--dport 443") {
		t.Fatalf("preview missing rule\n%s", body)
	}
	// Invalid input is reported, not saved.
	body = h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"99999"}, "target": {"ACCEPT"}}, http.StatusUnprocessableEntity)
	if !strings.Contains(body, "dport") {
		t.Fatalf("expected a dport error\n%s", excerpt(body))
	}

	// Add a rule, move it, see it in the draft.
	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}, "comment": {"web"}}, http.StatusOK)
	h.post("/ruleset/filter/RW-INPUT/rules/2/move", url.Values{"to": {"1"}}, http.StatusOK)
	body = h.get("/ruleset/filter/RW-INPUT", http.StatusOK)
	if !strings.Contains(body, "changed in draft") {
		t.Fatalf("chain should show draft changes\n%s", excerpt(body))
	}
	body = h.get("/draft", http.StatusOK)
	if !strings.Contains(body, "--dport 443") || !strings.Contains(body, "Lockout analysis") {
		t.Fatalf("draft page incomplete\n%s", excerpt(body))
	}

	// Apply, see it pending, confirm.
	h.post("/draft/apply", url.Values{"comment": {"allow https"}, "timer": {"60"}}, http.StatusOK)
	h.exec.mu.Lock()
	pending := h.exec.pending
	applied := h.exec.text
	h.exec.mu.Unlock()
	if pending == nil || !strings.Contains(applied, "--dport 443") {
		t.Fatalf("apply did not reach the executor (pending=%v)", pending)
	}
	body = h.get("/apply", http.StatusOK)
	if !strings.Contains(body, pending.ApplyID) || !strings.Contains(body, "Confirm") {
		t.Fatalf("apply page missing pending apply\n%s", excerpt(body))
	}
	h.get("/apply/status", http.StatusOK)
	h.get("/", http.StatusOK) // banner
	h.post("/apply/confirm", url.Values{"apply_id": {pending.ApplyID}}, http.StatusOK)
	v, err := h.st.LatestVersion(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(v.Status) != "confirmed" || v.Comment != "allow https" {
		t.Fatalf("latest version = %+v", v)
	}
	if d, err := h.st.GetDraft(context.Background(), 1); err == nil && len(d.ChangeSet.Changes) > 0 {
		t.Fatalf("draft should be pruned after confirm: %+v", d.ChangeSet)
	}
	h.get("/history", http.StatusOK)
	body = h.get("/history/"+strconv.FormatInt(v.ID, 10), http.StatusOK)
	if !strings.Contains(body, "Prepare revert draft") {
		t.Fatalf("version page lacks revert\n%s", excerpt(body))
	}

	// Revert to v1, apply it, roll it back.
	h.post("/history/1/revert", url.Values{}, http.StatusOK)
	body = h.get("/draft", http.StatusOK)
	if !strings.Contains(body, "restores") {
		t.Fatalf("revert draft not marked\n%s", excerpt(body))
	}
	h.post("/draft/apply", url.Values{"comment": {"revert"}, "timer": {"30"}}, http.StatusOK)
	h.exec.mu.Lock()
	pending = h.exec.pending
	h.exec.mu.Unlock()
	if pending == nil {
		t.Fatal("revert apply not pending")
	}
	h.post("/apply/rollback", url.Values{"apply_id": {pending.ApplyID}}, http.StatusOK)
	if !strings.Contains(h.exec.text, "--dport 443") {
		t.Fatal("rollback should restore the confirmed rule")
	}

	// Audit export is NDJSON and the chain verifies.
	resp, err := h.c.Get(h.ts.URL + "/audit/export")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), `"apply.confirmed"`) {
		t.Fatalf("export lacks apply.confirmed:\n%s", b)
	}
	if body := h.get("/audit?verify=1", http.StatusOK); !strings.Contains(body, "Chain verified:") {
		t.Fatal("audit chain should verify")
	}
}

func TestRiskyApplyNeedsPhrase(t *testing.T) {
	h := newHarness(t)
	h.setup()
	// Policy DROP on INPUT and delete the SSH rule: the SSH and UI probes regress.
	h.post("/ruleset/filter/INPUT/policy", url.Values{"policy": {"DROP"}}, http.StatusOK)
	body := h.get("/draft", http.StatusOK)
	if !strings.Contains(body, "may lock you out") {
		t.Fatalf("expected risky level\n%s", excerpt(body))
	}
	h.post("/draft/apply", url.Values{"comment": {"tighten"}, "timer": {"60"}}, http.StatusUnprocessableEntity)
	if h.exec.pending != nil {
		t.Fatal("risky apply without phrase must not reach the executor")
	}
	h.post("/draft/apply", url.Values{"comment": {"tighten"}, "timer": {"60"}, "phrase": {RiskPhrase}}, http.StatusOK)
	if h.exec.pending == nil {
		t.Fatal("risky apply with phrase should be pending")
	}
}

func TestToolOwnedNeedsUnlockAndAck(t *testing.T) {
	h := newHarness(t)
	h.setup()
	// Unlock needs a fresh step-up; setup's sign-in counts only within the window, so reauth.
	h.post("/admin/reauth", url.Values{"password": {pw}, "next": {"/admin/settings"}}, http.StatusOK)
	h.post("/admin/settings/protection", url.Values{"owner": {"docker"}, "unlock": {"1"}}, http.StatusOK)
	h.post("/ruleset/filter/DOCKER-USER/rules", url.Values{"mode": {"form"}, "src": {"192.0.2.0/24"}, "target": {"DROP"}, "position": {"1"}}, http.StatusOK)
	body := h.get("/draft", http.StatusOK)
	if !strings.Contains(body, "ack_docker") {
		t.Fatalf("expected a docker acknowledgement\n%s", excerpt(body))
	}
	h.post("/draft/apply", url.Values{"comment": {"block"}, "timer": {"60"}}, http.StatusUnprocessableEntity)
	if h.exec.pending != nil {
		t.Fatal("apply without ack reached the executor")
	}
	h.post("/draft/apply", url.Values{"comment": {"block"}, "timer": {"60"}, "ack_docker": {"1"}}, http.StatusOK)
	if h.exec.pending == nil {
		t.Fatal("acknowledged apply should be pending")
	}
}

func TestRolesAndCSRF(t *testing.T) {
	h := newHarness(t)
	h.setup()
	body := h.post("/admin/users", url.Values{"username": {"bob"}, "role": {"viewer"}}, http.StatusOK)
	m := regexp.MustCompile(`<code>([^<]+)</code>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no temporary password shown\n%s", excerpt(body))
	}

	// Cross-site POST is rejected.
	req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/draft/discard", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := h.c.Do(req)
	h.check(resp, err, http.StatusForbidden)

	// bob signs in, must change the password, and as viewer cannot edit.
	bob := newClient(h)
	resp, err = bob.PostForm(h.ts.URL+"/login", url.Values{"username": {"bob"}, "password": {m[1]}})
	h.check(resp, err, http.StatusOK)
	newPW := "granite-willow-copper-77"
	resp, err = bob.PostForm(h.ts.URL+"/account/password", url.Values{"current": {m[1]}, "new": {newPW}, "new2": {newPW}})
	h.check(resp, err, http.StatusOK)
	resp, err = bob.Get(h.ts.URL + "/ruleset/filter/INPUT")
	if b := h.check(resp, err, http.StatusOK); strings.Contains(b, "+ Add rule") {
		t.Fatal("viewer sees the add-rule button")
	}
	resp, err = bob.PostForm(h.ts.URL+"/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "target": {"ACCEPT"}})
	h.check(resp, err, http.StatusForbidden)
	resp, err = bob.Get(h.ts.URL + "/admin/users")
	h.check(resp, err, http.StatusForbidden)
}

func TestEnrollStepUp(t *testing.T) {
	h := newHarness(t)
	h.setup()
	body := h.get("/account/2fa/enroll", http.StatusOK)
	if !strings.Contains(body, "Scan this QR code") && !strings.Contains(body, "Confirm your password") {
		t.Fatalf("unexpected enroll page\n%s", excerpt(body))
	}
	h.post("/account/reauth", url.Values{"password": {pw}}, http.StatusOK)
	if body := h.get("/account/2fa/enroll", http.StatusOK); !strings.Contains(body, "Scan this QR code") {
		t.Fatalf("expected QR after step-up\n%s", excerpt(body))
	}
	body = h.post("/account/reauth", url.Values{"password": {"wrong-password-here"}}, http.StatusUnprocessableEntity)
	if !strings.Contains(body, "Re-authentication failed") {
		t.Fatal("expected failure message")
	}
}

func newClient(h *harness) *http.Client {
	c := *h.ts.Client()
	c.Jar, _ = cookiejar.New(nil)
	return &c
}

type tWriter struct{ t *testing.T }

func (w tWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

func TestAccessLogHasClientIP(t *testing.T) {
	h := newHarness(t)
	var buf strings.Builder
	var mu sync.Mutex
	h.srv.Log = slog.New(slog.NewTextHandler(lockedWriter{&mu, &buf}, nil))
	ts := httptest.NewTLSServer(h.srv.Handler())
	defer ts.Close()
	resp, err := ts.Client().Get(ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(buf.String(), "ip=127.0.0.1") {
		t.Fatalf("access log lacks the client IP:\n%s", buf.String())
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// A manual rollback is audited with the acting session, like every other request (R1).
func TestManualRollbackIsAuditedWithSession(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}}, http.StatusOK)
	h.post("/draft/apply", url.Values{"comment": {"allow https"}, "timer": {"60"}}, http.StatusOK)
	h.exec.mu.Lock()
	pending := h.exec.pending
	h.exec.mu.Unlock()
	if pending == nil {
		t.Fatal("apply did not reach the executor")
	}
	h.post("/apply/rollback", url.Values{"apply_id": {pending.ApplyID}}, http.StatusOK)
	req, rb := h.auditRecords(audit.ApplyRequested), h.auditRecords(audit.ApplyRolledBack)
	if len(req) != 1 || len(rb) != 1 {
		t.Fatalf("apply.requested=%d apply.rolled_back=%d, want 1 each", len(req), len(rb))
	}
	if rb[0].ActorName != "alice" || rb[0].ActorIP != "127.0.0.1" || rb[0].Session == "" || rb[0].Session != req[0].Session {
		t.Fatalf("apply.rolled_back = actor %q ip %q session %q, want alice, 127.0.0.1 and session %q",
			rb[0].ActorName, rb[0].ActorIP, rb[0].Session, req[0].Session)
	}
}
