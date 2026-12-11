package web

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/auth"
	"github.com/sil3ntcor3/rulewarden/internal/owners"
)

// Tests added by the security review (docs/security-review.md) as lasting evidence for
// threat-model controls that had no direct test.

// S1, D2: a login whose body is over the 1 MiB limit is still a failed login. It costs a
// token from the per-IP bucket, is audited, and is charged to no real account.
func TestOversizedLoginIsThrottledAndAudited(t *testing.T) {
	h := newHarness(t)
	h.setup()
	anon := newClient(h)
	big := "username=alice&password=" + strings.Repeat("a", 2<<20)
	post := func() string {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, h.ts.URL+"/login", strings.NewReader(big))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := anon.Do(req)
		return h.check(resp, err, http.StatusUnauthorized)
	}
	for i := 0; i < 10; i++ { // the default burst
		if body := post(); !strings.Contains(body, "Wrong username or password.") {
			t.Fatalf("attempt %d: want the generic failure\n%s", i+1, excerpt(body))
		}
	}
	for i := 0; i < 5; i++ {
		if body := post(); !strings.Contains(body, "Too many attempts") {
			t.Fatalf("attempt %d: want the rate limit\n%s", 11+i, excerpt(body))
		}
	}
	// Every attempt that reached the password check is audited; the refused ones are not,
	// one by one: the client is reported once for the window.
	recs := h.auditRecords(audit.AuthLoginFailed)
	if len(recs) != 10 {
		t.Fatalf("auth.login_failed events = %d, want 10", len(recs))
	}
	for _, r := range recs {
		if r.ActorIP != "127.0.0.1" || r.ActorID != 0 || r.Target != "" {
			t.Fatalf("login_failed event = %+v, want IP 127.0.0.1, no actor and no target", r)
		}
	}
	thr := h.auditRecords(audit.AuthLoginThrottled)
	if len(thr) != 1 || thr[0].ActorIP != "127.0.0.1" || thr[0].ActorID != 0 || thr[0].Target != "" {
		t.Fatalf("auth.login_throttled events = %+v, want one for 127.0.0.1", thr)
	}
	if d := details(t, thr[0]); d["refused"] != float64(1) || d["reason"] != "ip_limit" {
		t.Fatalf("first throttled event details = %v, want reason ip_limit, refused 1", d)
	}
	// After the window (burst/rate = 2 min) the bucket has refilled, but the ten failures
	// locked the (empty, unknown) name. Lock refusals do no password check: they are
	// counted and reported once per window too. The next per-IP refusal is reported with
	// the count held back.
	h.clk.advance(2 * time.Minute)
	for i := 0; i < 10; i++ {
		if body := post(); !strings.Contains(body, "Too many attempts") {
			t.Fatalf("locked name: want the refusal\n%s", excerpt(body))
		}
	}
	if body := post(); !strings.Contains(body, "Too many attempts") {
		t.Fatalf("after the window: want the rate limit\n%s", excerpt(body))
	}
	byReason := map[string][]float64{}
	for _, r := range h.auditRecords(audit.AuthLoginThrottled) {
		d := details(t, r)
		byReason[d["reason"].(string)] = append(byReason[d["reason"].(string)], d["refused"].(float64))
	}
	if ip := byReason["ip_limit"]; len(ip) != 2 || ip[0]+ip[1] != 6 {
		t.Fatalf("ip_limit reports = %v, want two adding up to 6", ip)
	}
	if lk := byReason["locked"]; len(lk) != 1 || lk[0] != 1 {
		t.Fatalf("locked reports = %v, want one with refused 1", lk)
	}
	if n := len(h.auditRecords(audit.AuthLoginFailed)); n != 10 {
		t.Fatalf("auth.login_failed events = %d, want 10", n)
	}
	u, err := h.st.GetUserByUsername(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if u.FailedLogins != 0 || !u.LockedUntil.IsZero() {
		t.Fatalf("alice was charged: failed=%d locked=%v", u.FailedLogins, u.LockedUntil)
	}
}

// S1, D2: an over-long username reaches neither the audit log nor the page in full.
func TestLoginUsernameIsBounded(t *testing.T) {
	h := newHarness(t)
	h.setup()
	anon := newClient(h)
	long := strings.Repeat("m", 100<<10)
	resp, err := anon.PostForm(h.ts.URL+"/login", url.Values{"username": {long}, "password": {"x"}})
	body := h.check(resp, err, http.StatusUnauthorized)
	if strings.Contains(body, strings.Repeat("m", 65)) {
		t.Fatal("the page echoes more than 64 characters of the username")
	}
	recs := h.auditRecords(audit.AuthLoginFailed)
	if len(recs) != 1 {
		t.Fatalf("auth.login_failed events = %d, want 1", len(recs))
	}
	if r := recs[0]; r.ActorName != strings.Repeat("m", 64) || r.Target != strings.Repeat("m", 64) {
		t.Fatalf("audited name %d and target %d bytes, want 64 each", len(r.ActorName), len(r.Target))
	}
	// Setup refuses a name over 64 characters with a message, not an internal error.
	h2 := newHarness(t)
	tok, err := h2.auth.EnsureSetupToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// The message names only what is checked: the length (no character rule exists).
	const lengthMsg = "Usernames are 1–64 characters."
	body = h2.post("/setup", url.Values{"token": {tok}, "username": {strings.Repeat("a", 65)}, "password": {pw}, "password2": {pw}}, http.StatusUnprocessableEntity)
	if !strings.Contains(body, lengthMsg) || strings.Contains(body, "letters, digits") {
		t.Fatalf("setup with a long name: unexpected page\n%s", excerpt(body))
	}
	// So does creating a user.
	h2.setup()
	body = h2.post("/admin/users", url.Values{"username": {strings.Repeat("b", 65)}, "role": {"viewer"}}, http.StatusUnprocessableEntity)
	if !strings.Contains(body, lengthMsg) || strings.Contains(body, "letters, digits") {
		t.Fatalf("create user with a long name: unexpected page\n%s", excerpt(body))
	}
}

// S4: X-Forwarded-For is honoured only from a trusted peer, and the right-most untrusted hop
// wins.
func TestClientIPFromTrustedProxies(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	cases := []struct {
		name, peer, xff, want string
	}{
		{"no proxy header", "203.0.113.5:4000", "", "203.0.113.5"},
		{"untrusted peer cannot spoof", "203.0.113.5:4000", "198.51.100.9", "203.0.113.5"},
		{"trusted peer, one hop", "192.0.2.10:4000", "198.51.100.9", "198.51.100.9"},
		{"right-most untrusted hop wins", "192.0.2.10:4000", "203.0.113.66, 198.51.100.9, 192.0.2.11", "198.51.100.9"},
		{"garbage hop stops the walk", "192.0.2.10:4000", "198.51.100.9, not-an-ip", "192.0.2.10"},
		{"IPv4-mapped peer is unmapped", "[::ffff:203.0.113.5]:4000", "198.51.100.9", "203.0.113.5"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got netip.Addr
			h := clientIPMiddleware(trusted)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = clientIP(r) }))
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = c.peer
			if c.xff != "" {
				req.Header.Set("X-Forwarded-For", c.xff)
			}
			h.ServeHTTP(httptest.NewRecorder(), req)
			if got.String() != c.want {
				t.Fatalf("client IP = %s, want %s", got, c.want)
			}
		})
	}
}

// T7: text written by other tools (nft tables, rule comments) is escaped, and htmx runs with
// eval and script tags off.
func TestUntrustedTextIsEscaped(t *testing.T) {
	h := newHarness(t)
	h.setup()
	const payload = `<script>alert(1)</script>`
	h.native([]owners.NativeTable{{Family: "inet", Name: "vpnclient", Owner: "vpnclient"}},
		map[string]string{"inet vpnclient": "table inet vpnclient {\n\tcomment \"" + payload + "\"\n}\n"})
	h.mutate(func(s string) string {
		return strings.Replace(s, "-A RW-INPUT -s 203.0.113.0/24 -j DROP\n",
			"-A RW-INPUT -s 203.0.113.0/24 -j DROP\n-A RW-INPUT -s 192.0.2.7/32 -m comment --comment \""+payload+"\" -j DROP\n", 1)
	})
	for _, p := range []string{"/ruleset/nft", "/ruleset/filter/RW-INPUT"} {
		body := h.get(p, http.StatusOK)
		if strings.Contains(body, payload) {
			t.Fatalf("%s: the payload is in the page unescaped", p)
		}
		if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Fatalf("%s: the escaped payload is missing\n%s", p, excerpt(body))
		}
	}
	body := h.get("/", http.StatusOK)
	if !strings.Contains(body, `<meta name="htmx-config" content='{"allowEval":false,"allowScriptTags":false,`) {
		t.Fatalf("layout lacks the htmx-config with allowEval and allowScriptTags off\n%s", body[:min(len(body), 800)])
	}
}

// D4, E1, R1: only the requester or an admin may confirm an apply; any operator may roll it
// back. The apply is audited with the actor, source IP and session.
func TestOnlyRequesterOrAdminConfirms(t *testing.T) {
	h := newHarness(t)
	h.setup()
	bob := h.operator()

	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "target": {"ACCEPT"}, "comment": {"web"}}, http.StatusOK)
	h.post("/draft/apply", url.Values{"comment": {"allow https"}, "timer": {"60"}}, http.StatusOK)
	h.exec.mu.Lock()
	pending := h.exec.pending
	h.exec.mu.Unlock()
	if pending == nil {
		t.Fatal("apply did not reach the executor")
	}

	resp, err := bob.PostForm(h.ts.URL+"/apply/confirm", url.Values{"apply_id": {pending.ApplyID}})
	if body := h.check(resp, err, http.StatusForbidden); !strings.Contains(body, "Only the person who applied the change, or an admin, can confirm it.") {
		t.Fatalf("bob's confirm: unexpected page\n%s", excerpt(body))
	}
	if !h.pending() {
		t.Fatal("bob's refused confirm ended the apply")
	}
	resp, err = bob.PostForm(h.ts.URL+"/apply/rollback", url.Values{"apply_id": {pending.ApplyID}})
	h.check(resp, err, http.StatusOK)
	if h.pending() {
		t.Fatal("bob's rollback did not end the apply")
	}

	req := h.auditRecords(audit.ApplyRequested)
	if len(req) != 1 || req[0].ActorName != "alice" || req[0].ActorIP != "127.0.0.1" || req[0].Session == "" {
		t.Fatalf("apply.requested = %+v, want one by alice with IP and session", req)
	}
	if d := details(t, req[0]); d["apply_id"] != pending.ApplyID || d["chains"] == nil {
		t.Fatalf("apply.requested details = %v", d)
	}
	rb := h.auditRecords(audit.ApplyRolledBack)
	if len(rb) != 1 || rb[0].ActorName != "bob" || rb[0].Session == "" {
		t.Fatalf("apply.rolled_back = %+v, want one by bob with a session", rb)
	}
	if n := h.auditCount(audit.ApplyConfirmed); n != 0 {
		t.Fatalf("apply.confirmed events = %d, want 0", n)
	}
}

// S6, A6: the self-signed certificate is generated once with a private key only its owner can
// read, is reused (same fingerprint) while valid, and is renewed 30 days before it expires.
func TestLoadOrCreateCert(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{DataDir: dir}
	now := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	c1, self, err := LoadOrCreateCert(cfg, now)
	if err != nil || !self {
		t.Fatalf("first run: self=%v err=%v", self, err)
	}
	fp := Fingerprint(c1)
	if len(fp) != 32*3-1 {
		t.Fatalf("fingerprint %q is not 32 colon-separated bytes", fp)
	}
	for _, name := range []string{"tls", "tls/key.pem"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s mode = %v, want no group or other access", name, fi.Mode().Perm())
		}
	}
	c2, _, err := LoadOrCreateCert(cfg, now.Add(24*time.Hour))
	if err != nil || Fingerprint(c2) != fp {
		t.Fatalf("second run: fingerprint changed or err=%v", err)
	}
	c3, _, err := LoadOrCreateCert(cfg, now.Add(selfSignedValidity-renewBefore+time.Hour))
	if err != nil || Fingerprint(c3) == fp {
		t.Fatalf("near expiry: want a new certificate, err=%v", err)
	}
	if tc := TLSConfig(c3); tc.MinVersion != tls.VersionTLS12 {
		t.Fatalf("TLS minimum = %x, want TLS 1.2", tc.MinVersion)
	}
}

// T8: every vendored script matches the checksum recorded in vendor.sha256 (taken from the
// upstream npm release), and every vendored script is recorded.
func TestVendoredJSChecksums(t *testing.T) {
	raw, err := os.ReadFile("vendor.sha256")
	if err != nil {
		t.Fatalf("checksum record: %v", err)
	}
	want := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		sum, name, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != 64 {
			t.Fatalf("malformed line %q", line)
		}
		want[name] = sum
	}
	vendor, err := fs.Glob(staticFS, "static/vendor/*.js")
	if err != nil || len(vendor) == 0 {
		t.Fatalf("no vendored scripts found: %v", err)
	}
	for _, name := range vendor {
		b, err := fs.ReadFile(staticFS, name)
		if err != nil {
			t.Fatal(err)
		}
		got := fmt.Sprintf("%x", sha256.Sum256(b))
		if want[name] == "" {
			t.Errorf("%s is not recorded in vendor.sha256", name)
		} else if got != want[name] {
			t.Errorf("%s: sha256 %s, recorded %s", name, got, want[name])
		}
		delete(want, name)
	}
	for name := range want {
		t.Errorf("vendor.sha256 lists %s, which is not embedded", name)
	}
}

// D2: the access log keeps at most maxLoggedPath bytes of a request path and maxLoggedMethod
// bytes of a method, so an unauthenticated request cannot write a 64 KiB log line.
func TestAccessLogBoundsRequestFields(t *testing.T) {
	var buf strings.Builder
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	h := accessLog(log, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	req := httptest.NewRequest(http.MethodGet, "/"+strings.Repeat("p", 60<<10), nil)
	req.Method = strings.Repeat("M", 4096)
	h.ServeHTTP(httptest.NewRecorder(), req)
	var entry struct{ Method, Path string }
	if err := json.Unmarshal([]byte(buf.String()), &entry); err != nil {
		t.Fatalf("log line: %v\n%.300s", err, buf.String())
	}
	if len(entry.Path) > maxLoggedPath+len("…") || !strings.HasPrefix(entry.Path, "/ppp") {
		t.Fatalf("logged path is %d bytes, want at most %d", len(entry.Path), maxLoggedPath)
	}
	if len(entry.Method) > maxLoggedMethod+len("…") {
		t.Fatalf("logged method is %d bytes, want at most %d", len(entry.Method), maxLoggedMethod)
	}
	if got := logField("/short", maxLoggedPath); got != "/short" {
		t.Fatalf("a short path changed: %q", got)
	}
}

// S1, D2: a login that ends while waiting for a hashing slot writes no row of its own. The
// whole process reports such refusals once per window, whatever the source address.
func TestBusyLoginsAuditedOncePerWindow(t *testing.T) {
	h := newHarness(t)
	h.setup()
	lim := h.auth.HashLimiter()
	for i := 0; i < lim.Capacity(); i++ {
		release, err := lim.Acquire(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
	}
	handler := h.srv.Handler()
	post := func(ip string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		form := url.Values{"username": {"alice"}, "password": {"not-the-password"}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode())).WithContext(ctx)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = ip + ":40000"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "The server is busy") {
			t.Fatalf("from %s: status %d, want the busy page\n%s", ip, rec.Code, excerpt(rec.Body.String()))
		}
	}
	for i := 0; i < 20; i++ {
		post(fmt.Sprintf("198.51.100.%d", i+1))
	}
	if n := len(h.auditRecords(audit.AuthLoginFailed)); n != 0 {
		t.Fatalf("auth.login_failed events = %d, want 0", n)
	}
	thr := h.auditRecords(audit.AuthLoginThrottled)
	if len(thr) != 1 || thr[0].ActorIP != "" {
		t.Fatalf("auth.login_throttled events = %+v, want one with no address", thr)
	}
	if d := details(t, thr[0]); d["reason"] != "busy" || d["refused"] != float64(1) {
		t.Fatalf("details = %v, want reason busy, refused 1", d)
	}
	h.clk.advance(2 * time.Minute)
	post("203.0.113.9")
	thr = h.auditRecords(audit.AuthLoginThrottled)
	if len(thr) != 2 {
		t.Fatalf("auth.login_throttled events = %d, want 2", len(thr))
	}
	total := details(t, thr[0])["refused"].(float64) + details(t, thr[1])["refused"].(float64)
	if total != 21 {
		t.Fatalf("refused counts add up to %v, want 21", total)
	}
}

// S1, D2: a login whose request ends while the password is being hashed answers like any
// busy refusal, for a known and an unknown name alike: no internal error, no row of its own.
func TestLoginEndingDuringHashIsBusy(t *testing.T) {
	slow := auth.Params{Memory: 32 * 1024, Time: 3, Threads: 1, SaltLen: 16, KeyLen: 32}
	h := newHarnessWith(t, func(c *auth.Config) { c.PasswordParams = slow })
	h.setup()
	lim := h.auth.HashLimiter()
	handler := h.srv.Handler()
	for _, name := range []string{"alice", "carol"} {
		ctx, cancel := context.WithCancel(context.Background())
		form := url.Values{"username": {name}, "password": {"not-the-password"}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode())).WithContext(ctx)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		done := make(chan struct{})
		go func() { handler.ServeHTTP(rec, req); close(done) }()
		for lim.InUse() == 0 {
			select {
			case <-done:
				t.Fatalf("%s: finished before hashing", name)
			default:
				runtime.Gosched()
			}
		}
		cancel()
		<-done
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "The server is busy") {
			t.Fatalf("%s: status %d, want the busy page\n%s", name, rec.Code, excerpt(rec.Body.String()))
		}
	}
	if n := len(h.auditRecords(audit.AuthLoginFailed)); n != 0 {
		t.Fatalf("auth.login_failed events = %d, want 0", n)
	}
	thr := h.auditRecords(audit.AuthLoginThrottled)
	if len(thr) != 1 {
		t.Fatalf("auth.login_throttled events = %d, want 1", len(thr))
	}
	if d := details(t, thr[0]); d["reason"] != "busy" || d["refused"] != float64(1) {
		t.Fatalf("details = %v, want reason busy, refused 1", d)
	}
}

// S1, D3: a sign-in lockout and a second-factor lockout are each audited as auth.locked.
func TestLoginAndSecondFactorLockoutsAreAudited(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	// alice enrols TOTP through the service, on her own session.
	h.post("/account/reauth", url.Values{"password": {pw}}, http.StatusOK)
	base, _ := url.Parse(h.ts.URL)
	var tok string
	for _, c := range h.c.Jar.Cookies(base) {
		if c.Name == auth.SessionCookieName {
			tok = c.Value
		}
	}
	en, err := h.auth.BeginTOTPEnrollment(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	totpOpts := totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
	code, err := totp.GenerateCodeCustom(en.Secret, h.clk.Now(), totpOpts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.auth.ConfirmTOTPEnrollment(ctx, tok, code); err != nil {
		t.Fatal(err)
	}
	// Ten wrong codes at the second step lock alice.
	anon := newClient(h)
	resp, err := anon.PostForm(h.ts.URL+"/login", url.Values{"username": {"alice"}, "password": {pw}})
	h.check(resp, err, http.StatusOK)
	if resp.Request.URL.Path != "/login/2fa" {
		t.Fatalf("landed on %s, want /login/2fa", resp.Request.URL.Path)
	}
	wrong := "000000"
	if valid, _ := totp.ValidateCustom(wrong, en.Secret, h.clk.Now(), totp.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}); valid {
		wrong = "999999"
	}
	for i := 0; i < 10; i++ {
		resp, err = anon.PostForm(h.ts.URL+"/login/2fa", url.Values{"code": {wrong}})
		if i < 9 {
			h.check(resp, err, http.StatusUnauthorized)
		} else if err != nil {
			t.Fatal(err)
		} else {
			resp.Body.Close()
		}
	}
	locked := h.auditRecords(audit.AuthLocked)
	if len(locked) != 1 || locked[0].Target != "alice" {
		t.Fatalf("auth.locked after the second-factor lockout = %+v, want one for alice", locked)
	}
	// Ten wrong passwords lock bob.
	if _, err := h.auth.CreateUser(ctx, auth.NewUserRequest{Username: "bob", Password: "tangerine-submarine-42", Role: auth.RoleViewer}); err != nil {
		t.Fatal(err)
	}
	h.clk.advance(2 * time.Minute) // refill the per-IP bucket
	for i := 0; i < 10; i++ {
		resp, err := anon.PostForm(h.ts.URL+"/login", url.Values{"username": {"bob"}, "password": {"wrong-password-here"}})
		h.check(resp, err, http.StatusUnauthorized)
	}
	locked = h.auditRecords(audit.AuthLocked)
	if len(locked) != 2 || locked[1].Target != "bob" {
		t.Fatalf("auth.locked after the sign-in lockout = %+v, want a second one, for bob", locked)
	}
}

// R1: an audit row is written even when the request that caused it has ended.
func TestAuditRowsSurviveAnEndedRequest(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	before := len(h.auditRecords(audit.AuthLogout))
	h.srv.auditEvent(ended, audit.Event{ActorName: "alice", ActorIP: "192.0.2.5", Type: audit.AuthLogout, Target: "alice"})
	req := httptest.NewRequest(http.MethodPost, "/logout", nil).WithContext(ended)
	h.srv.audit(req, audit.AuthLogout, "alice", nil)
	if n := len(h.auditRecords(audit.AuthLogout)) - before; n != 2 {
		t.Fatalf("auth.logout rows written for an ended request = %d, want 2", n)
	}
}

// headerCancel cancels the request context on the n-th call to Header (n counts from 1).
type headerCancel struct {
	http.ResponseWriter
	n, calls int
	cancel   func()
	seen     []bool // per call: Set-Cookie already present when called
}

func (w *headerCancel) Header() http.Header {
	w.calls++
	hdr := w.ResponseWriter.Header()
	w.seen = append(w.seen, len(hdr.Values("Set-Cookie")) > 0)
	if w.calls == w.n {
		w.cancel()
	}
	return hdr
}

// R1: a sign-in whose request ends just after the session cookie is set still writes its
// auth.login row.
func TestLoginRowSurvivesAnEndedRequest(t *testing.T) {
	h := newHarness(t)
	h.setup()
	handler := h.srv.Handler()
	login := func(n int) *headerCancel {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		form := url.Values{"username": {"alice"}, "password": {pw}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode())).WithContext(ctx)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := &headerCancel{ResponseWriter: httptest.NewRecorder(), n: n, cancel: cancel}
		handler.ServeHTTP(w, req)
		if rec := w.ResponseWriter.(*httptest.ResponseRecorder); rec.Code != http.StatusSeeOther {
			t.Fatalf("login: status %d, want 303", rec.Code)
		}
		return w
	}
	// A first sign-in finds the Header call that sets the session cookie: the call before
	// the first one that sees it.
	dry := login(0)
	setCookie := 0
	for i, seen := range dry.seen {
		if seen {
			setCookie = i // 0-based index of the first call that sees it = 1-based index of the call before
			break
		}
	}
	if setCookie == 0 {
		t.Fatal("no Header call after the session cookie was set")
	}
	before := len(h.auditRecords(audit.AuthLogin))
	login(setCookie) // the context ends as the cookie is set, before the row is written
	if n := len(h.auditRecords(audit.AuthLogin)) - before; n != 1 {
		t.Fatalf("auth.login rows for a sign-in whose request ended = %d, want 1", n)
	}
}
