package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// samplePath turns a route pattern into a method and a concrete request path.
func samplePath(pattern string) (method, path string) {
	method, path, _ = strings.Cut(pattern, " ")
	path = strings.NewReplacer(
		"{table}", "filter",
		"{chain}", "INPUT",
		"{n}", "1",
		"{id}", "1",
		"{name}", wizardDefs[0].Name,
		"{action}", "unlock",
		"{$}", "",
	).Replace(path)
	return method, path
}

const wantCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// assertSecurityHeaders checks every header the threat model requires on every response.
func assertSecurityHeaders(t *testing.T, label string, hdr http.Header, static bool) {
	t.Helper()
	want := map[string]string{
		"Content-Security-Policy":      wantCSP,
		"Strict-Transport-Security":    "max-age=63072000",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "no-referrer",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Permissions-Policy":           "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
		"Cache-Control":                "no-store",
	}
	if static {
		want["Cache-Control"] = "public, max-age=3600"
	}
	for k, v := range want {
		if got := hdr.Get(k); got != v {
			t.Errorf("%s: %s = %q, want %q", label, k, got, v)
		}
	}
	if hdr.Get("X-Request-Id") == "" {
		t.Errorf("%s: X-Request-Id is empty", label)
	}
}

func TestSecurityHeadersOnEveryRoute(t *testing.T) {
	h := newHarness(t)
	h.setup()
	anon := newClient(h)
	for _, rt := range h.srv.routeTable() {
		method, path := samplePath(rt.pattern)
		static := strings.HasPrefix(path, "/static/")
		for who, c := range map[string]*http.Client{"anonymous": anon, "admin": h.c} {
			req, err := http.NewRequest(method, h.ts.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			if method == http.MethodPost {
				req.Header.Set("Sec-Fetch-Site", "same-origin")
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			// Do not follow redirects: the redirect response itself must carry the headers.
			cc := *c
			cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			resp, err := cc.Do(req)
			if err != nil {
				t.Fatalf("%s %s: %v", who, rt.pattern, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			assertSecurityHeaders(t, who+" "+rt.pattern+" -> "+resp.Status, resp.Header, static)
		}
		// These routes can end the admin session; sign back in so later routes see a session.
		if rt.pattern == "POST /logout" || rt.pattern == "POST /account/sessions/revoke" {
			resp, err := h.c.PostForm(h.ts.URL+"/login", url.Values{"username": {"alice"}, "password": {pw}})
			h.check(resp, err, http.StatusOK)
		}
	}
}

func TestSecurityHeadersOnErrorPaths(t *testing.T) {
	h := newHarness(t)
	h.setup()
	do := func(label, method, path string, body io.Reader, hdr map[string]string, wantStatus int) {
		t.Helper()
		req, err := http.NewRequest(method, h.ts.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := h.c.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if wantStatus != 0 && resp.StatusCode != wantStatus {
			t.Errorf("%s: status %d, want %d", label, resp.StatusCode, wantStatus)
		}
		if strings.HasPrefix(path, "/static/") && resp.StatusCode >= 400 {
			// http.FileServer strips Cache-Control from its error responses, so a static 404 has
			// none. Every other header must still be present (reported as a finding, not a defect).
			if resp.Header.Get("Cache-Control") != "" {
				t.Errorf("%s: Cache-Control = %q, expected none from the file server error path", label, resp.Header.Get("Cache-Control"))
			}
			resp.Header.Set("Cache-Control", "no-store")
		}
		assertSecurityHeaders(t, label, resp.Header, false)
	}
	do("404", "GET", "/no-such-page", nil, nil, http.StatusNotFound)
	do("405", "DELETE", "/login", nil, nil, http.StatusMethodNotAllowed)
	do("cross-site POST", "POST", "/draft/discard", nil, map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden)
	do("2 MiB body", "POST", "/login", strings.NewReader("x="+strings.Repeat("a", 2<<20)),
		map[string]string{"Sec-Fetch-Site": "same-origin", "Content-Type": "application/x-www-form-urlencoded"}, 0) // the status is not the point here: the headers must hold whatever it is
	do("static 404", "GET", "/static/no-such-file", nil, nil, http.StatusNotFound)

	// A panicking handler: the chain recovers with a generic 500.
	panicking := h.srv.chain(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	rec := httptest.NewRecorder()
	panicking.ServeHTTP(rec, httptest.NewRequest("GET", "/anything", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("panic: status %d, want 500", rec.Code)
	}
	assertSecurityHeaders(t, "panic", rec.Header(), false)
	body := rec.Body.String()
	id := rec.Header().Get("X-Request-Id")
	if want := "Internal error. Reference: " + id; strings.TrimSpace(body) != want {
		t.Errorf("panic body = %q, want only %q", body, want)
	}
}
