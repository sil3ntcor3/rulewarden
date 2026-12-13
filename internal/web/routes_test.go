package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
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
			// none. That is accepted for static 404s. Every other header must still be present.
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

// expectedAccess is the reviewed second copy of who may use each route, keyed by the exact
// pattern. A new route fails TestEveryRouteHasExpectedAccess until it is added here.
var expectedAccess = map[string]string{
	"GET /ipsets":  "viewer",
	"POST /ipsets": "operator",

	"GET /static/":                                         "public",
	"GET /healthz":                                         "public",
	"GET /readyz":                                          "public",
	"GET /setup":                                           "public",
	"POST /setup":                                          "public",
	"GET /login":                                           "public",
	"POST /login":                                          "public",
	"GET /login/2fa":                                       "session", // anonymous: 303 to /login
	"POST /login/2fa":                                      "session", // anonymous: 303 to /login
	"GET /account/2fa/enroll":                              "session", // anonymous: 303 to /login
	"POST /account/2fa/enroll":                             "session", // anonymous: 303 to /login
	"POST /account/reauth":                                 "session", // anonymous: 303 to /login
	"POST /logout":                                         "public",
	"GET /{$}":                                             "viewer",
	"GET /ruleset":                                         "viewer",
	"GET /ruleset/nft":                                     "viewer",
	"GET /ruleset/{table}":                                 "viewer",
	"GET /ruleset/{table}/{chain}":                         "viewer",
	"POST /ruleset/{table}/chains":                         "operator",
	"POST /ruleset/{table}/{chain}/delete":                 "operator",
	"POST /ruleset/{table}/{chain}/policy":                 "operator",
	"GET /ruleset/{table}/{chain}/rules/new":               "operator",
	"GET /ruleset/{table}/{chain}/rules/{n}/edit":          "operator",
	"POST /ruleset/{table}/{chain}/rules/preview":          "operator",
	"POST /ruleset/{table}/{chain}/rules":                  "operator",
	"POST /ruleset/{table}/{chain}/rules/{n}/delete":       "operator",
	"POST /ruleset/{table}/{chain}/rules/{n}/move":         "operator",
	"POST /ruleset/{table}/{chain}/rules/{n}/move-managed": "operator",
	"GET /draft":                                           "operator",
	"POST /draft/discard":                                  "operator",
	"POST /draft/rebase":                                   "operator",
	"POST /draft/apply":                                    "operator",
	"GET /apply":                                           "viewer",
	"GET /apply/status":                                    "viewer",
	"POST /apply/confirm":                                  "operator",
	"POST /apply/rollback":                                 "operator",
	"GET /history":                                         "viewer",
	"GET /history/{id}":                                    "viewer",
	"POST /history/{id}/revert":                            "operator",
	"GET /history/{id}/export":                             "viewer",
	"GET /transfer":                                        "viewer",
	"GET /transfer/export":                                 "viewer",
	"POST /transfer/import":                                "operator",
	"GET /coexistence":                                     "viewer",
	"POST /coexistence/ack":                                "admin",
	"GET /wizards":                                         "operator",
	"GET /wizards/{name}":                                  "operator",
	"POST /wizards/{name}":                                 "operator",
	"GET /templates":                                       "viewer",
	"GET /templates/new":                                   "operator",
	"POST /templates":                                      "operator",
	"GET /templates/{id}/edit":                             "operator",
	"POST /templates/{id}":                                 "operator",
	"POST /templates/{id}/delete":                          "operator",
	"GET /templates/{id}/use":                              "operator",
	"POST /templates/{id}/use":                             "operator",
	"GET /drift":                                           "viewer",
	"POST /drift/adopt":                                    "operator",
	"POST /drift/discard":                                  "operator",
	"POST /drift/hooks/repair":                             "operator",
	"POST /drift/overwrite/{id}/reapply":                   "operator",
	"POST /drift/overwrite/{id}/dismiss":                   "operator",
	"GET /audit":                                           "admin",
	"GET /audit/export":                                    "admin",
	"GET /admin/users":                                     "admin",
	"POST /admin/users":                                    "admin",
	"POST /admin/users/{id}/{action}":                      "admin",
	"GET /admin/settings":                                  "admin",
	"POST /admin/settings/protection":                      "admin",
	"POST /admin/settings/drift":                           "admin",
	"POST /admin/settings/hook-repair":                     "admin",
	"POST /admin/settings/security":                        "admin",
	"POST /admin/settings/syslog":                          "admin",
	"POST /admin/settings/syslog/test":                     "admin",
	"POST /admin/persist/rewrite":                          "admin",
	"POST /admin/reauth":                                   "admin",
	"GET /account":                                         "viewer",
	"GET /account/password":                                "session", // anonymous: 303 to /login
	"POST /account/password":                               "session", // anonymous: 303 to /login
	"POST /account/2fa/disable":                            "viewer",
	"POST /account/2fa/recovery":                           "viewer",
	"POST /account/sessions/revoke":                        "viewer",
}

func TestEveryRouteHasExpectedAccess(t *testing.T) {
	h := newHarness(t)
	inTable := map[string]bool{}
	for _, rt := range h.srv.routeTable() {
		inTable[rt.pattern] = true
		want, ok := expectedAccess[rt.pattern]
		if !ok {
			t.Errorf("%s: no entry in expectedAccess", rt.pattern)
			continue
		}
		if rt.access != want {
			t.Errorf("%s: access %q, expectedAccess says %q", rt.pattern, rt.access, want)
		}
	}
	var stale []string
	for p := range expectedAccess {
		if !inTable[p] {
			stale = append(stale, p)
		}
	}
	sort.Strings(stale)
	for _, p := range stale {
		t.Errorf("%s: stale expectedAccess entry, no such route", p)
	}
}

func TestRolesDeniedBelowMinimum(t *testing.T) {
	h := newHarness(t)
	h.setup()
	pwRe := regexp.MustCompile(`<code>([^<]+)</code>`)
	newPW := "granite-willow-copper-77"
	signIn := func(name, role string) *http.Client {
		body := h.post("/admin/users", url.Values{"username": {name}, "role": {role}}, http.StatusOK)
		m := pwRe.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("no temporary password shown for %s\n%s", name, excerpt(body))
		}
		c := newClient(h)
		resp, err := c.PostForm(h.ts.URL+"/login", url.Values{"username": {name}, "password": {m[1]}})
		h.check(resp, err, http.StatusOK)
		resp, err = c.PostForm(h.ts.URL+"/account/password", url.Values{"current": {m[1]}, "new": {newPW}, "new2": {newPW}})
		h.check(resp, err, http.StatusOK)
		return c
	}
	clients := map[string]*http.Client{
		"anonymous": newClient(h),
		"viewer":    signIn("carol", "viewer"),
		"operator":  signIn("bob", "operator"),
	}
	rank := map[string]int{"viewer": 1, "operator": 2, "admin": 3}

	do := func(c *http.Client, method, path string) (int, string, string) {
		t.Helper()
		req, err := http.NewRequest(method, h.ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		cc := *c
		cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, err := cc.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Location"), string(b)
	}

	guarded := 0
	for _, rt := range h.srv.routeTable() {
		method, path := samplePath(rt.pattern)
		switch rt.access {
		case "public":
			continue
		case "session":
			// The handler checks the session itself: an anonymous request must not succeed.
			// Today each one answers 303 to /login; only "not 200" is required here.
			if code, _, _ := do(clients["anonymous"], method, path); code == http.StatusOK {
				t.Errorf("anonymous %s: status 200 on a session route", rt.pattern)
			}
			continue
		}
		min, ok := rank[rt.access]
		if !ok {
			t.Errorf("%s: unknown access %q", rt.pattern, rt.access)
			continue
		}
		guarded++
		code, loc, _ := do(clients["anonymous"], method, path)
		if method == http.MethodGet && (code != http.StatusSeeOther || loc != "/login") {
			t.Errorf("anonymous %s: %d to %q, want 303 to /login", rt.pattern, code, loc)
		}
		if method == http.MethodPost && code != http.StatusUnauthorized {
			t.Errorf("anonymous %s: status %d, want 401", rt.pattern, code)
		}
		for _, role := range []string{"viewer", "operator"} {
			if rank[role] >= min {
				continue
			}
			code, _, body := do(clients[role], method, path)
			if code != http.StatusForbidden || !strings.Contains(body, "cannot do this") {
				t.Errorf("%s %s: status %d, want 403 with \"cannot do this\"", role, rt.pattern, code)
			}
		}
	}
	if guarded == 0 {
		t.Fatal("no role-guarded routes were checked")
	}
}

// servedAs is what a request with no form data gets on each viewer and operator route from a
// role allowed to use it: a page, a redirect back to the page the form lives on, or a
// validation error. None is a sign-in redirect, a 401 or a 403. A new role-guarded route
// fails TestRolesServedAtOrAboveMinimum until it is added here.
var servedAs = map[string]struct {
	code int
	loc  string
}{
	"GET /ipsets":  {code: http.StatusOK},
	"POST /ipsets": {code: http.StatusUnprocessableEntity},

	"GET /{$}":                                             {code: http.StatusOK},
	"GET /ruleset":                                         {code: http.StatusSeeOther, loc: "/ruleset/filter/INPUT"},
	"GET /ruleset/nft":                                     {code: http.StatusOK},
	"GET /ruleset/{table}":                                 {code: http.StatusSeeOther, loc: "/ruleset/filter/INPUT"},
	"GET /ruleset/{table}/{chain}":                         {code: http.StatusOK},
	"POST /ruleset/{table}/chains":                         {code: http.StatusSeeOther, loc: "/ruleset/filter"},
	"POST /ruleset/{table}/{chain}/delete":                 {code: http.StatusSeeOther, loc: "/ruleset/filter/INPUT"},
	"POST /ruleset/{table}/{chain}/policy":                 {code: http.StatusSeeOther, loc: "/ruleset/filter/INPUT"},
	"GET /ruleset/{table}/{chain}/rules/new":               {code: http.StatusOK},
	"GET /ruleset/{table}/{chain}/rules/{n}/edit":          {code: http.StatusOK},
	"POST /ruleset/{table}/{chain}/rules/preview":          {code: http.StatusOK},
	"POST /ruleset/{table}/{chain}/rules":                  {code: http.StatusUnprocessableEntity},
	"POST /ruleset/{table}/{chain}/rules/{n}/delete":       {code: http.StatusSeeOther, loc: "/ruleset/filter/INPUT"},
	"POST /ruleset/{table}/{chain}/rules/{n}/move":         {code: http.StatusSeeOther, loc: "/ruleset/filter/INPUT"},
	"POST /ruleset/{table}/{chain}/rules/{n}/move-managed": {code: http.StatusSeeOther, loc: "/ruleset/filter/INPUT"},
	"GET /draft":                         {code: http.StatusOK},
	"POST /draft/discard":                {code: http.StatusSeeOther, loc: "/draft"},
	"POST /draft/rebase":                 {code: http.StatusSeeOther, loc: "/draft"},
	"POST /draft/apply":                  {code: http.StatusUnprocessableEntity},
	"GET /apply":                         {code: http.StatusOK},
	"GET /apply/status":                  {code: http.StatusOK},
	"POST /apply/confirm":                {code: http.StatusSeeOther, loc: "/apply"},
	"POST /apply/rollback":               {code: http.StatusSeeOther, loc: "/apply"},
	"GET /history":                       {code: http.StatusOK},
	"GET /history/{id}":                  {code: http.StatusOK},
	"POST /history/{id}/revert":          {code: http.StatusSeeOther, loc: "/history/1"},
	"GET /history/{id}/export":           {code: http.StatusOK},
	"GET /transfer":                      {code: http.StatusOK},
	"GET /transfer/export":               {code: http.StatusOK},
	"POST /transfer/import":              {code: http.StatusUnprocessableEntity},
	"GET /coexistence":                   {code: http.StatusOK},
	"GET /wizards":                       {code: http.StatusOK},
	"GET /wizards/{name}":                {code: http.StatusOK},
	"POST /wizards/{name}":               {code: http.StatusUnprocessableEntity},
	"GET /templates":                     {code: http.StatusOK},
	"GET /templates/new":                 {code: http.StatusOK},
	"POST /templates":                    {code: http.StatusUnprocessableEntity},
	"GET /templates/{id}/edit":           {code: http.StatusOK},
	"POST /templates/{id}":               {code: http.StatusUnprocessableEntity},
	"POST /templates/{id}/delete":        {code: http.StatusSeeOther, loc: "/templates"},
	"GET /templates/{id}/use":            {code: http.StatusOK},
	"POST /templates/{id}/use":           {code: http.StatusUnprocessableEntity},
	"GET /drift":                         {code: http.StatusOK},
	"POST /drift/adopt":                  {code: http.StatusSeeOther, loc: "/drift"},
	"POST /drift/discard":                {code: http.StatusSeeOther, loc: "/drift"},
	"POST /drift/hooks/repair":           {code: http.StatusSeeOther, loc: "/drift"},
	"POST /drift/overwrite/{id}/reapply": {code: http.StatusSeeOther, loc: "/drift"},
	"POST /drift/overwrite/{id}/dismiss": {code: http.StatusSeeOther, loc: "/drift"},
	"GET /account":                       {code: http.StatusOK},
	"POST /account/2fa/disable":          {code: http.StatusSeeOther, loc: "/account"},
	"POST /account/2fa/recovery":         {code: http.StatusSeeOther, loc: "/account"},
	"POST /account/sessions/revoke":      {code: http.StatusSeeOther, loc: "/account"},
}

// TestRolesServedAtOrAboveMinimum complements TestRolesDeniedBelowMinimum: a viewer and an
// operator are served on every role-guarded route at or below their role. Each role gets its
// own harness, with bob in that role. GETs run before POSTs so no form changes what a page
// shows, and the template delete runs last; the {id} of template routes is a user template,
// since built-in ones are read-only.
func TestRolesServedAtOrAboveMinimum(t *testing.T) {
	rank := map[string]int{"viewer": 1, "operator": 2, "admin": 3}
	for _, role := range []string{"viewer", "operator"} {
		t.Run(role, func(t *testing.T) {
			h := newHarness(t)
			h.setup()
			form := url.Values{"name": {"Block a source"}, "table": {"filter"}, "chain": {"RW-INPUT"},
				"rules": {"-s {{src}} -j DROP"}, "param_name": {"src"}, "param_type": {"cidr"}, "param_label": {"Source"}}
			h.post("/templates", form, http.StatusOK)
			tplID := h.templateID("Block a source")
			var c *http.Client
			if role == "operator" {
				c = h.operator() // also creates bob, as a viewer first
			} else {
				c = h.viewer()
			}
			cc := *c
			cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

			// GETs first, then POSTs, and the template delete last.
			routes := h.srv.routeTable()
			order := func(pattern string) int {
				switch {
				case pattern == "POST /templates/{id}/delete":
					return 2
				case strings.HasPrefix(pattern, "POST "):
					return 1
				}
				return 0
			}
			sort.SliceStable(routes, func(i, j int) bool { return order(routes[i].pattern) < order(routes[j].pattern) })

			checked := 0
			for _, rt := range routes {
				min, guarded := rank[rt.access]
				if !guarded || min > rank[role] {
					continue
				}
				want, ok := servedAs[rt.pattern]
				if !ok {
					t.Errorf("%s: no entry in servedAs", rt.pattern)
					continue
				}
				method, path := samplePath(rt.pattern)
				if strings.Contains(rt.pattern, "/templates/{id}") {
					path = strings.Replace(path, "/templates/1", "/templates/"+tplID, 1)
				}
				req, err := http.NewRequest(method, h.ts.URL+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				if method == http.MethodPost {
					req.Header.Set("Sec-Fetch-Site", "same-origin")
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				resp, err := cc.Do(req)
				if err != nil {
					t.Fatalf("%s: %v", rt.pattern, err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				checked++
				if loc := resp.Header.Get("Location"); resp.StatusCode != want.code || loc != want.loc {
					t.Errorf("%s %s: %d to %q, want %d to %q", role, rt.pattern, resp.StatusCode, loc, want.code, want.loc)
				}
			}
			if checked == 0 {
				t.Fatal("no routes were checked")
			}
		})
	}
}
