// Package web is rulewarden's HTTPS service: authentication, RBAC, the UI and the apply
// workflow. It holds no capabilities; its only path to the kernel is the executor socket.
package web

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/auth"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Executor is the subset of executor.Client the web service uses (an interface for tests).
type Executor interface {
	Status(ctx context.Context) (*executor.Status, error)
	Snapshot(ctx context.Context, counters bool) (*executor.Snapshot, error)
	Apply(ctx context.Context, applyID, actor string, cs rules.ChangeSet, rollbackSeconds int) (*executor.ApplyResult, error)
	Confirm(ctx context.Context, applyID, actor string) (*executor.Outcome, error)
	Rollback(ctx context.Context, applyID, actor, reason string) (*executor.Outcome, error)
	Persist(ctx context.Context, actor, expectHash string) (*executor.Outcome, error)
	RewriteBootFile(ctx context.Context, actor string) (*executor.Outcome, error)
	RepairHooks(ctx context.Context, actor string, hooks []string) (*executor.Outcome, error)
}

// Deps are the services the web server needs.
type Deps struct {
	Cfg   Config
	Store *store.Store
	Auth  *auth.Service
	Audit *audit.Log
	Exec  Executor
	Log   *slog.Logger
	// SelfSignedFingerprint is shown on the setup page when the certificate is self-signed.
	SelfSignedFingerprint string
}

// Server is the HTTP handler.
type Server struct {
	Deps
	pages     map[string]*template.Template
	reconcile sync.Mutex // serialises apply bookkeeping

	chainMu   sync.Mutex // guards chain and chainSeen
	chainStat chainStatus
	chainSeen bool

	fwd      *forwarder // syslog sender; nil without a store
	syslogMu sync.Mutex // serialises syslog setting changes

	backoff *repairBackoff // automatic hook repairs per hook (in memory)

	conflicts conflictCache // active ufw/firewalld for the banners (refreshed by every live read)
	ackMu     sync.Mutex    // serialises changes to the coexistence.ack setting

	// appendAudit replaces Audit.Append in auditEvent when set. Tests wrap the append with it
	// to end a request at a known point.
	appendAudit func(context.Context, audit.Event) (audit.Record, error)
}

// New parses the templates and returns the server.
func New(d Deps) (*Server, error) {
	if d.Log == nil {
		d.Log = slog.Default()
	}
	s := &Server{Deps: d, pages: map[string]*template.Template{}, backoff: &repairBackoff{now: time.Now}}
	layout, err := template.New("layout.html").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/partials.html")
	if err != nil {
		return nil, err
	}
	names, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		base := strings.TrimSuffix(strings.TrimPrefix(n, "templates/"), ".html")
		if base == "layout" || base == "partials" {
			continue
		}
		t, err := layout.Clone()
		if err != nil {
			return nil, err
		}
		if _, err := t.ParseFS(templateFS, n); err != nil {
			return nil, fmt.Errorf("template %s: %w", n, err)
		}
		s.pages[base] = t
	}
	if d.Store != nil {
		if err := s.seedTemplates(context.Background()); err != nil {
			s.Log.Warn("cannot store the built-in templates", "err", err)
		}
		host := d.Cfg.HostLabel
		if host == "" {
			host, _ = os.Hostname()
		}
		s.fwd = newForwarder(context.Background(), d.Store, s.Log, host)
		if d.Audit != nil {
			d.Audit.OnAppend(s.fwd.notify)
		}
	}
	return s, nil
}

// Handler returns the full middleware chain.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.routes(mux)
	return s.chain(mux)
}

// chain wraps h in the middleware chain: security headers, request ID, client IP, access log
// and panic recovery, body limit, session lookup, then CSRF protection.
func (s *Server) chain(h http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.fail(w, r, http.StatusForbidden, "This request came from another site and was blocked (CSRF protection).")
	}))
	h = cop.Handler(h)
	h = s.withSession(h)
	h = limitBody(1<<20, h)
	h = accessLog(s.Log, h)
	// clientIP wraps accessLog so the access log sees the resolved client address.
	h = clientIPMiddleware(s.Cfg.TrustedProxies)(h)
	h = requestID(h)
	h = securityHeaders(h)
	return h
}

// minRole guards a handler: unauthenticated users go to /login, others need at least min.
func (s *Server) minRole(min auth.Role, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sc := sess(r)
		if sc == nil {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
			} else {
				s.fail(w, r, http.StatusUnauthorized, "Please sign in again.")
			}
			return
		}
		if sc.State != auth.StateAuthenticated {
			http.Redirect(w, r, sc.nextStep(), http.StatusSeeOther)
			return
		}
		if sc.User.MustChangePassword && r.URL.Path != "/account/password" {
			http.Redirect(w, r, "/account/password", http.StatusSeeOther)
			return
		}
		if !sc.Role.AtLeast(min) {
			s.fail(w, r, http.StatusForbidden, "Your role ("+string(sc.Role)+") cannot do this.")
			return
		}
		h(w, r)
	}
}

// route is one entry of the route table. access is "public" (no session needed), "session" (the
// handler checks the session itself), or "viewer", "operator" or "admin" (mounted through minRole).
type route struct {
	pattern string
	access  string
	h       http.Handler
}

// routes mounts every entry of the route table. Register routes only through routeTable:
// the role and security-header tests walk it, so a route added here directly is untested.
func (s *Server) routes(mux *http.ServeMux) {
	for _, rt := range s.routeTable() {
		mux.Handle(rt.pattern, rt.h)
	}
}

// routeTable lists every route with its access level, in registration order.
func (s *Server) routeTable() []route {
	static, _ := fs.Sub(staticFS, "static")
	fileServer := http.FileServerFS(static)
	pub := func(p string, h http.HandlerFunc) route { return route{p, "public", h} }
	// ses is for handlers that look at the session themselves.
	ses := func(p string, h http.HandlerFunc) route { return route{p, "session", h} }
	role := func(r auth.Role, name string) func(string, http.HandlerFunc) route {
		return func(p string, h http.HandlerFunc) route { return route{p, name, s.minRole(r, h)} }
	}
	v, o, a := role(auth.RoleViewer, "viewer"), role(auth.RoleOperator, "operator"), role(auth.RoleAdmin, "admin")
	return []route{
		{"GET /static/", "public", http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "public, max-age=3600")
			fileServer.ServeHTTP(w, r)
		}))},

		pub("GET /healthz", s.healthz),
		pub("GET /readyz", s.readyz),

		// Authentication (no role).
		pub("GET /setup", s.setupForm),
		pub("POST /setup", s.setupSubmit),
		pub("GET /login", s.loginForm),
		pub("POST /login", s.loginSubmit),
		ses("GET /login/2fa", s.mfaForm), // needs a session in the needs-TOTP state
		ses("POST /login/2fa", s.mfaSubmit),
		ses("GET /account/2fa/enroll", s.enrollForm), // also for sessions that must enrol
		ses("POST /account/2fa/enroll", s.enrollSubmit),
		ses("POST /account/reauth", s.accountReauth), // authenticated or enrolling sessions
		pub("POST /logout", s.logout),                // needs no session: it clears the cookie and ends a session only if one exists

		v("GET /{$}", s.dashboard),
		v("GET /ipsets", s.ipsets),
		o("POST /ipsets", s.ipsets),
		v("GET /ruleset", s.rulesetRedirect),
		v("GET /ruleset/nft", s.nftView),
		v("GET /ruleset/{table}", s.tableView),
		v("GET /ruleset/{table}/{chain}", s.chainView),
		o("POST /ruleset/{table}/chains", s.chainCreate),
		o("POST /ruleset/{table}/{chain}/delete", s.chainDelete),
		o("POST /ruleset/{table}/{chain}/policy", s.chainPolicy),
		o("GET /ruleset/{table}/{chain}/rules/new", s.ruleNew),
		o("GET /ruleset/{table}/{chain}/rules/{n}/edit", s.ruleEdit),
		o("POST /ruleset/{table}/{chain}/rules/preview", s.rulePreview),
		o("POST /ruleset/{table}/{chain}/rules", s.ruleSave),
		o("POST /ruleset/{table}/{chain}/rules/{n}/delete", s.ruleDelete),
		o("POST /ruleset/{table}/{chain}/rules/{n}/move", s.ruleMove),
		o("POST /ruleset/{table}/{chain}/rules/{n}/move-managed", s.ruleMoveManaged),

		o("GET /draft", s.draftView),
		o("POST /draft/discard", s.draftDiscard),
		o("POST /draft/rebase", s.draftRebase),
		o("POST /draft/apply", s.draftApply),
		v("GET /apply", s.applyPage),
		v("GET /apply/status", s.applyStatus),
		o("POST /apply/confirm", s.applyConfirm),
		o("POST /apply/rollback", s.applyRollback),

		v("GET /history", s.historyList),
		v("GET /history/{id}", s.historyView),
		o("POST /history/{id}/revert", s.historyRevert),
		v("GET /history/{id}/export", s.historyExport),
		v("GET /transfer", s.transferView),
		v("GET /transfer/export", s.transferExport),
		o("POST /transfer/import", s.transferImport),
		v("GET /coexistence", s.coexistence),
		a("POST /coexistence/ack", s.coexAckSet),
		o("GET /wizards", s.wizardsIndex),
		o("GET /wizards/{name}", s.wizardForm),
		o("POST /wizards/{name}", s.wizardForm),
		v("GET /templates", s.templatesIndex),
		o("GET /templates/new", s.templateNew),
		o("POST /templates", s.templateCreate),
		o("GET /templates/{id}/edit", s.templateEdit),
		o("POST /templates/{id}", s.templateUpdate),
		o("POST /templates/{id}/delete", s.templateDelete),
		o("GET /templates/{id}/use", s.templateUse),
		o("POST /templates/{id}/use", s.templateUse),
		v("GET /drift", s.driftView),
		o("POST /drift/adopt", s.driftAdopt),
		o("POST /drift/discard", s.driftDiscard),
		o("POST /drift/hooks/repair", s.hookRepairNow),
		o("POST /drift/overwrite/{id}/reapply", s.overwriteReapply),
		o("POST /drift/overwrite/{id}/dismiss", s.overwriteDismiss),

		a("GET /audit", s.auditList),
		a("GET /audit/export", s.auditExport),
		a("GET /admin/users", s.usersList),
		a("POST /admin/users", s.userCreate),
		a("POST /admin/users/{id}/{action}", s.userAction),
		a("GET /admin/settings", s.settingsView),
		a("POST /admin/settings/protection", s.protectionSet),
		a("POST /admin/settings/drift", s.driftSettingSet),
		a("POST /admin/settings/hook-repair", s.hookRepairSet),
		a("POST /admin/settings/security", s.securitySet),
		a("POST /admin/settings/syslog", s.syslogSet),
		a("POST /admin/settings/syslog/test", s.syslogTest),
		a("POST /admin/persist/rewrite", s.persistRewrite),
		a("POST /admin/reauth", s.reauth),

		v("GET /account", s.accountView),
		ses("GET /account/password", s.passwordForm), // minRole would loop the forced password change
		ses("POST /account/password", s.passwordSubmit),
		v("POST /account/2fa/disable", s.twoFADisable),
		v("POST /account/2fa/recovery", s.recoveryRegenerate),
		v("POST /account/sessions/revoke", s.sessionsRevoke),
	}
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if _, err := s.Store.SchemaVersion(ctx); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if _, err := s.Exec.Status(ctx); err != nil {
		_, _ = w.Write([]byte("ok (executor unreachable)\n"))
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

// readyz is healthz's strict sibling for external monitors: it fails while the database or
// the executor is unreachable. A pending apply or a read-only executor is still ready.
func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if _, err := s.Store.SchemaVersion(ctx); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	if _, err := s.Exec.Status(ctx); err != nil {
		http.Error(w, "executor unreachable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ready\n"))
}

// ---- sessions ----

type sessionCtx struct {
	Token   string
	Session store.Session
	User    store.User
	Role    auth.Role
	State   auth.AuthState
}

func (sc *sessionCtx) nextStep() string {
	switch sc.State {
	case auth.StateNeedsTOTP:
		return "/login/2fa"
	case auth.StateNeedsEnrollment:
		return "/account/2fa/enroll"
	}
	return "/"
}

func sess(r *http.Request) *sessionCtx {
	sc, _ := r.Context().Value(ctxSession).(*sessionCtx)
	return sc
}

// withSession loads the session from the cookie, if valid.
func (s *Server) withSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/static/") || r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		tok := auth.SessionTokenFromRequest(r)
		if tok == "" {
			next.ServeHTTP(w, r)
			return
		}
		se, u, err := s.Auth.ValidateSession(r.Context(), tok)
		if err != nil {
			http.SetCookie(w, auth.ClearSessionCookie())
			next.ServeHTTP(w, r)
			return
		}
		role, err := auth.ParseRole(u.Role)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		sc := &sessionCtx{Token: tok, Session: se, User: u, Role: role, State: s.Auth.SessionState(r.Context(), se, u)}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxSession, sc)))
	})
}

// ---- audit ----

func (s *Server) audit(r *http.Request, t audit.Type, target string, details map[string]any) {
	s.auditEvent(r.Context(), requestEvent(r, t, target, details))
}

// requestEvent is an audit event acted by the request's session, from its client address.
func requestEvent(r *http.Request, t audit.Type, target string, details map[string]any) audit.Event {
	ev := audit.Event{Type: t, Target: target, Details: details, ActorIP: clientIP(r).String()}
	if sc := sess(r); sc != nil {
		ev.ActorID, ev.ActorName, ev.Session = sc.User.ID, sc.User.Username, auth.SessionRef(sc.Session.IDHash)
	}
	return ev
}

// auditEvent appends ev. The write is detached from ctx's cancellation: an action that has
// happened is recorded even if the client hung up since. Every write follows work the
// request already did, so this adds no rows of its own.
func (s *Server) auditEvent(ctx context.Context, ev audit.Event) {
	appendFn := s.appendAudit
	if appendFn == nil {
		appendFn = s.Audit.Append
	}
	if _, err := appendFn(context.WithoutCancel(ctx), ev); err != nil {
		s.Log.Error("audit append failed", "type", ev.Type, "err", err)
	}
}

// ---- rendering ----

// pageData is passed to every template.
type pageData struct {
	Title   string
	Nav     string
	S       *sessionCtx
	Cfg     Config
	Exec    *executor.Status
	ExecErr string
	Pending *pendingView
	Drift   *driftBanner
	Persist *persistNotice
	// Conflicts are the ufw/firewalld banners (from the cache, so pages that don't read live
	// state show them too).
	Conflicts []conflictBanner
	Flash     string
	FlashErr  string
	ReqID     string
	Data      any
}

// Authed reports a fully authenticated session (chrome and navigation are shown).
func (p pageData) Authed() bool { return p.S != nil && p.S.State == auth.StateAuthenticated }

func (p pageData) Can(role string) bool {
	if p.S == nil {
		return false
	}
	return p.S.Role.AtLeast(auth.Role(role))
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, page string, title string, data any) {
	t, ok := s.pages[page]
	if !ok {
		s.Log.Error("unknown template", "page", page)
		http.Error(w, "Internal error. Reference: "+reqID(r), http.StatusInternalServerError)
		return
	}
	pd := pageData{Title: title, Nav: page, S: sess(r), Cfg: s.Cfg, ReqID: reqID(r), Data: data}
	if c, err := r.Cookie("rw_flash"); err == nil {
		pd.Flash = flashDecode(c.Value)
		http.SetCookie(w, &http.Cookie{Name: "rw_flash", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	if pd.S != nil && pd.S.State == auth.StateAuthenticated {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		st, err := s.Exec.Status(ctx)
		cancel()
		if err != nil {
			pd.ExecErr = "Can't reach the executor. Rules can't be read or changed."
		} else {
			pd.Exec = st
			pd.Pending = s.pendingFromStatus(r.Context(), st)
			pd.Persist = persistNoticeFor(st)
		}
		pd.Drift = s.openDriftBanner(r.Context())
		pd.Conflicts = s.conflictBanners(r.Context(), s.conflicts.get())
	}
	var buf strings.Builder
	if err := t.ExecuteTemplate(&buf, "layout.html", pd); err != nil {
		s.Log.Error("template execute", "page", page, "err", err, "request_id", reqID(r))
		http.Error(w, "Internal error. Reference: "+reqID(r), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(buf.String()))
}

// fail renders a generic error page (details stay in the logs, threat model I5).
func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if _, ok := s.pages["error"]; !ok {
		http.Error(w, msg, status)
		return
	}
	s.render(w, r, status, "error", http.StatusText(status), map[string]any{"Status": status, "Message": msg})
}

func (s *Server) internal(w http.ResponseWriter, r *http.Request, err error) {
	s.Log.Error("internal error", "request_id", reqID(r), "path", logField(r.URL.Path, maxLoggedPath), "err", err)
	s.fail(w, r, http.StatusInternalServerError, "Something went wrong. Reference: "+reqID(r))
}

// redirectFlash redirects with a one-shot message.
func redirectFlash(w http.ResponseWriter, r *http.Request, to, msg string) {
	if msg != "" {
		http.SetCookie(w, &http.Cookie{Name: "rw_flash", Value: flashEncode(msg), Path: "/", MaxAge: 60, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", to)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func isNotFound(err error) bool { return errors.Is(err, store.ErrNotFound) }
