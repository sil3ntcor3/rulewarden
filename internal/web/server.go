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
	chain     chainStatus
	chainSeen bool

	fwd      *forwarder // syslog sender; nil without a store
	syslogMu sync.Mutex // serialises syslog setting changes

	backoff *repairBackoff // automatic hook repairs per hook (in memory)

	conflicts conflictCache // active ufw/firewalld for the banners (refreshed by every live read)
	ackMu     sync.Mutex    // serialises changes to the coexistence.ack setting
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
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.fail(w, r, http.StatusForbidden, "This request came from another site and was blocked (CSRF protection).")
	}))
	var h http.Handler = mux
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

func (s *Server) routes(mux *http.ServeMux) {
	static, _ := fs.Sub(staticFS, "static")
	fileServer := http.FileServerFS(static)
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		fileServer.ServeHTTP(w, r)
	})))
	mux.HandleFunc("GET /healthz", s.healthz)

	// Authentication (no role).
	mux.HandleFunc("GET /setup", s.setupForm)
	mux.HandleFunc("POST /setup", s.setupSubmit)
	mux.HandleFunc("GET /login", s.loginForm)
	mux.HandleFunc("POST /login", s.loginSubmit)
	mux.HandleFunc("GET /login/2fa", s.mfaForm)
	mux.HandleFunc("POST /login/2fa", s.mfaSubmit)
	mux.HandleFunc("GET /account/2fa/enroll", s.enrollForm) // also for sessions that must enrol
	mux.HandleFunc("POST /account/2fa/enroll", s.enrollSubmit)
	mux.HandleFunc("POST /account/reauth", s.accountReauth)
	mux.HandleFunc("POST /logout", s.logout)

	v, o, a := auth.RoleViewer, auth.RoleOperator, auth.RoleAdmin
	mux.HandleFunc("GET /{$}", s.minRole(v, s.dashboard))
	mux.HandleFunc("GET /ruleset", s.minRole(v, s.rulesetRedirect))
	mux.HandleFunc("GET /ruleset/nft", s.minRole(v, s.nftView))
	mux.HandleFunc("GET /ruleset/{table}", s.minRole(v, s.tableView))
	mux.HandleFunc("GET /ruleset/{table}/{chain}", s.minRole(v, s.chainView))
	mux.HandleFunc("POST /ruleset/{table}/chains", s.minRole(o, s.chainCreate))
	mux.HandleFunc("POST /ruleset/{table}/{chain}/delete", s.minRole(o, s.chainDelete))
	mux.HandleFunc("POST /ruleset/{table}/{chain}/policy", s.minRole(o, s.chainPolicy))
	mux.HandleFunc("GET /ruleset/{table}/{chain}/rules/new", s.minRole(o, s.ruleNew))
	mux.HandleFunc("GET /ruleset/{table}/{chain}/rules/{n}/edit", s.minRole(o, s.ruleEdit))
	mux.HandleFunc("POST /ruleset/{table}/{chain}/rules/preview", s.minRole(o, s.rulePreview))
	mux.HandleFunc("POST /ruleset/{table}/{chain}/rules", s.minRole(o, s.ruleSave))
	mux.HandleFunc("POST /ruleset/{table}/{chain}/rules/{n}/delete", s.minRole(o, s.ruleDelete))
	mux.HandleFunc("POST /ruleset/{table}/{chain}/rules/{n}/move", s.minRole(o, s.ruleMove))

	mux.HandleFunc("GET /draft", s.minRole(o, s.draftView))
	mux.HandleFunc("POST /draft/discard", s.minRole(o, s.draftDiscard))
	mux.HandleFunc("POST /draft/rebase", s.minRole(o, s.draftRebase))
	mux.HandleFunc("POST /draft/apply", s.minRole(o, s.draftApply))
	mux.HandleFunc("GET /apply", s.minRole(v, s.applyPage))
	mux.HandleFunc("GET /apply/status", s.minRole(v, s.applyStatus))
	mux.HandleFunc("POST /apply/confirm", s.minRole(o, s.applyConfirm))
	mux.HandleFunc("POST /apply/rollback", s.minRole(o, s.applyRollback))

	mux.HandleFunc("GET /history", s.minRole(v, s.historyList))
	mux.HandleFunc("GET /history/{id}", s.minRole(v, s.historyView))
	mux.HandleFunc("POST /history/{id}/revert", s.minRole(o, s.historyRevert))
	mux.HandleFunc("GET /history/{id}/export", s.minRole(v, s.historyExport))
	mux.HandleFunc("GET /transfer", s.minRole(v, s.transferView))
	mux.HandleFunc("GET /transfer/export", s.minRole(v, s.transferExport))
	mux.HandleFunc("POST /transfer/import", s.minRole(o, s.transferImport))
	mux.HandleFunc("GET /coexistence", s.minRole(v, s.coexistence))
	mux.HandleFunc("POST /coexistence/ack", s.minRole(a, s.coexAckSet))
	mux.HandleFunc("GET /wizards", s.minRole(o, s.wizardsIndex))
	mux.HandleFunc("GET /wizards/{name}", s.minRole(o, s.wizardForm))
	mux.HandleFunc("POST /wizards/{name}", s.minRole(o, s.wizardForm))
	mux.HandleFunc("GET /templates", s.minRole(v, s.templatesIndex))
	mux.HandleFunc("GET /templates/new", s.minRole(o, s.templateNew))
	mux.HandleFunc("POST /templates", s.minRole(o, s.templateCreate))
	mux.HandleFunc("GET /templates/{id}/edit", s.minRole(o, s.templateEdit))
	mux.HandleFunc("POST /templates/{id}", s.minRole(o, s.templateUpdate))
	mux.HandleFunc("POST /templates/{id}/delete", s.minRole(o, s.templateDelete))
	mux.HandleFunc("GET /templates/{id}/use", s.minRole(o, s.templateUse))
	mux.HandleFunc("POST /templates/{id}/use", s.minRole(o, s.templateUse))
	mux.HandleFunc("GET /drift", s.minRole(v, s.driftView))
	mux.HandleFunc("POST /drift/adopt", s.minRole(o, s.driftAdopt))
	mux.HandleFunc("POST /drift/discard", s.minRole(o, s.driftDiscard))
	mux.HandleFunc("POST /drift/hooks/repair", s.minRole(o, s.hookRepairNow))

	mux.HandleFunc("GET /audit", s.minRole(a, s.auditList))
	mux.HandleFunc("GET /audit/export", s.minRole(a, s.auditExport))
	mux.HandleFunc("GET /admin/users", s.minRole(a, s.usersList))
	mux.HandleFunc("POST /admin/users", s.minRole(a, s.userCreate))
	mux.HandleFunc("POST /admin/users/{id}/{action}", s.minRole(a, s.userAction))
	mux.HandleFunc("GET /admin/settings", s.minRole(a, s.settingsView))
	mux.HandleFunc("POST /admin/settings/protection", s.minRole(a, s.protectionSet))
	mux.HandleFunc("POST /admin/settings/drift", s.minRole(a, s.driftSettingSet))
	mux.HandleFunc("POST /admin/settings/hook-repair", s.minRole(a, s.hookRepairSet))
	mux.HandleFunc("POST /admin/settings/security", s.minRole(a, s.securitySet))
	mux.HandleFunc("POST /admin/settings/syslog", s.minRole(a, s.syslogSet))
	mux.HandleFunc("POST /admin/settings/syslog/test", s.minRole(a, s.syslogTest))
	mux.HandleFunc("POST /admin/persist/rewrite", s.minRole(a, s.persistRewrite))
	mux.HandleFunc("POST /admin/reauth", s.minRole(a, s.reauth))

	mux.HandleFunc("GET /account", s.minRole(v, s.accountView))
	mux.HandleFunc("GET /account/password", s.passwordForm)
	mux.HandleFunc("POST /account/password", s.passwordSubmit)
	mux.HandleFunc("POST /account/2fa/disable", s.minRole(v, s.twoFADisable))
	mux.HandleFunc("POST /account/2fa/recovery", s.minRole(v, s.recoveryRegenerate))
	mux.HandleFunc("POST /account/sessions/revoke", s.minRole(v, s.sessionsRevoke))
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
		if strings.HasPrefix(r.URL.Path, "/static/") || r.URL.Path == "/healthz" {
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

func (s *Server) auditEvent(ctx context.Context, ev audit.Event) {
	if _, err := s.Audit.Append(ctx, ev); err != nil {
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
	s.Log.Error("internal error", "request_id", reqID(r), "path", r.URL.Path, "err", err)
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
