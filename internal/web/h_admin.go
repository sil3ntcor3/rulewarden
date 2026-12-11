package web

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/auth"
	"github.com/sil3ntcor3/rulewarden/internal/lockout"
	"github.com/sil3ntcor3/rulewarden/internal/owners"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
	"github.com/sil3ntcor3/rulewarden/internal/syslog"
)

// ---- users ----

// stepUpView drives the "stepup" partial: whether the session confirmed its credentials
// within auth.StepUpWindow, and where the confirm form returns to.
type stepUpView struct {
	Done    bool
	Until   time.Time
	HasTOTP bool
	Next    string
}

func (s *Server) stepUpFor(sc *sessionCtx, next string) stepUpView {
	v := stepUpView{HasTOTP: sc.User.TOTPEnabled, Next: next}
	if s.Auth.RecentlyReauthenticated(sc.Session, auth.StepUpWindow) {
		v.Done, v.Until = true, sc.Session.ReauthAt.Add(auth.StepUpWindow)
	}
	return v
}

// steppedUp reports whether the session confirmed its credentials recently. If not it
// redirects to back with a flash and returns false; the caller must return.
func (s *Server) steppedUp(w http.ResponseWriter, r *http.Request, back string) bool {
	if s.Auth.RecentlyReauthenticated(sess(r).Session, auth.StepUpWindow) {
		return true
	}
	redirectFlash(w, r, back, "Confirm it's you first: this change needs your password (and code) from the last 10 minutes.")
	return false
}

type usersPage struct {
	StepUp    stepUpView
	Admins2FA bool
	Users     []store.User
	TempPW    string
	TempFor   string
	Error     string
}

func (s *Server) usersList(w http.ResponseWriter, r *http.Request) {
	s.renderUsers(w, r, http.StatusOK, usersPage{})
}

func (s *Server) renderUsers(w http.ResponseWriter, r *http.Request, status int, p usersPage) {
	list, err := s.Store.ListUsers(r.Context())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p.Users = list
	p.Admins2FA = s.Auth.Security(r.Context()).AdminsRequire2FA
	p.StepUp = s.stepUpFor(sess(r), "/admin/users")
	s.render(w, r, status, "users", "Users", p)
}

func (s *Server) userCreate(w http.ResponseWriter, r *http.Request) {
	if !s.steppedUp(w, r, "/admin/users") {
		return
	}
	name := strings.TrimSpace(r.PostFormValue("username"))
	role, err := auth.ParseRole(r.PostFormValue("role"))
	if err != nil {
		s.renderUsers(w, r, http.StatusUnprocessableEntity, usersPage{Error: "Choose a role."})
		return
	}
	pw, err := s.Auth.GenerateTemporaryPassword()
	if err != nil {
		s.internal(w, r, err)
		return
	}
	u, err := s.Auth.CreateUser(r.Context(), auth.NewUserRequest{Username: name, Password: pw, Role: role,
		Require2FA: r.PostFormValue("require_2fa") != "", MustChangePassword: true})
	if err != nil {
		var msg string
		var pe *auth.PolicyError
		switch {
		case errors.Is(err, store.ErrUsernameTaken):
			msg = "That username is taken."
		case errors.As(err, &pe), errors.Is(err, store.ErrInvalid):
			msg = "Usernames are 1–64 characters: letters, digits, . _ -"
		default:
			s.internal(w, r, err)
			return
		}
		s.renderUsers(w, r, http.StatusUnprocessableEntity, usersPage{Error: msg})
		return
	}
	s.audit(r, audit.UserCreated, u.Username, map[string]any{"role": role, "require_2fa": u.Require2FA})
	s.renderUsers(w, r, http.StatusOK, usersPage{TempPW: pw, TempFor: u.Username})
}

func (s *Server) userAction(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, "No such user.")
		return
	}
	u, err := s.Store.GetUser(r.Context(), id)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, "No such user.")
		return
	}
	action := r.PathValue("action")
	if action != "unlock" && !s.steppedUp(w, r, "/admin/users") {
		return
	}
	self := u.ID == sc.User.ID
	if self && (action == "role" || action == "disable" || action == "delete") {
		redirectFlash(w, r, "/admin/users", "You can't change your own role, disable or delete yourself. Ask another admin.")
		return
	}
	msg := ""
	var details map[string]any
	switch action {
	case "role":
		role, perr := auth.ParseRole(r.PostFormValue("role"))
		if perr != nil {
			redirectFlash(w, r, "/admin/users", "Choose a role.")
			return
		}
		err = s.Auth.SetRole(r.Context(), id, role)
		msg, details = u.Username+" is now "+string(role)+" and must sign in again.", map[string]any{"role": role, "old_role": u.Role}
	case "disable", "enable":
		err = s.Store.SetUserDisabled(r.Context(), id, action == "disable")
		if err == nil && action == "disable" {
			_, err = s.Auth.LogoutAll(r.Context(), id)
		}
		msg, details = u.Username+" "+action+"d.", map[string]any{"change": action}
	case "unlock":
		err = s.Auth.Unlock(r.Context(), id)
		if err == nil {
			s.audit(r, audit.UserUnlocked, u.Username, nil)
		}
		msg = u.Username + " unlocked."
	case "require-2fa", "optional-2fa":
		err = s.Store.SetRequire2FA(r.Context(), id, action == "require-2fa")
		msg, details = "Two-factor requirement updated for "+u.Username+".", map[string]any{"require_2fa": action == "require-2fa"}
	case "reset-password":
		var pw string
		pw, err = s.Auth.ResetPassword(r.Context(), id)
		if err == nil {
			s.audit(r, audit.UserUpdated, u.Username, map[string]any{"change": "password reset"})
			s.renderUsers(w, r, http.StatusOK, usersPage{TempPW: pw, TempFor: u.Username})
			return
		}
	case "reset-2fa":
		err = s.Auth.ResetTOTP(r.Context(), id)
		msg, details = "Two-factor authentication reset for "+u.Username+".", map[string]any{"change": "2fa reset"}
	case "revoke-sessions":
		var n int64
		if self {
			n, err = s.Auth.LogoutOthers(r.Context(), id, sc.Token)
		} else {
			n, err = s.Auth.LogoutAll(r.Context(), id)
		}
		msg, details = "Ended "+strconv.FormatInt(n, 10)+" session(s) for "+u.Username+".", map[string]any{"change": "sessions ended", "count": n}
	case "delete":
		err = s.Store.DeleteUser(r.Context(), id)
		if err == nil {
			s.audit(r, audit.UserDeleted, u.Username, nil)
		}
		msg = u.Username + " deleted."
	default:
		s.fail(w, r, http.StatusNotFound, "Unknown action.")
		return
	}
	switch {
	case errors.Is(err, store.ErrLastAdmin):
		redirectFlash(w, r, "/admin/users", "That would leave no active admin.")
		return
	case errors.Is(err, store.ErrUserHasVersions):
		redirectFlash(w, r, "/admin/users", "This user authored versions; disable the account instead of deleting it.")
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	if details != nil {
		s.audit(r, audit.UserUpdated, u.Username, details)
	}
	redirectFlash(w, r, "/admin/users", msg)
}

// ---- settings: protection ----

type ownerState struct {
	Name     string
	Present  bool
	Unlocked bool
}

type settingsPage struct {
	Owners        []ownerState
	ForeignEdits  bool
	StepUp        stepUpView
	Backend       string
	DriftInterval int
	HookRepair    bool
	Security      auth.Security
	SecurityErrs  []auth.FieldError
	Syslog        syslog.Config // the Syslog card's form values
	SyslogErrs    []string
	SyslogMsg     string // Test connection result
	SyslogFail    bool
	Forward       forwardStatus
}

// settingsForm carries submitted values back to the Settings page. A nil card value shows
// the setting in force.
type settingsForm struct {
	sec        *auth.Security
	secErrs    []auth.FieldError
	syslog     *syslog.Config
	syslogErrs []string
	syslogMsg  string
	syslogFail bool
}

func (s *Server) settingsView(w http.ResponseWriter, r *http.Request) {
	s.renderSettings(w, r, http.StatusOK, settingsForm{})
}

// renderSettings renders the Settings page with form's values and messages.
func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, status int, form settingsForm) {
	sc := sess(r)
	p := settingsPage{StepUp: s.stepUpFor(sc, "/admin/settings"), DriftInterval: s.driftIntervalSeconds(r.Context()),
		HookRepair: s.hookRepairOn(r.Context()),
		Security:   s.Auth.Security(r.Context()), SecurityErrs: form.secErrs, SyslogErrs: form.syslogErrs,
		SyslogMsg: form.syslogMsg, SyslogFail: form.syslogFail}
	if form.sec != nil {
		p.Security = *form.sec
	}
	if s.fwd != nil {
		p.Forward, p.Syslog = s.fwd.status(), s.fwd.config()
	}
	if form.syslog != nil {
		p.Syslog = *form.syslog
	}
	unl := s.unlockedOwners(r.Context())
	present := map[string]bool{}
	if ls, err := s.live(r.Context(), false); err == nil {
		for _, t := range ls.Tools {
			present[t] = true
		}
		p.ForeignEdits, p.Backend = ls.Status.ForeignEdits, ls.Status.Backend
	}
	names := map[string]bool{}
	for _, pf := range owners.DefaultPrefixes {
		names[pf.Owner] = true
	}
	for n := range present {
		names[n] = true
	}
	for n := range unl {
		names[n] = true
	}
	for n := range names {
		p.Owners = append(p.Owners, ownerState{Name: n, Present: present[n], Unlocked: unl[n]})
	}
	sort.Slice(p.Owners, func(i, j int) bool {
		if p.Owners[i].Present != p.Owners[j].Present {
			return p.Owners[i].Present
		}
		return p.Owners[i].Name < p.Owners[j].Name
	})
	s.render(w, r, status, "settings", "Settings", p)
}

func (s *Server) securitySet(w http.ResponseWriter, r *http.Request) {
	if !s.steppedUp(w, r, "/admin/settings") {
		return
	}
	atoi := func(name string) int {
		n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(name)))
		if err != nil {
			return -1 // out of every range, so Validate reports it
		}
		return n
	}
	sec := auth.Security{
		IdleMinutes: atoi("idle_minutes"), LifetimeHours: atoi("lifetime_hours"),
		LockoutThreshold: atoi("lockout_threshold"), LockoutFirstMinutes: atoi("lockout_first_minutes"),
		LockoutMaxHours: atoi("lockout_max_hours"), AdminsRequire2FA: r.PostFormValue("admins_require_2fa") != "",
	}
	if errs := sec.Validate(); len(errs) > 0 {
		s.renderSettings(w, r, http.StatusUnprocessableEntity, settingsForm{sec: &sec, secErrs: errs})
		return
	}
	sc := sess(r)
	old := s.Auth.Security(r.Context())
	if err := s.Store.SetSetting(r.Context(), auth.SettingSecurity, sec, sc.User.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, audit.SettingsChanged, auth.SettingSecurity, map[string]any{"area": "security", "old": old, "new": sec})
	msg := "Security settings saved."
	if sec.AdminsRequire2FA && !old.AdminsRequire2FA && sc.Role == auth.RoleAdmin && !sc.User.TOTPEnabled {
		msg += " Set up two-factor authentication now: you'll be asked before anything else."
	}
	redirectFlash(w, r, "/admin/settings", msg)
}

// syslogFromForm reads the Syslog card. An empty port means the transport's default; a
// malformed one is out of range so Validate reports it.
func syslogFromForm(r *http.Request) syslog.Config {
	c := syslog.Config{Enabled: r.PostFormValue("enabled") != "", Transport: strings.TrimSpace(r.PostFormValue("transport")),
		Host: strings.TrimSpace(r.PostFormValue("host")), CAPEM: strings.TrimSpace(r.PostFormValue("ca_pem"))}
	if p := strings.TrimSpace(r.PostFormValue("port")); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			n = -1
		}
		c.Port = n
	}
	return c
}

// syslogSet changes forwarding: the change is audited first, then switchTo delivers it to
// the old destination and stores the new setting.
func (s *Server) syslogSet(w http.ResponseWriter, r *http.Request) {
	if !s.steppedUp(w, r, "/admin/settings") {
		return
	}
	if s.fwd == nil {
		s.fail(w, r, http.StatusServiceUnavailable, "Syslog forwarding is not available.")
		return
	}
	cfg := syslogFromForm(r)
	if errs := cfg.Validate(); len(errs) > 0 {
		s.renderSettings(w, r, http.StatusUnprocessableEntity, settingsForm{syslog: &cfg, syslogErrs: errs})
		return
	}
	s.syslogMu.Lock()
	defer s.syslogMu.Unlock()
	// The request may end while the old destination is flushed; finish the change anyway.
	ctx := context.WithoutCancel(r.Context())
	old := s.fwd.config()
	rec, err := s.Audit.Append(ctx, requestEvent(r, audit.SettingsChanged, settingSyslog,
		map[string]any{"area": "syslog", "old": syslogAuditView(old), "new": syslogAuditView(cfg)}))
	if err != nil {
		s.internal(w, r, err)
		return
	}
	missed, err := s.fwd.switchTo(ctx, cfg, rec.ID, sess(r).User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	msg := "Syslog settings saved."
	if missed > 0 {
		msg += " The previous destination missed events after #" + strconv.FormatInt(missed, 10) + "."
	}
	redirectFlash(w, r, "/admin/settings", msg)
}

// syslogTest sends one test message with the form's values. Nothing is saved or audited.
func (s *Server) syslogTest(w http.ResponseWriter, r *http.Request) {
	if !s.steppedUp(w, r, "/admin/settings") {
		return
	}
	if s.fwd == nil {
		s.fail(w, r, http.StatusServiceUnavailable, "Syslog forwarding is not available.")
		return
	}
	cfg := syslogFromForm(r)
	probe := cfg
	probe.Enabled = true
	if errs := probe.Validate(); len(errs) > 0 {
		s.renderSettings(w, r, http.StatusUnprocessableEntity, settingsForm{syslog: &cfg, syslogErrs: errs})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	form := settingsForm{syslog: &cfg, syslogMsg: "Test message sent to " + probe.String() + "."}
	if err := s.fwd.sendTest(ctx, probe); err != nil {
		form.syslogMsg, form.syslogFail = "Test message to "+probe.String()+" failed: "+err.Error(), true
	}
	s.renderSettings(w, r, http.StatusOK, form)
}

func (s *Server) protectionSet(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	back := "/admin/settings"
	if r.PostFormValue("back") == "/coexistence" { // exactly this page, nothing else
		back = "/coexistence"
	}
	owner := strings.TrimSpace(r.PostFormValue("owner"))
	unlock := r.PostFormValue("unlock") == "1"
	if owner == "" || len(owner) > 64 || !chainNameRE.MatchString(owner) {
		redirectFlash(w, r, back, "Unknown owner.")
		return
	}
	if unlock && !s.steppedUp(w, r, back) {
		return
	}
	unl := s.unlockedOwners(r.Context())
	if unlock {
		unl[owner] = true
	} else {
		delete(unl, owner)
	}
	list := make([]string, 0, len(unl))
	for o := range unl {
		list = append(list, o)
	}
	sort.Strings(list)
	if err := s.Store.SetSetting(r.Context(), settingUnlocked, list, sc.User.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	if unlock {
		s.audit(r, audit.ProtectionUnlocked, owner, nil)
		redirectFlash(w, r, back, owner+"'s rules are unlocked. Edits are runtime only: "+owner+" may overwrite them and they are not restored at boot.")
		return
	}
	s.audit(r, audit.ProtectionLocked, owner, nil)
	redirectFlash(w, r, back, owner+"'s rules are locked again.")
}

// ---- audit ----

func auditFilter(category string, limit int) audit.Filter {
	return audit.Filter{Types: audit.CategoryTypes(category), Limit: limit, Newest: true}
}

type auditPage struct {
	Page       audit.Page
	Categories []string // selected, known categories
	AllCats    []string
	Actors     []store.AuditActor
	Actor      string
	From, To   string
	Text       string
	Offset     int
	ExportURL  template.URL // links carrying the filter (built from url.Values.Encode)
	VerifyURL  template.URL
	OlderURL   template.URL
	Chain      chainStatus
	ChainErr   bool
	Forward    *forwardStatus // nil when forwarding is off and nothing was missed
}

// auditCategories are the filter checkboxes, in display order.
var auditCategories = []string{"auth", "2fa", "user", "apply", "revert", "drift", "draft", "ruleset", "template", "persist", "hook", "settings", "protection", "executor", "setup", "audit"}

// auditParams is the effective audit filter: malformed dates, unknown categories and
// unknown actors are dropped, so links and the export record carry what was applied.
type auditParams struct {
	Categories []string // known categories only
	Actor      string
	From, To   string
	Text       string
}

func auditParamsFrom(r *http.Request) auditParams {
	q := r.URL.Query()
	p := auditParams{Actor: strings.TrimSpace(q.Get("actor")), From: strings.TrimSpace(q.Get("from")),
		To: strings.TrimSpace(q.Get("to")), Text: strings.TrimSpace(q.Get("q"))}
	for _, d := range []*string{&p.From, &p.To} {
		if _, err := time.Parse("2006-01-02", *d); err != nil {
			*d = ""
		}
	}
	for _, c := range q["category"] {
		if slices.Contains(auditCategories, c) && !slices.Contains(p.Categories, c) {
			p.Categories = append(p.Categories, c)
		}
	}
	return p
}

// href returns path with p's filter as the query string, then the extra key/value pairs.
func (p auditParams) href(path string, extra ...string) template.URL {
	q := p.query()
	for i := 0; i+1 < len(extra); i += 2 {
		if q != "" {
			q += "&"
		}
		q += extra[i] + "=" + url.QueryEscape(extra[i+1])
	}
	if q == "" {
		return template.URL(path) //nolint:gosec // constant path
	}
	return template.URL(path + "?" + q) //nolint:gosec // constant path; the query is percent-encoded by net/url
}

// query renders p as a query string (no leading "?"), omitting empty values.
func (p auditParams) query() string {
	v := url.Values{}
	if len(p.Categories) > 0 {
		v["category"] = p.Categories
	}
	for k, val := range map[string]string{"actor": p.Actor, "from": p.From, "to": p.To, "q": p.Text} {
		if val != "" {
			v.Set(k, val)
		}
	}
	return v.Encode()
}

func (p auditParams) filter() audit.Filter {
	f := audit.Filter{Text: p.Text, Newest: true, Limit: 100}
	for _, c := range p.Categories {
		f.Types = append(f.Types, audit.CategoryTypes(c)...)
	}
	if id, err := strconv.ParseInt(p.Actor, 10, 64); err == nil {
		if id == 0 {
			f.SystemOnly = true
		} else {
			f.ActorID = id
		}
	}
	if t, err := time.Parse("2006-01-02", p.From); err == nil {
		f.Since = t
	}
	if t, err := time.Parse("2006-01-02", p.To); err == nil {
		f.Until = t.Add(24 * time.Hour)
	}
	return f
}

// auditQuery reads the filter from the request. An actor that is not a known audit actor
// (0 means system) is ignored. It also returns the actors for the page's select.
func (s *Server) auditQuery(r *http.Request) (auditParams, audit.Filter, []store.AuditActor, error) {
	prm := auditParamsFrom(r)
	actors, err := s.Store.ListAuditActors(r.Context())
	if err != nil {
		return prm, audit.Filter{}, nil, err
	}
	if id, perr := strconv.ParseInt(prm.Actor, 10, 64); perr != nil || id < 0 ||
		id > 0 && !slices.ContainsFunc(actors, func(a store.AuditActor) bool { return a.ID == id }) {
		prm.Actor = ""
	}
	f := prm.filter()
	f.Offset = max(formInt(r, "offset", 0), 0)
	return prm, f, actors, nil
}

// chainStatus is the result of the last hash-chain verification.
type chainStatus struct {
	OK                  bool
	BrokenAt, Count     int64
	NewestID            int64
	NewestAt, CheckedAt time.Time
}

const chainCacheTTL = 60 * time.Second

// chainStatus verifies the audit hash chain, reusing a result under a minute old unless
// force is set. Only a change to "broken" is logged.
func (s *Server) chainStatus(ctx context.Context, force bool) (chainStatus, error) {
	s.chainMu.Lock()
	defer s.chainMu.Unlock()
	if !force && s.chainSeen && time.Since(s.chainStat.CheckedAt) < chainCacheTTL {
		return s.chainStat, nil
	}
	ok, broken, err := s.Audit.Verify(ctx)
	if err != nil {
		return chainStatus{}, err
	}
	head, err := s.Audit.Head(ctx)
	if err != nil {
		return chainStatus{}, err
	}
	all, err := s.Audit.List(ctx, audit.Filter{Limit: 1})
	if err != nil {
		return chainStatus{}, err
	}
	st := chainStatus{OK: ok, BrokenAt: broken, Count: int64(all.Total), NewestID: head.ID, NewestAt: head.TS, CheckedAt: time.Now().UTC()}
	if !ok && (!s.chainSeen || s.chainStat.OK) {
		s.Log.Error("audit chain verification failed", "broken_at", broken)
	}
	s.chainStat, s.chainSeen = st, true
	return st, nil
}

func (s *Server) auditList(w http.ResponseWriter, r *http.Request) {
	prm, f, actors, err := s.auditQuery(r)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	page, err := s.Audit.List(r.Context(), f)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p := auditPage{Page: page, Categories: prm.Categories, AllCats: auditCategories, Actors: actors, Actor: prm.Actor,
		From: prm.From, To: prm.To, Text: prm.Text, Offset: f.Offset}
	p.ExportURL, p.VerifyURL = prm.href("/audit/export"), prm.href("/audit", "verify", "1")
	if page.Total > f.Offset+f.Limit {
		p.OlderURL = prm.href("/audit", "offset", strconv.Itoa(f.Offset+f.Limit))
	}
	if p.Chain, err = s.chainStatus(r.Context(), r.URL.Query().Get("verify") == "1"); err != nil {
		s.Log.Error("audit chain verification", "err", err)
		p.ChainErr = true
	}
	if s.fwd != nil {
		if st := s.fwd.status(); st.Config.Enabled || st.Missed > 0 {
			p.Forward = &st
		}
	}
	s.render(w, r, http.StatusOK, "audit", "Audit log", p)
}

func (s *Server) auditExport(w http.ResponseWriter, r *http.Request) {
	prm, f, _, err := s.auditQuery(r)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	f.Limit, f.Offset, f.Newest = 0, 0, false
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="rulewarden-audit-`+time.Now().UTC().Format("20060102-150405")+`.ndjson"`)
	if err := s.Audit.Export(r.Context(), w, f); err != nil {
		s.Log.Error("audit export", "err", err)
	}
	cats := prm.Categories
	if cats == nil {
		cats = []string{}
	}
	s.audit(r, audit.AuditExported, "audit", map[string]any{"filter": map[string]any{
		"category": cats, "actor": prm.Actor, "from": prm.From, "to": prm.To, "q": prm.Text}})
}

// ---- coexistence ----

type coexPage struct {
	Tools        []string
	Unlocked     map[string]bool
	Native       []owners.NativeTable
	NativeChains map[string][]owners.BaseChain // key "family name"
	Bridges      []lockout.Bridge
	Ports        []lockout.PublishedPort
	ForeignEdits bool
	Backend      string
	Docker       string // "iptables", "nftables" or "" (not seen)
	ForwardHook  string // where rulewarden's FORWARD hook is live: "DOCKER-USER", "FORWARD" or ""
	Version      string
	ReadOnly     string
	Conflicts    []conflictBanner // active ufw/firewalld with their acknowledgements
	Prefixes     []owners.Prefix  // extra first, then the defaults
	IsAdmin      bool
	StepUp       stepUpView
}

// Unacked reports an active ufw or firewalld nobody has acknowledged.
func (p coexPage) Unacked() bool {
	for _, c := range p.Conflicts {
		if !c.Acked {
			return true
		}
	}
	return false
}

// Conflict returns the banner of an active tool, or nil when it is not seen.
func (p coexPage) Conflict(tool string) *conflictBanner {
	for i := range p.Conflicts {
		if p.Conflicts[i].Tool == tool {
			return &p.Conflicts[i]
		}
	}
	return nil
}

// NeedsStepUp reports whether an admin can act on this page, so the password form is shown.
func (p coexPage) NeedsStepUp() bool {
	return p.IsAdmin && (p.Unacked() || (p.Docker == "iptables" && !p.Unlocked["docker"]))
}

// forwardHookLive returns the chain that holds rulewarden's FORWARD hook in the live filter
// table (DOCKER-USER on Docker hosts, else FORWARD), or "".
func forwardHookLive(rs *rules.Ruleset) string {
	for _, parent := range []string{"DOCKER-USER", "FORWARD"} {
		if c := rs.Lookup("filter", parent); c != nil {
			for _, r := range c.Rules {
				if r.Target != nil && r.Target.Name == "RW-FORWARD" {
					return parent
				}
			}
		}
	}
	return ""
}

func (s *Server) coexistence(w http.ResponseWriter, r *http.Request) {
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return
	}
	chains := map[string][]owners.BaseChain{}
	for _, n := range ls.Snapshot.NativeTables {
		key := n.Family + " " + n.Name
		chains[key] = owners.ParseNftBaseChains(ls.Snapshot.NativeText[key])
	}
	prefixes := append(slices.Clone(ls.Status.ExtraPrefixes), owners.DefaultPrefixes...)
	s.render(w, r, http.StatusOK, "coexistence", "Coexistence", coexPage{
		Tools: ls.Tools, Unlocked: ls.Unlocked, Native: ls.Snapshot.NativeTables, NativeChains: chains,
		Docker: owners.DockerBackend(ls.RS, ls.Snapshot.NativeTables), ForwardHook: forwardHookLive(ls.RS),
		Prefixes: prefixes, IsAdmin: sess(r).Role == auth.RoleAdmin,
		Bridges: lockout.Bridges(ls.RS), Ports: lockout.PublishedPorts(ls.RS),
		ForeignEdits: ls.Status.ForeignEdits, Backend: ls.Status.Backend, Version: ls.Status.IptablesVersion,
		ReadOnly: ls.Status.ReadOnlyReason, Conflicts: s.conflictBanners(r.Context(), ls.ToolConflicts),
		StepUp: s.stepUpFor(sess(r), "/coexistence"),
	})
}
