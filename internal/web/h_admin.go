package web

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/auth"
	"github.com/sil3ntcor3/rulewarden/internal/lockout"
	"github.com/sil3ntcor3/rulewarden/internal/owners"
	"github.com/sil3ntcor3/rulewarden/internal/store"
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
	Security      auth.Security
	SecurityErrs  []auth.FieldError
}

func (s *Server) settingsView(w http.ResponseWriter, r *http.Request) {
	s.renderSettings(w, r, http.StatusOK, nil, nil)
}

// renderSettings renders the Settings page. sec and errs carry rejected Security form
// values back to the card; with sec nil the card shows the policy in force.
func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, status int, sec *auth.Security, errs []auth.FieldError) {
	sc := sess(r)
	p := settingsPage{StepUp: s.stepUpFor(sc, "/admin/settings"), DriftInterval: s.driftIntervalSeconds(r.Context()),
		Security: s.Auth.Security(r.Context()), SecurityErrs: errs}
	if sec != nil {
		p.Security = *sec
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
		s.renderSettings(w, r, http.StatusUnprocessableEntity, &sec, errs)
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

func (s *Server) protectionSet(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	owner := strings.TrimSpace(r.PostFormValue("owner"))
	unlock := r.PostFormValue("unlock") == "1"
	if owner == "" || len(owner) > 64 || !chainNameRE.MatchString(owner) {
		redirectFlash(w, r, "/admin/settings", "Unknown owner.")
		return
	}
	if unlock && !s.steppedUp(w, r, "/admin/settings") {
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
		redirectFlash(w, r, "/admin/settings", owner+"'s rules are unlocked. Edits are runtime only: "+owner+" may overwrite them and they are not restored at boot.")
		return
	}
	s.audit(r, audit.ProtectionLocked, owner, nil)
	redirectFlash(w, r, "/admin/settings", owner+"'s rules are locked again.")
}

// ---- audit ----

func auditFilter(category string, limit int) audit.Filter {
	return audit.Filter{Types: audit.CategoryTypes(category), Limit: limit, Newest: true}
}

type auditPage struct {
	Page     audit.Page
	Category string
	Text     string
	Offset   int
	Verified bool
	BrokenAt int64
}

func (s *Server) auditFilterFrom(r *http.Request) audit.Filter {
	q := r.URL.Query()
	f := audit.Filter{Text: strings.TrimSpace(q.Get("q")), Newest: true, Limit: 100, Offset: formInt(r, "offset", 0)}
	if c := q.Get("category"); c != "" {
		f.Types = audit.CategoryTypes(c)
	}
	if t, err := time.Parse("2006-01-02", q.Get("since")); err == nil {
		f.Since = t
	}
	return f
}

func (s *Server) auditList(w http.ResponseWriter, r *http.Request) {
	f := s.auditFilterFrom(r)
	page, err := s.Audit.List(r.Context(), f)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p := auditPage{Page: page, Category: r.URL.Query().Get("category"), Text: f.Text, Offset: f.Offset}
	if r.URL.Query().Get("verify") == "1" {
		ok, broken, err := s.Audit.Verify(r.Context())
		if err != nil {
			s.internal(w, r, err)
			return
		}
		p.Verified, p.BrokenAt = ok, broken
		if !ok {
			s.Log.Error("audit chain verification failed", "broken_at", broken)
		}
	}
	s.render(w, r, http.StatusOK, "audit", "Audit log", p)
}

func (s *Server) auditExport(w http.ResponseWriter, r *http.Request) {
	f := s.auditFilterFrom(r)
	f.Limit, f.Offset, f.Newest = 0, 0, false
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="rulewarden-audit-`+time.Now().UTC().Format("20060102-150405")+`.ndjson"`)
	if err := s.Audit.Export(r.Context(), w, f); err != nil {
		s.Log.Error("audit export", "err", err)
	}
	s.audit(r, audit.SettingsChanged, "audit", map[string]any{"action": "export"})
}

// ---- coexistence ----

type coexPage struct {
	Tools        []string
	Unlocked     map[string]bool
	Native       []owners.NativeTable
	Bridges      []lockout.Bridge
	Ports        []lockout.PublishedPort
	ForeignEdits bool
	Backend      string
	Version      string
	ReadOnly     string
}

func (s *Server) coexistence(w http.ResponseWriter, r *http.Request) {
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return
	}
	s.render(w, r, http.StatusOK, "coexistence", "Coexistence", coexPage{
		Tools: ls.Tools, Unlocked: ls.Unlocked, Native: ls.Snapshot.NativeTables,
		Bridges: lockout.Bridges(ls.RS), Ports: lockout.PublishedPorts(ls.RS),
		ForeignEdits: ls.Status.ForeignEdits, Backend: ls.Status.Backend, Version: ls.Status.IptablesVersion,
		ReadOnly: ls.Status.ReadOnlyReason,
	})
}
