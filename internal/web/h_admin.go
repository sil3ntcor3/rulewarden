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

type usersPage struct {
	Users   []store.User
	TempPW  string
	TempFor string
	Error   string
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
	s.render(w, r, status, "users", "Users", p)
}

func (s *Server) userCreate(w http.ResponseWriter, r *http.Request) {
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
	SteppedUp     bool
	Backend       string
	DriftInterval int
}

func (s *Server) settingsView(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	p := settingsPage{SteppedUp: s.Auth.RecentlyReauthenticated(sc.Session, stepUpWindow), DriftInterval: s.driftIntervalSeconds(r.Context())}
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
	s.render(w, r, http.StatusOK, "settings", "Settings", p)
}

func (s *Server) protectionSet(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	owner := strings.TrimSpace(r.PostFormValue("owner"))
	unlock := r.PostFormValue("unlock") == "1"
	if owner == "" || len(owner) > 64 || !chainNameRE.MatchString(owner) {
		redirectFlash(w, r, "/admin/settings", "Unknown owner.")
		return
	}
	if unlock && !s.Auth.RecentlyReauthenticated(sc.Session, stepUpWindow) {
		redirectFlash(w, r, "/admin/settings", "Confirm your password (and code) first: unlocking another tool's rules needs a fresh sign-in.")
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
