package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/auth"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

type authForm struct {
	Error       string
	Username    string
	Fingerprint string
	SetupToken  bool
}

func (s *Server) setupRequired(r *http.Request) bool {
	need, err := s.Auth.SetupRequired(r.Context())
	if err != nil {
		s.Log.Error("setup check failed", "err", err)
		return false
	}
	return need
}

func (s *Server) setupForm(w http.ResponseWriter, r *http.Request) {
	if !s.setupRequired(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "setup", "First-run setup", authForm{Fingerprint: s.SelfSignedFingerprint})
}

func (s *Server) setupSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.setupRequired(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	user := strings.TrimSpace(r.PostFormValue("username"))
	pw, pw2 := r.PostFormValue("password"), r.PostFormValue("password2")
	f := authForm{Username: auth.BoundUsername(user), Fingerprint: s.SelfSignedFingerprint}
	if pw != pw2 {
		f.Error = "The passwords do not match."
		s.render(w, r, http.StatusUnprocessableEntity, "setup", "First-run setup", f)
		return
	}
	u, is, err := s.Auth.CompleteSetup(r.Context(), auth.SetupRequest{
		Token: strings.TrimSpace(r.PostFormValue("token")), Username: user, Password: pw,
		IP: clientIP(r).String(), UserAgent: r.UserAgent(),
	})
	if err != nil {
		var pe *auth.PolicyError
		switch {
		case errors.As(err, &pe):
			f.Error = pe.Error()
		case errors.Is(err, store.ErrInvalid):
			f.Error = "Usernames are 1–64 characters."
		case errors.Is(err, auth.ErrSetupNotAvailable):
			f.Error = "The setup token is wrong, expired or already used. Check the container log (docker compose logs web) for the current token."
		default:
			s.internal(w, r, err)
			return
		}
		s.render(w, r, http.StatusUnprocessableEntity, "setup", "First-run setup", f)
		return
	}
	http.SetCookie(w, auth.SessionCookie(is.Token))
	s.auditEvent(r.Context(), audit.Event{ActorID: u.ID, ActorName: u.Username, ActorIP: clientIP(r).String(),
		Session: auth.SessionRef(is.Session.IDHash), Type: audit.SetupCompleted, Target: u.Username})
	redirectFlash(w, r, "/", "Welcome. Your admin account is ready. Consider enabling two-factor authentication under Account.")
}

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	if s.setupRequired(r) {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if sc := sess(r); sc != nil && sc.State == auth.StateAuthenticated {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "login", "Sign in", authForm{})
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	typed := strings.TrimSpace(r.PostFormValue("username"))
	// user is what the audit event and the page show: at most MaxUsernameLength characters.
	user := auth.BoundUsername(typed)
	res, err := s.Auth.Login(r.Context(), auth.LoginRequest{
		Username: typed, Password: r.PostFormValue("password"), IP: clientIP(r).String(),
		UserAgent: r.UserAgent(), PreviousToken: auth.SessionTokenFromRequest(r),
	})
	if err != nil {
		if ref, refused := auth.RefusalOf(err); refused {
			s.auditRefusal(r, ref)
		} else {
			// The attempt finished a password check (one hash through the limiter) and was
			// counted: one row each, written even if the client has gone since.
			actx := context.WithoutCancel(r.Context())
			ev := audit.Event{ActorID: res.User.ID, ActorName: user, ActorIP: clientIP(r).String(), Type: audit.AuthLoginFailed, Target: user}
			s.auditEvent(actx, ev)
			if res.LockedNow {
				ev.Type, ev.Details = audit.AuthLocked, map[string]any{"until": res.LockedUntil}
				s.auditEvent(actx, ev)
			}
		}
		msg := "Wrong username or password."
		if errors.Is(err, auth.ErrTooManyAttempts) {
			msg = "Too many attempts. Wait a few minutes and try again."
		} else if errors.Is(err, auth.ErrBusy) {
			msg = "The server is busy. Try again in a moment."
		} else if !errors.Is(err, auth.ErrInvalidCredentials) {
			s.internal(w, r, err)
			return
		}
		s.render(w, r, http.StatusUnauthorized, "login", "Sign in", authForm{Error: msg, Username: user})
		return
	}
	http.SetCookie(w, auth.SessionCookie(res.Session.Token))
	if res.Next == auth.StateAuthenticated {
		s.auditEvent(r.Context(), audit.Event{ActorID: res.User.ID, ActorName: res.User.Username, ActorIP: clientIP(r).String(),
			Session: auth.SessionRef(res.Session.Session.IDHash), Type: audit.AuthLogin, Target: res.User.Username})
	}
	switch res.Next {
	case auth.StateNeedsTOTP:
		http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
	case auth.StateNeedsEnrollment:
		http.Redirect(w, r, "/account/2fa/enroll", http.StatusSeeOther)
	default:
		if res.User.MustChangePassword {
			http.Redirect(w, r, "/account/password", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}
}

// auditRefusal records sign-in attempts refused before any password or code check
// (auth.RefusalOf): one auth.login_throttled event per reason and window with the count,
// never one row per request. Only the per-IP count belongs to one client address.
func (s *Server) auditRefusal(r *http.Request, ref auth.Refusal) {
	if !ref.Report {
		return // counted; the next report carries it
	}
	ev := audit.Event{Type: audit.AuthLoginThrottled, Details: map[string]any{"reason": ref.Reason, "refused": ref.Refused}}
	if ref.Reason == auth.RefusedIPLimit {
		ev.ActorIP = clientIP(r).String()
	}
	// A busy refusal arrives after the request context ended; the report is still written.
	s.auditEvent(context.WithoutCancel(r.Context()), ev)
}

func (s *Server) mfaForm(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	if sc == nil || sc.State != auth.StateNeedsTOTP {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "mfa", "Two-factor authentication", authForm{})
}

func (s *Server) mfaSubmit(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	if sc == nil || sc.State != auth.StateNeedsTOTP {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	code := strings.TrimSpace(r.PostFormValue("code"))
	var res auth.MFAResult
	var err error
	if r.PostFormValue("kind") == "recovery" {
		res, err = s.Auth.CompleteRecoveryCode(r.Context(), sc.Token, code)
	} else {
		res, err = s.Auth.CompleteTOTP(r.Context(), sc.Token, code)
	}
	base := audit.Event{ActorID: sc.User.ID, ActorName: sc.User.Username, ActorIP: clientIP(r).String(), Target: sc.User.Username}
	if err != nil {
		if ref, refused := auth.RefusalOf(err); refused {
			s.auditRefusal(r, ref)
		} else {
			// A finished code check was counted towards the lockout: record it even if the
			// client has gone since.
			actx := context.WithoutCancel(r.Context())
			ev := base
			ev.Type, ev.Details = audit.AuthLoginFailed, map[string]any{"stage": "2fa"}
			s.auditEvent(actx, ev)
			if res.LockedNow {
				ev.Type, ev.Details = audit.AuthLocked, map[string]any{"until": res.LockedUntil}
				s.auditEvent(actx, ev)
			}
		}
		if errors.Is(err, auth.ErrSessionInvalid) {
			http.SetCookie(w, auth.ClearSessionCookie())
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		msg := "That code is not valid."
		if errors.Is(err, auth.ErrTooManyAttempts) {
			msg = "Too many attempts. Wait a few minutes and try again."
		} else if errors.Is(err, auth.ErrBusy) {
			msg = "The server is busy. Try again in a moment."
		}
		s.render(w, r, http.StatusUnauthorized, "mfa", "Two-factor authentication", authForm{Error: msg})
		return
	}
	http.SetCookie(w, auth.SessionCookie(res.Session.Token))
	ev := base
	ev.Session, ev.Type = auth.SessionRef(res.Session.Session.IDHash), audit.AuthLogin
	s.auditEvent(r.Context(), ev)
	if res.UsedRecoveryCode {
		ev.Type, ev.Details = audit.TwoFARecoveryUsed, map[string]any{"codes_left": res.RecoveryCodesLeft}
		s.auditEvent(r.Context(), ev)
		redirectFlash(w, r, "/account", "You signed in with a recovery code. Codes left: "+strconv.Itoa(res.RecoveryCodesLeft)+".")
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

type enrollView struct {
	Error         string
	Secret        string
	QRPNG         []byte
	RecoveryCodes []string
	Forced        bool
	NeedReauth    bool // the step-up window passed: confirm the password first
	HasTOTP       bool
}

// enrollStart begins an enrolment, or asks for the password again when the session's
// step-up is too old. It reports whether it wrote a response.
func (s *Server) enrollStart(w http.ResponseWriter, r *http.Request, sc *sessionCtx, status int, msg string) {
	forced := sc.State == auth.StateNeedsEnrollment
	en, err := s.Auth.BeginTOTPEnrollment(r.Context(), sc.Token)
	if errors.Is(err, auth.ErrReauthRequired) {
		s.render(w, r, http.StatusOK, "enroll", "Set up two-factor authentication",
			enrollView{NeedReauth: true, Forced: forced, HasTOTP: sc.User.TOTPEnabled, Error: msg})
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, status, "enroll", "Set up two-factor authentication",
		enrollView{Error: msg, Secret: en.Secret, QRPNG: en.QRPNG, Forced: forced})
}

func (s *Server) enrollForm(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	if sc == nil || (sc.State != auth.StateAuthenticated && sc.State != auth.StateNeedsEnrollment) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.enrollStart(w, r, sc, http.StatusOK, "")
}

func (s *Server) enrollSubmit(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	if sc == nil || (sc.State != auth.StateAuthenticated && sc.State != auth.StateNeedsEnrollment) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	res, err := s.Auth.ConfirmTOTPEnrollment(r.Context(), sc.Token, strings.TrimSpace(r.PostFormValue("code")))
	if err != nil {
		if errors.Is(err, auth.ErrInvalidCode) || errors.Is(err, auth.ErrNoPendingEnrollment) || errors.Is(err, auth.ErrCodeReplayed) {
			s.enrollStart(w, r, sc, http.StatusUnprocessableEntity, "That code is not valid. A new secret was generated; scan it again.")
			return
		}
		if errors.Is(err, auth.ErrReauthRequired) {
			s.enrollStart(w, r, sc, http.StatusOK, "")
			return
		}
		s.internal(w, r, err)
		return
	}
	http.SetCookie(w, auth.SessionCookie(res.Session.Token))
	s.audit(r, audit.TwoFAEnabled, sc.User.Username, nil)
	s.render(w, r, http.StatusOK, "enroll", "Two-factor authentication enabled", enrollView{RecoveryCodes: res.RecoveryCodes})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if sc := sess(r); sc != nil {
		s.audit(r, audit.AuthLogout, sc.User.Username, nil)
		if err := s.Auth.Logout(r.Context(), sc.Token); err != nil {
			s.Log.Warn("logout failed", "err", err)
		}
	}
	http.SetCookie(w, auth.ClearSessionCookie())
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---- account ----

type accountView struct {
	Sessions int
	Error    string
	Codes    []string
	Reauth   bool
}

func (s *Server) accountView(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	list, err := s.Store.ListUserSessions(r.Context(), sc.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "account", "Account", accountView{Sessions: len(list)})
}

func (s *Server) passwordForm(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	if sc == nil || sc.State != auth.StateAuthenticated {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "password", "Change password", authForm{})
}

func (s *Server) passwordSubmit(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	if sc == nil || sc.State != auth.StateAuthenticated {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	np := r.PostFormValue("new")
	if np != r.PostFormValue("new2") {
		s.render(w, r, http.StatusUnprocessableEntity, "password", "Change password", authForm{Error: "The new passwords do not match."})
		return
	}
	if err := s.Auth.ChangePassword(r.Context(), sc.Token, r.PostFormValue("current"), np); err != nil {
		var pe *auth.PolicyError
		msg := "The current password is wrong."
		switch {
		case errors.As(err, &pe):
			msg = pe.Error()
		case errors.Is(err, auth.ErrTooManyAttempts):
			msg = "Too many attempts. Wait a few minutes and try again."
		case !errors.Is(err, auth.ErrInvalidCredentials):
			s.internal(w, r, err)
			return
		}
		s.render(w, r, http.StatusUnprocessableEntity, "password", "Change password", authForm{Error: msg})
		return
	}
	s.audit(r, audit.UserUpdated, sc.User.Username, map[string]any{"change": "password"})
	redirectFlash(w, r, "/account", "Password changed. Other sessions were signed out.")
}

func (s *Server) twoFADisable(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	if res, err := s.Auth.Reauthenticate(r.Context(), sc.Token, r.PostFormValue("password"), r.PostFormValue("code")); err != nil {
		s.auditReauthLock(r, sc.User.Username, res)
		redirectFlash(w, r, "/account", "Re-authentication failed; two-factor authentication is still enabled.")
		return
	}
	if err := s.Auth.DisableTOTP(r.Context(), sc.User.ID); err != nil {
		if errors.Is(err, auth.ErrTwoFactorRequired) {
			redirectFlash(w, r, "/account", "An admin requires two-factor authentication for your account.")
			return
		}
		s.internal(w, r, err)
		return
	}
	s.audit(r, audit.TwoFADisabled, sc.User.Username, nil)
	redirectFlash(w, r, "/account", "Two-factor authentication disabled.")
}

func (s *Server) recoveryRegenerate(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	if res, err := s.Auth.Reauthenticate(r.Context(), sc.Token, r.PostFormValue("password"), r.PostFormValue("code")); err != nil {
		s.auditReauthLock(r, sc.User.Username, res)
		redirectFlash(w, r, "/account", "Re-authentication failed.")
		return
	}
	codes, err := s.Auth.RegenerateRecoveryCodes(r.Context(), sc.User.ID)
	if err != nil {
		if errors.Is(err, auth.ErrMFANotEnabled) {
			redirectFlash(w, r, "/account", "Enable two-factor authentication first.")
			return
		}
		s.internal(w, r, err)
		return
	}
	s.audit(r, audit.UserUpdated, sc.User.Username, map[string]any{"change": "recovery codes regenerated"})
	s.render(w, r, http.StatusOK, "account", "Account", accountView{Codes: codes})
}

func (s *Server) sessionsRevoke(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	n, err := s.Auth.LogoutOthers(r.Context(), sc.User.ID, sc.Token)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, audit.AuthLogout, sc.User.Username, map[string]any{"other_sessions": n})
	redirectFlash(w, r, "/account", "Signed out "+strconv.FormatInt(int64(n), 10)+" other session(s).")
}

// auditReauthFailure records a failed step-up and, when it locked the account, the lock.
func (s *Server) auditReauthFailure(r *http.Request, username string, res auth.ReauthResult) {
	s.audit(r, audit.AuthLoginFailed, username, map[string]any{"step": "reauth"})
	s.auditReauthLock(r, username, res)
}

// auditReauthLock records auth.locked when a failed step-up locked the account.
func (s *Server) auditReauthLock(r *http.Request, username string, res auth.ReauthResult) {
	if res.LockedNow {
		s.audit(r, audit.AuthLocked, username, map[string]any{"until": res.LockedUntil})
	}
}

// reauth is the admin step-up used before protected admin changes.
func (s *Server) reauth(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	next := r.PostFormValue("next")
	if (!strings.HasPrefix(next, "/admin/") || strings.HasPrefix(next, "//")) && next != "/coexistence" {
		next = "/admin/settings"
	}
	if res, err := s.Auth.Reauthenticate(r.Context(), sc.Token, r.PostFormValue("password"), r.PostFormValue("code")); err != nil {
		s.auditReauthFailure(r, sc.User.Username, res)
		redirectFlash(w, r, next, "Re-authentication failed.")
		return
	}
	msg := "Confirmed."
	if se, _, err := s.Auth.ValidateSession(r.Context(), sc.Token); err == nil {
		msg = "Confirmed. You can make protected changes until " + hhmm(se.ReauthAt.Add(auth.StepUpWindow)) + "."
	}
	redirectFlash(w, r, next, msg)
}

// accountReauth refreshes the step-up before 2FA enrolment. It also serves sessions that
// must enrol before they can do anything else.
func (s *Server) accountReauth(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	if sc == nil || (sc.State != auth.StateAuthenticated && sc.State != auth.StateNeedsEnrollment) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if res, err := s.Auth.Reauthenticate(r.Context(), sc.Token, r.PostFormValue("password"), r.PostFormValue("code")); err != nil {
		s.auditReauthFailure(r, sc.User.Username, res)
		s.render(w, r, http.StatusUnprocessableEntity, "enroll", "Set up two-factor authentication",
			enrollView{NeedReauth: true, Forced: sc.State == auth.StateNeedsEnrollment, HasTOTP: sc.User.TOTPEnabled, Error: "Re-authentication failed."})
		return
	}
	http.Redirect(w, r, "/account/2fa/enroll", http.StatusSeeOther)
}
