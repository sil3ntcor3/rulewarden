package auth

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// maxPasswordInput bounds the password bytes we are willing to hash at login. Longer input
// cannot be a valid password (MaxPasswordLength code points is at most 1024 bytes).
const maxPasswordInput = 4 * MaxPasswordLength

// MaxUsernameLength is the longest username, in characters (store.MaxUsernameLength).
const MaxUsernameLength = store.MaxUsernameLength

// BoundUsername returns s cut to MaxUsernameLength characters, for audit events and pages that
// show a name someone typed.
func BoundUsername(s string) string {
	n := 0
	for i := range s {
		if n == MaxUsernameLength {
			return s[:i]
		}
		n++
	}
	return s
}

// LoginRequest is a username/password login attempt.
type LoginRequest struct {
	Username  string
	Password  string
	IP        string // client IP (already resolved through trusted proxies)
	UserAgent string
	// PreviousToken is the session cookie presented with the login request, if any. It is
	// deleted on success so a pre-login session ID can never survive a login (fixation).
	PreviousToken string
}

// LoginResult describes a login attempt. It is filled in on failure too, so the caller
// can audit auth.login_failed and auth.locked.
type LoginResult struct {
	// User is the account that was tried; zero (ID 0) if the username does not exist.
	User store.User
	// Session is the new session on success.
	Session IssuedSession
	// Next is what the new session has to do before it is fully authenticated.
	Next AuthState
	// LockedNow is true if this failure locked the account.
	LockedNow   bool
	LockedUntil time.Time
}

// Login authenticates a username and password.
//
// Order of checks (threat model S1, D2, D3):
//  1. per-IP token bucket, before any hashing;
//  2. account lockout (simulated for unknown usernames);
//  3. Argon2id verification under the hashing concurrency limit, against a dummy hash
//     when the user does not exist, so timing does not reveal existence.
//
// Failures return ErrInvalidCredentials, a *ThrottledError (ErrTooManyAttempts) or a
// *BusyError (ErrBusy) and never say which part was wrong; RefusalOf tells the refusals
// that did no password check from the rest. On success a new session is issued; if the
// user has TOTP enabled, the failure counter is only reset once the second factor succeeds.
func (s *Service) Login(ctx context.Context, req LoginRequest) (LoginResult, error) {
	res, err := s.login(ctx, req)
	return res, s.ended(ctx, err)
}

func (s *Service) login(ctx context.Context, req LoginRequest) (LoginResult, error) {
	var res LoginResult
	if d := s.ipLimit.take(req.IP); !d.ok {
		return res, &ThrottledError{RetryAfter: d.retry, Report: d.report, Refused: d.refused}
	}
	// No account has a longer name: fail before the name reaches a lookup or a lockout key,
	// after the same dummy-hash check as an unknown name, so every failure audited one row
	// each has done one hash through the limiter.
	if utf8.RuneCountInString(req.Username) > MaxUsernameLength {
		if _, err := s.passwords.Verify(ctx, s.dummyHash, ""); err != nil {
			return res, s.hashErr(err)
		}
		return res, ErrInvalidCredentials
	}
	now := s.now()

	u, err := s.st.GetUserByUsername(ctx, req.Username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return res, err
	}
	known := err == nil
	if known {
		res.User = u
	}

	// Lockout check, without hashing. Refusals are counted, not reported one by one.
	if known && u.LockedAt(now) {
		return res, s.lockedRefusal(u.LockedUntil.Sub(now))
	}
	if !known {
		if until := s.phantoms.lockedUntil(req.Username, now); !until.IsZero() {
			return res, s.lockedRefusal(until.Sub(now))
		}
	}

	// Password check. Unknown users and over-long input are verified against the dummy hash.
	hash, password := s.dummyHash, req.Password
	if known {
		hash = u.PasswordHash
	}
	if len(password) > maxPasswordInput {
		hash, password = s.dummyHash, ""
	}
	match, err := s.passwords.Verify(ctx, hash, password)
	if errors.Is(err, errMalformedHash) {
		// Corrupt stored hash: still spend the same time before failing.
		_, err = s.passwords.Verify(ctx, s.dummyHash, password)
		match = false
	}
	if err != nil {
		return res, s.hashErr(err)
	}
	if !known || !match || u.Disabled || len(req.Password) > maxPasswordInput {
		return res, s.loginFailed(ctx, &res, req.Username, now)
	}

	// Success.
	if s.passwords.NeedsRehash(u.PasswordHash) {
		// Best effort: a failure here must not block a correct login.
		if h, err := s.passwords.Hash(ctx, req.Password); err == nil {
			_ = s.st.SetPasswordHash(ctx, u.ID, h, u.MustChangePassword)
		}
	}
	if req.PreviousToken != "" {
		if err := s.Logout(ctx, req.PreviousToken); err != nil {
			return res, err
		}
	}
	if !u.TOTPEnabled {
		if err := s.st.RecordLoginSuccess(ctx, u.ID); err != nil {
			return res, err
		}
	}
	res.Session, err = s.issueSession(ctx, u.ID, false, req.IP, req.UserAgent)
	if err != nil {
		return res, err
	}
	res.Next = s.SessionState(ctx, res.Session.Session, u)
	return res, nil
}

// loginFailed counts a failure against the real or phantom account and returns the
// generic error.
func (s *Service) loginFailed(ctx context.Context, res *LoginResult, username string, now time.Time) error {
	// The check has finished: count it, under the policy in force, even if the request has
	// ended since, so a real and an unknown name lock the same way.
	wctx := context.WithoutCancel(ctx)
	policy := s.limits(wctx).lockout
	var f store.LoginFailure
	if res.User.ID == 0 {
		f = s.phantoms.fail(username, now, policy)
	} else {
		var err error
		if f, err = s.st.RecordLoginFailure(wctx, res.User.ID, policy); err != nil {
			return err
		}
	}
	res.LockedNow, res.LockedUntil = f.Locked, f.LockedUntil
	return ErrInvalidCredentials
}

// recordFactorFailure counts a failed second factor or step-up check like a failed login.
// The check has finished, so it is counted even if the request has ended since.
func (s *Service) recordFactorFailure(ctx context.Context, userID int64) (store.LoginFailure, error) {
	ctx = context.WithoutCancel(ctx)
	return s.st.RecordLoginFailure(ctx, userID, s.limits(ctx).lockout)
}

// ended turns an error caused by the request ending into a counted busy refusal, so a
// sign-in step answers the same way for a known and an unknown name whichever store call
// noticed first. Refusals, and failures a finished check has decided (and counted), are
// kept.
func (s *Service) ended(ctx context.Context, err error) error {
	if err == nil || ctx.Err() == nil {
		return err
	}
	if _, refused := RefusalOf(err); refused ||
		errors.Is(err, ErrInvalidCredentials) || errors.Is(err, ErrInvalidCode) || errors.Is(err, ErrCodeReplayed) {
		return err
	}
	if !errors.Is(err, ErrBusy) {
		err = fmt.Errorf("%w: %v", ErrBusy, ctx.Err())
	}
	return s.hashErr(err)
}
