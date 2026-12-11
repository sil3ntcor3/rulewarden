package auth

import (
	"errors"
	"fmt"
	"time"
)

// Errors returned by the auth package. Compare with errors.Is.
var (
	// ErrInvalidCredentials is the single, generic login failure. It never reveals whether
	// the username exists, the password was wrong, or the account is disabled.
	ErrInvalidCredentials = errors.New("auth: invalid username or password")
	// ErrTooManyAttempts means the client IP is rate-limited or the account is locked. The
	// concrete error is a *ThrottledError.
	ErrTooManyAttempts = errors.New("auth: too many attempts")
	// ErrInvalidCode means a TOTP or recovery code did not verify.
	ErrInvalidCode = errors.New("auth: invalid code")
	// ErrCodeReplayed means a TOTP code for an already used time-step was presented again.
	ErrCodeReplayed = errors.New("auth: code already used")
	// ErrSessionInvalid means the session token is unknown, expired or belongs to a
	// disabled user. The caller should clear the cookie and redirect to login.
	ErrSessionInvalid = errors.New("auth: session invalid or expired")
	// ErrMFANotEnabled means the operation needs an enrolled TOTP secret.
	ErrMFANotEnabled = errors.New("auth: two-factor authentication is not enabled")
	// ErrNoPendingEnrollment means ConfirmTOTPEnrollment was called without BeginTOTPEnrollment.
	ErrNoPendingEnrollment = errors.New("auth: no pending two-factor enrolment")
	// ErrTwoFactorRequired means 2FA cannot be disabled because an admin requires it.
	ErrTwoFactorRequired = errors.New("auth: two-factor authentication is required for this account")
	// ErrSetupNotAvailable means first-run setup is over or the setup token is wrong,
	// expired or already used.
	ErrSetupNotAvailable = errors.New("auth: setup not available")
	// ErrReauthRequired means the action needs a recent step-up re-authentication.
	ErrReauthRequired = errors.New("auth: please re-enter your password")
	// ErrBusy means the context ended before a hash was done: while waiting for a hashing
	// slot or during the work.
	ErrBusy = errors.New("auth: hashing capacity exhausted")
)

// Password policy violations, wrapped in a *PolicyError.
var (
	ErrPasswordTooShort = errors.New("password is too short")
	ErrPasswordTooLong  = errors.New("password is too long")
	ErrPasswordCommon   = errors.New("password is too common")
	ErrPasswordIsName   = errors.New("password must not be the username")
)

// PolicyError explains why a password was rejected.
type PolicyError struct {
	Reason error // one of the ErrPassword* values
	Min    int
	Max    int
}

func (e *PolicyError) Error() string {
	switch e.Reason {
	case ErrPasswordTooShort:
		return fmt.Sprintf("auth: password must be at least %d characters", e.Min)
	case ErrPasswordTooLong:
		return fmt.Sprintf("auth: password must be at most %d characters", e.Max)
	}
	return "auth: " + e.Reason.Error()
}

// Unwrap returns the reason so errors.Is(err, ErrPasswordCommon) works.
func (e *PolicyError) Unwrap() error { return e.Reason }

// ThrottledError is returned (wrapping ErrTooManyAttempts) when a login attempt is refused
// before checking the password.
type ThrottledError struct {
	// RetryAfter is how long the client should wait. For account lockouts it is the
	// remaining lock time; for IP rate limits the time until a token is available.
	RetryAfter time.Duration
	// Account is true for an account lockout, false for the per-IP limit. Lockouts of
	// unknown usernames are simulated, so this does not reveal whether a user exists.
	Account bool
	// Report is true when this refusal should be audited: the first refusal, then at most
	// one per refill period (burst/rate). The per-IP limit counts per client; account
	// lockouts at sign-in (Login and the second-factor step) share one count for the
	// process. Refused counts the refusals since the last report, this one included; it
	// is zero when Report is false. Other callers leave both unset.
	Report  bool
	Refused int
}

func (e *ThrottledError) Error() string {
	return fmt.Sprintf("auth: too many attempts, retry in %s", e.RetryAfter.Round(time.Second))
}

// Unwrap returns ErrTooManyAttempts.
func (e *ThrottledError) Unwrap() error { return ErrTooManyAttempts }

// Reasons a sign-in attempt is refused before any password or code check (RefusalOf).
const (
	RefusedIPLimit = "ip_limit" // the client's per-IP bucket is empty
	RefusedLocked  = "locked"   // the account (or a simulated one) is locked
	RefusedBusy    = "busy"     // the request ended before its check was done
)

// BusyError is returned by the sign-in steps (Login, CompleteTOTP, CompleteRecoveryCode) when
// the request ended before its check was done: while waiting for a hashing slot, during the
// hash, or in a store call. It wraps an ErrBusy error. Report and Refused work
// as in ThrottledError, with one count for the whole process.
type BusyError struct {
	Report  bool
	Refused int
	Err     error
}

func (e *BusyError) Error() string { return e.Err.Error() }

// Unwrap returns the underlying error, which wraps ErrBusy.
func (e *BusyError) Unwrap() error { return e.Err }

// Refusal says how to audit a refused sign-in attempt.
type Refusal struct {
	Reason  string // RefusedIPLimit, RefusedLocked or RefusedBusy
	Report  bool   // audit it now (one event per reason and window)
	Refused int    // refusals since the last report, this one included (when Report is set)
}

// RefusalOf reports whether err is a sign-in attempt refused before any password or code
// check, and how to audit it.
func RefusalOf(err error) (Refusal, bool) {
	var te *ThrottledError
	if errors.As(err, &te) {
		r := Refusal{Reason: RefusedIPLimit, Report: te.Report, Refused: te.Refused}
		if te.Account {
			r.Reason = RefusedLocked
		}
		return r, true
	}
	var be *BusyError
	if errors.As(err, &be) {
		return Refusal{Reason: RefusedBusy, Report: be.Report, Refused: be.Refused}, true
	}
	return Refusal{}, false
}
