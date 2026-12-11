package auth

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// StepUpWindow is how recent a re-authentication must be for sensitive actions
// (threat model E4).
const StepUpWindow = 10 * time.Minute

// totpAD is the associated data binding a sealed TOTP secret to its user.
func totpAD(userID int64) []byte {
	return []byte(strconv.FormatInt(userID, 10))
}

// MFAResult is the outcome of a second-factor check during login. On failure User and the
// lock fields are filled in for auditing (2fa failures count towards the account lockout).
type MFAResult struct {
	User              store.User
	Session           IssuedSession // rotated session with MFA passed (success only)
	LockedNow         bool
	LockedUntil       time.Time
	RecoveryCodesLeft int  // after a recovery code was used
	UsedRecoveryCode  bool // audit 2fa.recovery_used
}

// checkTOTP verifies code against the user's active secret and consumes its time-step.
func (s *Service) checkTOTP(ctx context.Context, u store.User, code string) error {
	if !u.TOTPEnabled || len(u.TOTPSecretEnc) == 0 {
		return ErrMFANotEnabled
	}
	secret, err := s.box.Open(u.TOTPSecretEnc, totpAD(u.ID))
	if err != nil {
		return err
	}
	step, ok := matchTOTP(string(secret), code, s.now())
	if !ok {
		return ErrInvalidCode
	}
	fresh, err := s.st.AdvanceTOTPStep(ctx, u.ID, step)
	if err != nil {
		return err
	}
	if !fresh {
		return ErrCodeReplayed
	}
	return nil
}

// checkRecoveryCode verifies and consumes one of the user's recovery codes. Every unused
// code hash is checked, so the work done does not depend on which one matches.
func (s *Service) checkRecoveryCode(ctx context.Context, u store.User, input string) (left int, err error) {
	code, ok := NormalizeRecoveryCode(input)
	codes, err := s.st.UnusedRecoveryCodes(ctx, u.ID)
	if err != nil {
		return 0, err
	}
	var matchID int64
	for _, rc := range codes {
		match, err := s.recovery.Verify(ctx, rc.CodeHash, code)
		if err != nil {
			return 0, err
		}
		if match && ok && matchID == 0 {
			matchID = rc.ID
		}
	}
	if matchID == 0 {
		return 0, ErrInvalidCode
	}
	used, err := s.st.UseRecoveryCode(ctx, matchID)
	if err != nil {
		return 0, err
	}
	if !used {
		return 0, ErrInvalidCode // lost a race with a concurrent redemption
	}
	return len(codes) - 1, nil
}

// pendingMFA loads the session behind token and checks it is waiting for its second
// factor and not locked.
func (s *Service) pendingMFA(ctx context.Context, token string) (store.Session, store.User, error) {
	se, u, err := s.ValidateSession(ctx, token)
	if err != nil {
		return se, u, err
	}
	if !u.TOTPEnabled {
		return se, u, ErrMFANotEnabled
	}
	if now := s.now(); u.LockedAt(now) {
		return se, u, s.lockedRefusal(u.LockedUntil.Sub(now))
	}
	return se, u, nil
}

// finishMFA records the failure or completes the login, rotating the session.
func (s *Service) finishMFA(ctx context.Context, se store.Session, res *MFAResult, checkErr error) error {
	if checkErr != nil {
		if !errors.Is(checkErr, ErrInvalidCode) && !errors.Is(checkErr, ErrCodeReplayed) {
			return checkErr
		}
		f, err := s.recordFactorFailure(ctx, res.User.ID)
		if err != nil {
			return err
		}
		res.LockedNow, res.LockedUntil = f.Locked, f.LockedUntil
		if f.Locked {
			if err := s.st.DeleteSession(context.WithoutCancel(ctx), se.IDHash); err != nil {
				return err
			}
		}
		return checkErr
	}
	if err := s.st.RecordLoginSuccess(ctx, res.User.ID); err != nil {
		return err
	}
	var err error
	res.Session, err = s.rotateSession(ctx, se, true, true)
	return err
}

// CompleteTOTP is the second login step: it checks a TOTP code for the session behind
// token and, on success, rotates the session and marks it MFA-passed. Failed codes and
// replays count towards the account lockout.
func (s *Service) CompleteTOTP(ctx context.Context, token, code string) (MFAResult, error) {
	res, err := s.completeTOTP(ctx, token, code)
	return res, s.ended(ctx, err)
}

func (s *Service) completeTOTP(ctx context.Context, token, code string) (MFAResult, error) {
	se, u, err := s.pendingMFA(ctx, token)
	res := MFAResult{User: u}
	if err != nil {
		return res, err
	}
	return res, s.finishMFA(ctx, se, &res, s.checkTOTP(ctx, u, code))
}

// CompleteRecoveryCode is the alternative second login step using a single-use recovery
// code. The caller should audit 2fa.recovery_used and show RecoveryCodesLeft.
func (s *Service) CompleteRecoveryCode(ctx context.Context, token, code string) (MFAResult, error) {
	res, err := s.completeRecoveryCode(ctx, token, code)
	return res, s.ended(ctx, err)
}

func (s *Service) completeRecoveryCode(ctx context.Context, token, code string) (MFAResult, error) {
	se, u, err := s.pendingMFA(ctx, token)
	res := MFAResult{User: u}
	if err != nil {
		return res, err
	}
	left, checkErr := s.checkRecoveryCode(ctx, u, code)
	if checkErr == nil {
		res.UsedRecoveryCode, res.RecoveryCodesLeft = true, left
	}
	if errors.Is(checkErr, ErrBusy) {
		return res, s.hashErr(checkErr)
	}
	return res, s.finishMFA(ctx, se, &res, checkErr)
}

// enrollableSession loads a fully authenticated (or enrolment-pending) session that has
// re-authenticated recently.
func (s *Service) enrollableSession(ctx context.Context, token string) (store.Session, store.User, error) {
	se, u, err := s.ValidateSession(ctx, token)
	if err != nil {
		return se, u, err
	}
	if State(se, u, false) == StateNeedsTOTP {
		return se, u, ErrSessionInvalid
	}
	if !s.RecentlyReauthenticated(se, StepUpWindow) {
		return se, u, ErrReauthRequired
	}
	return se, u, nil
}

// BeginTOTPEnrollment generates a new TOTP secret for the session's user and stores it,
// encrypted, as a pending enrolment. An already active secret keeps working until the new
// one is confirmed. Requires a re-authentication within StepUpWindow (a fresh login
// counts).
func (s *Service) BeginTOTPEnrollment(ctx context.Context, token string) (Enrollment, error) {
	_, u, err := s.enrollableSession(ctx, token)
	if err != nil {
		return Enrollment{}, err
	}
	key, err := newTOTPKey(s.cfg.TOTPIssuer, u.Username, s.cfg.Rand)
	if err != nil {
		return Enrollment{}, err
	}
	sealed, err := s.box.Seal([]byte(key.Secret()), totpAD(u.ID))
	if err != nil {
		return Enrollment{}, err
	}
	if err := s.st.SetTOTPPending(ctx, u.ID, sealed); err != nil {
		return Enrollment{}, err
	}
	return enrollmentFor(key)
}

// EnrollmentResult is returned by ConfirmTOTPEnrollment.
type EnrollmentResult struct {
	RecoveryCodes []string      // shown once; never stored in plaintext
	Session       IssuedSession // rotated session, MFA passed
}

// ConfirmTOTPEnrollment activates the pending secret if code is valid for it, generates
// RecoveryCodeCount fresh recovery codes (replacing old ones) and rotates the session as
// MFA-passed. The caller audits 2fa.enabled.
func (s *Service) ConfirmTOTPEnrollment(ctx context.Context, token, code string) (EnrollmentResult, error) {
	se, u, err := s.enrollableSession(ctx, token)
	if err != nil {
		return EnrollmentResult{}, err
	}
	if len(u.TOTPPendingEnc) == 0 {
		return EnrollmentResult{}, ErrNoPendingEnrollment
	}
	secret, err := s.box.Open(u.TOTPPendingEnc, totpAD(u.ID))
	if err != nil {
		return EnrollmentResult{}, err
	}
	step, ok := matchTOTP(string(secret), code, s.now())
	if !ok {
		return EnrollmentResult{}, ErrInvalidCode
	}
	codes, hashes, err := s.newRecoveryCodes(ctx)
	if err != nil {
		return EnrollmentResult{}, err
	}
	if err := s.st.EnableTOTP(ctx, u.ID, u.TOTPPendingEnc, step, hashes); err != nil {
		return EnrollmentResult{}, err
	}
	sess, err := s.rotateSession(ctx, se, true, true)
	if err != nil {
		return EnrollmentResult{}, err
	}
	return EnrollmentResult{RecoveryCodes: codes, Session: sess}, nil
}

// newRecoveryCodes generates codes and their Argon2id hashes.
func (s *Service) newRecoveryCodes(ctx context.Context) (codes, hashes []string, err error) {
	codes, err = generateRecoveryCodes(s.cfg.Rand, RecoveryCodeCount)
	if err != nil {
		return nil, nil, err
	}
	hashes = make([]string, len(codes))
	for i, c := range codes {
		norm, _ := NormalizeRecoveryCode(c)
		if hashes[i], err = s.recovery.Hash(ctx, norm); err != nil {
			return nil, nil, err
		}
	}
	return codes, hashes, nil
}

// RegenerateRecoveryCodes replaces the user's recovery codes and returns the new ones.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, userID int64) ([]string, error) {
	u, err := s.st.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !u.TOTPEnabled {
		return nil, ErrMFANotEnabled
	}
	codes, hashes, err := s.newRecoveryCodes(ctx)
	if err != nil {
		return nil, err
	}
	return codes, s.st.ReplaceRecoveryCodes(ctx, userID, hashes)
}

// DisableTOTP turns off the user's own 2FA. It fails with ErrTwoFactorRequired if an admin
// requires 2FA for the account. The caller audits 2fa.disabled.
func (s *Service) DisableTOTP(ctx context.Context, userID int64) error {
	u, err := s.st.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	if u.Require2FA || (u.Role == string(RoleAdmin) && s.limits(ctx).adminsRequire) {
		return ErrTwoFactorRequired
	}
	return s.st.DisableTOTP(ctx, userID)
}

// ResetTOTP is the admin action "Reset 2FA": it removes the user's TOTP secret and recovery
// codes regardless of the require-2FA flag (the user re-enrols at next login if required)
// and logs the user out everywhere.
func (s *Service) ResetTOTP(ctx context.Context, userID int64) error {
	if err := s.st.DisableTOTP(ctx, userID); err != nil {
		return err
	}
	_, err := s.st.DeleteUserSessions(ctx, userID)
	return err
}

// Reauthenticate is step-up authentication for sensitive actions: it checks the password
// and, if enabled, a TOTP code, then stamps the session's re-authentication time. Failures
// count towards the account lockout.
func (s *Service) Reauthenticate(ctx context.Context, token, password, code string) (ReauthResult, error) {
	var res ReauthResult
	se, u, err := s.ValidateSession(ctx, token)
	if err != nil {
		return res, err
	}
	if State(se, u, false) == StateNeedsTOTP {
		return res, ErrSessionInvalid
	}
	now := s.now()
	if u.LockedAt(now) {
		return res, &ThrottledError{RetryAfter: u.LockedUntil.Sub(now), Account: true}
	}
	if len(password) > maxPasswordInput {
		password = ""
	}
	ok, err := s.passwords.Verify(ctx, u.PasswordHash, password)
	if err != nil {
		return res, err
	}
	checkErr := ErrInvalidCredentials
	if ok {
		checkErr = nil
		if u.TOTPEnabled {
			checkErr = s.checkTOTP(ctx, u, code)
		}
	}
	if checkErr != nil {
		f, err := s.recordFactorFailure(ctx, u.ID)
		if err != nil {
			return res, err
		}
		res.LockedNow, res.LockedUntil = f.Locked, f.LockedUntil
		return res, checkErr
	}
	return res, s.st.SetSessionReauth(ctx, se.IDHash, now)
}

// ReauthResult reports whether a failed step-up locked the account, for auditing.
type ReauthResult struct {
	LockedNow   bool
	LockedUntil time.Time
}
