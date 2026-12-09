package auth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

func TestTOTPEnrollmentFlow(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, "alice", alicePassword, RoleAdmin)
	res := e.login(t, "alice", alicePassword)
	tok := res.Session.Token

	if _, err := e.svc.ConfirmTOTPEnrollment(e.ctx, tok, "123456"); !errors.Is(err, ErrNoPendingEnrollment) {
		t.Fatalf("confirm without begin = %v", err)
	}
	en, err := e.svc.BeginTOTPEnrollment(e.ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := e.st.GetUser(e.ctx, alice.ID)
	if u.TOTPEnabled || len(u.TOTPPendingEnc) == 0 || strings.Contains(string(u.TOTPPendingEnc), en.Secret) {
		t.Fatalf("pending secret not stored encrypted: %+v", u)
	}
	if _, err := e.svc.ConfirmTOTPEnrollment(e.ctx, tok, "000000"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong code = %v", err)
	}
	code, _ := totpCodeAt(en.Secret, e.clock.Now())
	out, err := e.svc.ConfirmTOTPEnrollment(e.ctx, tok, code)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.RecoveryCodes) != RecoveryCodeCount || !out.Session.Session.MFAPassed {
		t.Fatalf("enrolment result = %+v", out)
	}
	if _, _, err := e.svc.ValidateSession(e.ctx, tok); !errors.Is(err, ErrSessionInvalid) {
		t.Fatal("session not rotated on enrolment")
	}
	se, u, err := e.svc.ValidateSession(e.ctx, out.Session.Token)
	if err != nil || State(se, u, false) != StateAuthenticated {
		t.Fatalf("post-enrolment state = %v, %v", State(se, u, false), err)
	}
	stored, _ := e.st.UnusedRecoveryCodes(e.ctx, alice.ID)
	if len(stored) != RecoveryCodeCount {
		t.Fatalf("stored recovery codes = %d", len(stored))
	}
	for _, rc := range stored {
		for _, c := range out.RecoveryCodes {
			if strings.Contains(rc.CodeHash, c) || strings.Contains(rc.CodeHash, strings.ReplaceAll(c, "-", "")) {
				t.Fatal("recovery code stored in plaintext")
			}
		}
		if !strings.HasPrefix(rc.CodeHash, "$argon2id$") {
			t.Fatalf("recovery hash %q", rc.CodeHash)
		}
	}
	// The code used for enrolment cannot be replayed at login.
	e.clock.Advance(time.Second)
	login := e.login(t, "alice", alicePassword)
	if login.Next != StateNeedsTOTP {
		t.Fatalf("Next = %v, want StateNeedsTOTP", login.Next)
	}
	if _, err := e.svc.CompleteTOTP(e.ctx, login.Session.Token, code); !errors.Is(err, ErrCodeReplayed) {
		t.Fatalf("replayed enrolment code = %v", err)
	}
}

func TestTOTPReplayRejected(t *testing.T) {
	e := newEnv(t)
	e.user(t, "alice", alicePassword, RoleAdmin)
	secret, _, _ := e.enroll(t, "alice", "correct horse battery staple")

	e.clock.Advance(30 * time.Second)
	code, _ := totpCodeAt(secret, e.clock.Now())

	first := e.login(t, "alice", alicePassword)
	if _, _, err := e.svc.ValidateSession(e.ctx, first.Session.Token); err != nil {
		t.Fatal(err)
	}
	mres, err := e.svc.CompleteTOTP(e.ctx, first.Session.Token, code)
	if err != nil {
		t.Fatalf("first use = %v", err)
	}
	if !mres.Session.Session.MFAPassed || mres.Session.Token == first.Session.Token {
		t.Fatal("session not rotated/marked on MFA completion")
	}
	if _, _, err := e.svc.ValidateSession(e.ctx, first.Session.Token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatal("pre-MFA token still valid")
	}

	// Same code, same window, new login: rejected as a replay.
	second := e.login(t, "alice", alicePassword)
	if _, err := e.svc.CompleteTOTP(e.ctx, second.Session.Token, code); !errors.Is(err, ErrCodeReplayed) {
		t.Fatalf("replay = %v, want ErrCodeReplayed", err)
	}
	// The previous window's code is older than the used step: also rejected.
	prev, _ := totpCodeAt(secret, e.clock.Now().Add(-30*time.Second))
	if prev != code {
		if _, err := e.svc.CompleteTOTP(e.ctx, second.Session.Token, prev); !errors.Is(err, ErrCodeReplayed) {
			t.Fatalf("older step = %v, want ErrCodeReplayed", err)
		}
	}
	// The next window's code works once.
	e.clock.Advance(30 * time.Second)
	next, _ := totpCodeAt(secret, e.clock.Now())
	if _, err := e.svc.CompleteTOTP(e.ctx, second.Session.Token, next); err != nil {
		t.Fatalf("next window = %v", err)
	}
}

func TestTOTPFailuresLockAccount(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.LoginBurst = 1000 })
	alice := e.user(t, "alice", alicePassword, RoleAdmin)
	e.enroll(t, "alice", alicePassword)

	// Password successes do not reset the counter while the second factor is pending.
	var last MFAResult
	var lastErr error
	for i := 0; i < 10; i++ {
		res := e.login(t, "alice", alicePassword)
		if res.Next != StateNeedsTOTP {
			t.Fatalf("Next = %v", res.Next)
		}
		last, lastErr = e.svc.CompleteTOTP(e.ctx, res.Session.Token, "000000")
		if !errors.Is(lastErr, ErrInvalidCode) {
			t.Fatalf("attempt %d = %v", i, lastErr)
		}
	}
	if !last.LockedNow || last.User.ID != alice.ID {
		t.Fatalf("not locked after 10 TOTP failures: %+v", last)
	}
	if _, err := e.svc.Login(e.ctx, LoginRequest{Username: "alice", Password: alicePassword, IP: "192.0.2.10"}); !errors.Is(err, ErrTooManyAttempts) {
		t.Fatalf("login while locked = %v", err)
	}
}

func TestMFAEdgeCases(t *testing.T) {
	e := newEnv(t)
	e.user(t, "alice", alicePassword, RoleAdmin)
	bob := e.user(t, "bob", bobPassword, RoleOperator)

	// No TOTP enrolled.
	btok := e.login(t, "bob", bobPassword).Session.Token
	if _, err := e.svc.CompleteTOTP(e.ctx, btok, "123456"); !errors.Is(err, ErrMFANotEnabled) {
		t.Errorf("CompleteTOTP without TOTP = %v", err)
	}
	if _, err := e.svc.RegenerateRecoveryCodes(e.ctx, bob.ID); !errors.Is(err, ErrMFANotEnabled) {
		t.Errorf("regen without TOTP = %v", err)
	}
	if _, err := e.svc.RegenerateRecoveryCodes(e.ctx, 999); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("regen missing user = %v", err)
	}
	if _, err := e.svc.CompleteTOTP(e.ctx, "bogus", "123456"); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("CompleteTOTP bad token = %v", err)
	}

	// The second-factor step has its own short deadline.
	e.enroll(t, "alice", alicePassword)
	pending := e.login(t, "alice", alicePassword).Session.Token
	e.clock.Advance(10 * time.Minute)
	if _, err := e.svc.CompleteTOTP(e.ctx, pending, "123456"); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("CompleteTOTP after MFA timeout = %v", err)
	}

	// Pre-MFA sessions cannot enrol, step up or change passwords.
	pending = e.login(t, "alice", alicePassword).Session.Token
	if _, err := e.svc.BeginTOTPEnrollment(e.ctx, pending); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("enrol from pre-MFA session = %v", err)
	}
	if _, err := e.svc.Reauthenticate(e.ctx, pending, alicePassword, ""); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("reauth from pre-MFA session = %v", err)
	}
	if err := e.svc.ChangePassword(e.ctx, pending, alicePassword, "a brand new passphrase"); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("change password from pre-MFA session = %v", err)
	}

	// Enrolment needs a recent re-authentication.
	btok = e.login(t, "bob", bobPassword).Session.Token
	e.clock.Advance(11 * time.Minute)
	if _, _, err := e.svc.ValidateSession(e.ctx, btok); err != nil {
		// keep the session alive across the idle limit
		t.Fatal(err)
	}
	if _, err := e.svc.BeginTOTPEnrollment(e.ctx, btok); !errors.Is(err, ErrReauthRequired) {
		t.Errorf("enrol without recent reauth = %v", err)
	}
	if _, err := e.svc.BeginTOTPEnrollment(e.ctx, "bogus"); !errors.Is(err, ErrSessionInvalid) {
		t.Errorf("enrol with bad token = %v", err)
	}
}

func TestRecoveryCodeLogin(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, "alice", alicePassword, RoleAdmin)
	_, codes, _ := e.enroll(t, "alice", alicePassword)

	tok := e.login(t, "alice", alicePassword).Session.Token
	if _, err := e.svc.CompleteRecoveryCode(e.ctx, tok, "zzzz-zzzz-zzzz"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong code = %v", err)
	}
	if _, err := e.svc.CompleteRecoveryCode(e.ctx, tok, "not a code"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("malformed code = %v", err)
	}
	res, err := e.svc.CompleteRecoveryCode(e.ctx, tok, strings.ToUpper(strings.ReplaceAll(codes[3], "-", " ")))
	if err != nil {
		t.Fatal(err)
	}
	if !res.UsedRecoveryCode || res.RecoveryCodesLeft != 9 || !res.Session.Session.MFAPassed {
		t.Fatalf("result = %+v", res)
	}
	tok = e.login(t, "alice", alicePassword).Session.Token
	if _, err := e.svc.CompleteRecoveryCode(e.ctx, tok, codes[3]); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("reused recovery code = %v", err)
	}
	if _, err := e.svc.CompleteRecoveryCode(e.ctx, "bogus", codes[4]); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("bad token = %v", err)
	}

	newCodes, err := e.svc.RegenerateRecoveryCodes(e.ctx, alice.ID)
	if err != nil || len(newCodes) != 10 {
		t.Fatalf("regen = %d, %v", len(newCodes), err)
	}
	if _, err := e.svc.CompleteRecoveryCode(e.ctx, tok, codes[4]); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("old code after regeneration = %v", err)
	}
	if _, err := e.svc.CompleteRecoveryCode(e.ctx, tok, newCodes[0]); err != nil {
		t.Fatalf("new code = %v", err)
	}
}

func TestDisableAndResetTOTP(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, "alice", alicePassword, RoleAdmin)
	_, _, tok := e.enroll(t, "alice", alicePassword)

	if err := e.st.SetRequire2FA(e.ctx, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DisableTOTP(e.ctx, alice.ID); !errors.Is(err, ErrTwoFactorRequired) {
		t.Fatalf("disable while required = %v", err)
	}
	if err := e.svc.DisableTOTP(e.ctx, 999); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("disable missing = %v", err)
	}
	if err := e.svc.ResetTOTP(e.ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.ValidateSession(e.ctx, tok); !errors.Is(err, ErrSessionInvalid) {
		t.Fatal("session survived 2FA reset")
	}
	if err := e.svc.ResetTOTP(e.ctx, 999); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("reset missing = %v", err)
	}
	// Required but not enrolled: forced enrolment state.
	res := e.login(t, "alice", alicePassword)
	if res.Next != StateNeedsEnrollment {
		t.Fatalf("Next = %v, want StateNeedsEnrollment", res.Next)
	}
	if _, err := e.svc.BeginTOTPEnrollment(e.ctx, res.Session.Token); err != nil {
		t.Fatalf("forced enrolment begin = %v", err)
	}

	if err := e.st.SetRequire2FA(e.ctx, alice.ID, false); err != nil {
		t.Fatal(err)
	}
	e.enroll(t, "alice", alicePassword)
	if err := e.svc.DisableTOTP(e.ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	if u, _ := e.st.GetUser(e.ctx, alice.ID); u.TOTPEnabled {
		t.Fatal("TOTP still enabled")
	}
}

func TestReauthenticate(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.LoginBurst = 1000 })
	e.user(t, "alice", alicePassword, RoleAdmin)
	bob := e.user(t, "bob", bobPassword, RoleOperator)

	// Without TOTP.
	btok := e.login(t, "bob", bobPassword).Session.Token
	e.clock.Advance(11 * time.Minute)
	se, _, _ := e.svc.ValidateSession(e.ctx, btok)
	if e.svc.RecentlyReauthenticated(se, StepUpWindow) {
		t.Fatal("login 11 minutes ago counts as recent")
	}
	if _, err := e.svc.Reauthenticate(e.ctx, btok, "wrong password", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password = %v", err)
	}
	if _, err := e.svc.Reauthenticate(e.ctx, btok, strings.Repeat("x", 5000), ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("oversized password = %v", err)
	}
	if _, err := e.svc.Reauthenticate(e.ctx, btok, bobPassword, ""); err != nil {
		t.Fatal(err)
	}
	se, _, _ = e.svc.ValidateSession(e.ctx, btok)
	if !e.svc.RecentlyReauthenticated(se, StepUpWindow) {
		t.Fatal("step-up not recorded")
	}
	if u, _ := e.st.GetUser(e.ctx, bob.ID); u.FailedLogins != 2 {
		t.Errorf("failed step-ups counted %d, want 2", u.FailedLogins)
	}

	// With TOTP the code is required too, and replay-protected.
	secret, _, tok := e.enroll(t, "alice", alicePassword)
	e.clock.Advance(30 * time.Second)
	code, _ := totpCodeAt(secret, e.clock.Now())
	if _, err := e.svc.Reauthenticate(e.ctx, tok, alicePassword, ""); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("missing code = %v", err)
	}
	if _, err := e.svc.Reauthenticate(e.ctx, tok, alicePassword, code); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Reauthenticate(e.ctx, tok, alicePassword, code); !errors.Is(err, ErrCodeReplayed) {
		t.Fatalf("replayed step-up code = %v", err)
	}
	if _, err := e.svc.Reauthenticate(e.ctx, "bogus", alicePassword, code); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("bad token = %v", err)
	}

	// Locked accounts cannot step up.
	for i := 0; i < 10; i++ {
		_, _ = e.svc.Reauthenticate(e.ctx, btok, "wrong password", "")
	}
	if _, err := e.svc.Reauthenticate(e.ctx, btok, bobPassword, ""); !errors.Is(err, ErrTooManyAttempts) {
		t.Fatalf("step-up while locked = %v", err)
	}
	if err := e.svc.ChangePassword(e.ctx, btok, bobPassword, "another fine passphrase"); !errors.Is(err, ErrTooManyAttempts) {
		t.Fatalf("change password while locked = %v", err)
	}
}

func TestCorruptTOTPSecret(t *testing.T) {
	e := newEnv(t)
	alice := e.user(t, "alice", alicePassword, RoleAdmin)
	secret, _, _ := e.enroll(t, "alice", alicePassword)
	u, _ := e.st.GetUser(e.ctx, alice.ID)
	sealed := append([]byte(nil), u.TOTPSecretEnc...)
	sealed[len(sealed)-1] ^= 0xff
	if err := e.st.EnableTOTP(e.ctx, alice.ID, sealed, u.TOTPLastStep, nil); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(30 * time.Second)
	code, _ := totpCodeAt(secret, e.clock.Now())
	tok := e.login(t, "alice", alicePassword).Session.Token
	if _, err := e.svc.CompleteTOTP(e.ctx, tok, code); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered secret = %v, want ErrDecrypt", err)
	}
}
