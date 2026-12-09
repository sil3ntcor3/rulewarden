package auth

import (
	"context"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// NewUserRequest is the admin "Create user" form.
type NewUserRequest struct {
	Username           string
	Password           string // checked against the password policy
	Role               Role
	Require2FA         bool
	MustChangePassword bool // set for generated temporary passwords
}

// CreateUser validates the password, hashes it and creates the user. The caller audits
// user.created.
func (s *Service) CreateUser(ctx context.Context, req NewUserRequest) (store.User, error) {
	if _, err := ParseRole(string(req.Role)); err != nil {
		return store.User{}, err
	}
	hash, err := s.HashPassword(ctx, req.Password, req.Username)
	if err != nil {
		return store.User{}, err
	}
	return s.st.CreateUser(ctx, store.NewUser{
		Username:           req.Username,
		PasswordHash:       hash,
		Role:               string(req.Role),
		Require2FA:         req.Require2FA,
		MustChangePassword: req.MustChangePassword,
	})
}

// GenerateTemporaryPassword returns a random 23-character password (four groups of five
// base32 characters, 100 bits) that satisfies the policy. It is shown once to the admin.
func (s *Service) GenerateTemporaryPassword() (string, error) {
	raw, err := randomBase32(s.cfg.Rand, 20)
	if err != nil {
		return "", err
	}
	return strings.Join([]string{raw[0:5], raw[5:10], raw[10:15], raw[15:20]}, "-"), nil
}

// ChangePassword is the account page "Change password": it verifies the current password
// (failures count towards lockout), applies the policy, stores the new hash, clears the
// must-change flag and logs out every other session of the user.
func (s *Service) ChangePassword(ctx context.Context, token, current, newPassword string) error {
	se, u, err := s.ValidateSession(ctx, token)
	if err != nil {
		return err
	}
	if State(se, u, false) == StateNeedsTOTP {
		return ErrSessionInvalid
	}
	if now := s.now(); u.LockedAt(now) {
		return &ThrottledError{RetryAfter: u.LockedUntil.Sub(now), Account: true}
	}
	if len(current) > maxPasswordInput {
		current = ""
	}
	ok, err := s.passwords.Verify(ctx, u.PasswordHash, current)
	if err != nil {
		return err
	}
	if !ok {
		if _, err := s.recordFactorFailure(ctx, u.ID); err != nil {
			return err
		}
		return ErrInvalidCredentials
	}
	hash, err := s.HashPassword(ctx, newPassword, u.Username)
	if err != nil {
		return err
	}
	if err := s.st.SetPasswordHash(ctx, u.ID, hash, false); err != nil {
		return err
	}
	_, err = s.st.DeleteOtherUserSessions(ctx, u.ID, se.IDHash)
	return err
}

// ResetPassword is the admin action "Reset password": it sets a generated temporary
// password that must be changed at next login, revokes all of the user's sessions and
// returns the temporary password (shown once).
func (s *Service) ResetPassword(ctx context.Context, userID int64) (string, error) {
	temp, err := s.GenerateTemporaryPassword()
	if err != nil {
		return "", err
	}
	hash, err := s.passwords.Hash(ctx, temp)
	if err != nil {
		return "", err
	}
	if err := s.st.SetPasswordHash(ctx, userID, hash, true); err != nil {
		return "", err
	}
	if _, err := s.st.DeleteUserSessions(ctx, userID); err != nil {
		return "", err
	}
	return temp, nil
}

// SetRole changes a user's role. The store refuses to demote the last active admin
// (store.ErrLastAdmin). All of the user's sessions are revoked, so no session ID survives
// a privilege change (threat model S2); the user simply logs in again.
func (s *Service) SetRole(ctx context.Context, userID int64, role Role) error {
	if _, err := ParseRole(string(role)); err != nil {
		return err
	}
	if err := s.st.SetUserRole(ctx, userID, string(role)); err != nil {
		return err
	}
	_, err := s.st.DeleteUserSessions(ctx, userID)
	return err
}

// Unlock clears a lockout (admin action, audited as user.unlocked).
func (s *Service) Unlock(ctx context.Context, userID int64) error {
	return s.st.UnlockUser(ctx, userID)
}
