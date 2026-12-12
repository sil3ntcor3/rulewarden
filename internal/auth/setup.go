package auth

import (
	"context"
	"crypto/subtle"
	"errors"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// SetupRequired reports whether first-run setup is pending (no users exist).
func (s *Service) SetupRequired(ctx context.Context) (bool, error) {
	n, err := s.st.CountUsers(ctx)
	return n == 0, err
}

// EnsureSetupToken is called once at start-up. While no users exist it generates a new
// 256-bit setup token, stores only its SHA-256 with a SetupTokenTTL expiry (invalidating
// every earlier token), and returns the plaintext exactly once so the caller can print it
// to the container log (threat model S3). Once users exist it removes leftover tokens and
// returns "".
func (s *Service) EnsureSetupToken(ctx context.Context) (string, error) {
	required, err := s.SetupRequired(ctx)
	if err != nil {
		return "", err
	}
	if !required {
		return "", s.st.DeleteSetupTokens(ctx)
	}
	token, err := newToken(s.cfg.Rand)
	if err != nil {
		return "", err
	}
	if err := s.st.ReplaceSetupToken(ctx, HashToken(token), s.now().Add(s.cfg.SetupTokenTTL)); err != nil {
		if errors.Is(err, store.ErrSetupUnavailable) {
			return "", nil // a user was created concurrently
		}
		return "", err
	}
	return token, nil
}

// tokenMatcher compares stored hashes with the presented token's hash in constant time.
func tokenMatcher(token string) store.TokenMatcher {
	want := HashToken(token)
	return func(stored []byte) bool { return subtle.ConstantTimeCompare(stored, want) == 1 }
}

// CheckSetupToken reports whether token is a valid, unused, unexpired setup token without
// consuming it (step 1 of the setup page).
func (s *Service) CheckSetupToken(ctx context.Context, token string) (bool, error) {
	return s.st.MatchSetupToken(ctx, tokenMatcher(token))
}

// SetupRequest is the first-run "create the admin" form.
type SetupRequest struct {
	Token     string
	Username  string
	Password  string
	IP        string
	UserAgent string
}

// CompleteSetup consumes the setup token and creates the first admin in one transaction,
// then logs the new admin in. It fails with ErrSetupNotAvailable if users already exist
// or the token is wrong, expired or used, and with a *PolicyError for a weak password.
// The caller audits setup.completed and user.created.
//
// The token is checked (constant-time) before the password is hashed, so a wrong token
// costs no Argon2id work; the transaction below checks it again and consumes it.
func (s *Service) CompleteSetup(ctx context.Context, req SetupRequest) (store.User, IssuedSession, error) {
	ok, err := s.CheckSetupToken(ctx, req.Token)
	if err != nil {
		return store.User{}, IssuedSession{}, err
	}
	if !ok {
		return store.User{}, IssuedSession{}, ErrSetupNotAvailable
	}
	hash, err := s.HashPassword(ctx, req.Password, req.Username)
	if err != nil {
		return store.User{}, IssuedSession{}, err
	}
	u, err := s.st.CompleteSetup(ctx, tokenMatcher(req.Token), store.NewUser{
		Username:     req.Username,
		PasswordHash: hash,
		Role:         string(RoleAdmin),
	})
	if errors.Is(err, store.ErrSetupUnavailable) {
		return store.User{}, IssuedSession{}, ErrSetupNotAvailable
	}
	if err != nil {
		return store.User{}, IssuedSession{}, err
	}
	if err := s.st.RecordLoginSuccess(ctx, u.ID); err != nil {
		return u, IssuedSession{}, err
	}
	sess, err := s.issueSession(ctx, u.ID, false, req.IP, req.UserAgent)
	return u, sess, err
}
