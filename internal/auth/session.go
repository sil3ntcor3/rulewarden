package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// SessionCookieName is the session cookie. The __Host- prefix makes browsers insist on
// Secure, Path=/ and no Domain attribute (threat model S2).
const SessionCookieName = "__Host-rulewarden_session"

// tokenBytes is the size of session IDs and setup tokens: 256 bits.
const tokenBytes = 32

// tokenLen is the length of a base64url (unpadded) encoded token.
var tokenLen = base64.RawURLEncoding.EncodedLen(tokenBytes)

// newToken returns a 256-bit random token, base64url-encoded without padding.
func newToken(rand io.Reader) (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := io.ReadFull(rand, b); err != nil {
		return "", fmt.Errorf("auth: read random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// HashToken returns SHA-256(token), the only form in which session IDs and setup tokens
// are stored.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// SessionRef is a short, non-secret identifier for a session (the first 16 hex characters
// of its stored hash), for audit records and the "active sessions" list.
func SessionRef(idHash []byte) string {
	h := hex.EncodeToString(idHash)
	if len(h) > 16 {
		h = h[:16]
	}
	return h
}

// IssuedSession is a newly created or rotated session. Token is the secret for the cookie;
// it is not stored anywhere and must not be logged.
type IssuedSession struct {
	Token   string
	Session store.Session
}

// AuthState says what a session is allowed to do next.
type AuthState int

// Session states.
const (
	// StateNeedsTOTP: password accepted, TOTP or recovery code still required.
	StateNeedsTOTP AuthState = iota + 1
	// StateNeedsEnrollment: an admin requires 2FA and the user has not enrolled yet. Only
	// the enrolment pages may be served.
	StateNeedsEnrollment
	// StateAuthenticated: fully logged in.
	StateAuthenticated
)

// State derives the session's authentication state from the session and its user.
// adminsRequire2FA is the stored security setting; use Service.SessionState to apply it.
func State(se store.Session, u store.User, adminsRequire2FA bool) AuthState {
	switch {
	case u.TOTPEnabled && !se.MFAPassed:
		return StateNeedsTOTP
	case !u.TOTPEnabled && (u.Require2FA || (adminsRequire2FA && u.Role == string(RoleAdmin))):
		return StateNeedsEnrollment
	}
	return StateAuthenticated
}

// issueSession creates a session for userID. reauth marks the moment the user proved
// their credentials.
func (s *Service) issueSession(ctx context.Context, userID int64, mfaPassed bool, ip, ua string) (IssuedSession, error) {
	token, err := newToken(s.cfg.Rand)
	if err != nil {
		return IssuedSession{}, err
	}
	now := s.now()
	se := store.Session{
		IDHash:    HashToken(token),
		UserID:    userID,
		MFAPassed: mfaPassed,
		IP:        ip,
		UserAgent: truncate(ua, 256),
		CreatedAt: now,
		LastSeen:  now,
		ExpiresAt: now.Add(s.limits(ctx).lifetime),
		ReauthAt:  now,
	}
	if err := s.st.CreateSession(ctx, se); err != nil {
		return IssuedSession{}, err
	}
	return IssuedSession{Token: token, Session: se}, nil
}

// ValidateSession resolves a session token to its session and (freshly loaded) user. It
// enforces the absolute and idle timeouts, the second-factor deadline and the user's
// disabled flag, deleting the session when any check fails. It also slides the idle
// timeout, writing last_seen at most once per TouchInterval.
func (s *Service) ValidateSession(ctx context.Context, token string) (store.Session, store.User, error) {
	if len(token) != tokenLen {
		return store.Session{}, store.User{}, ErrSessionInvalid
	}
	hash := HashToken(token)
	se, err := s.st.GetSession(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		return store.Session{}, store.User{}, ErrSessionInvalid
	}
	if err != nil {
		return store.Session{}, store.User{}, err
	}
	u, err := s.st.GetUser(ctx, se.UserID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return store.Session{}, store.User{}, err
	}
	now := s.now()
	expired := err != nil || u.Disabled ||
		!now.Before(se.ExpiresAt) ||
		now.Sub(se.LastSeen) >= s.limits(ctx).idle ||
		(State(se, u, false) == StateNeedsTOTP && now.Sub(se.CreatedAt) >= s.cfg.MFATimeout)
	if expired {
		if derr := s.st.DeleteSession(ctx, hash); derr != nil {
			return store.Session{}, store.User{}, derr
		}
		return store.Session{}, store.User{}, ErrSessionInvalid
	}
	if now.Sub(se.LastSeen) >= s.cfg.TouchInterval {
		if err := s.st.TouchSession(ctx, hash, now); err != nil && !errors.Is(err, store.ErrNotFound) {
			return store.Session{}, store.User{}, err
		}
		se.LastSeen = now
	}
	return se, u, nil
}

// rotateSession gives the session behind token a new ID (keeping its absolute expiry),
// sets the MFA flag and optionally stamps a re-authentication. The old token stops
// working immediately (threat model S2: rotation on login, MFA completion and step-up).
func (s *Service) rotateSession(ctx context.Context, se store.Session, mfaPassed, reauth bool) (IssuedSession, error) {
	token, err := newToken(s.cfg.Rand)
	if err != nil {
		return IssuedSession{}, err
	}
	now := s.now()
	var reauthAt time.Time
	if reauth {
		reauthAt = now
	}
	newHash := HashToken(token)
	if err := s.st.RotateSession(ctx, se.IDHash, newHash, mfaPassed, reauthAt); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return IssuedSession{}, ErrSessionInvalid
		}
		return IssuedSession{}, err
	}
	se.IDHash, se.MFAPassed, se.LastSeen = newHash, mfaPassed, now
	if reauth {
		se.ReauthAt = now
	}
	return IssuedSession{Token: token, Session: se}, nil
}

// RotateSession issues a new ID for a valid session without changing its state, for
// callers that want an explicit rotation (for example after a privilege change of the
// current user).
func (s *Service) RotateSession(ctx context.Context, token string) (IssuedSession, error) {
	se, _, err := s.ValidateSession(ctx, token)
	if err != nil {
		return IssuedSession{}, err
	}
	return s.rotateSession(ctx, se, se.MFAPassed, false)
}

// Logout deletes the session behind token. Unknown tokens are ignored.
func (s *Service) Logout(ctx context.Context, token string) error {
	return s.st.DeleteSession(ctx, HashToken(token))
}

// LogoutAll deletes every session of userID ("log out all sessions").
func (s *Service) LogoutAll(ctx context.Context, userID int64) (int64, error) {
	return s.st.DeleteUserSessions(ctx, userID)
}

// LogoutOthers deletes all of userID's sessions except the one behind keepToken.
func (s *Service) LogoutOthers(ctx context.Context, userID int64, keepToken string) (int64, error) {
	return s.st.DeleteOtherUserSessions(ctx, userID, HashToken(keepToken))
}

// SweepSessions deletes expired and idle sessions; run it periodically.
func (s *Service) SweepSessions(ctx context.Context) (int64, error) {
	return s.st.DeleteExpiredSessions(ctx, s.limits(ctx).idle)
}

// RecentlyReauthenticated reports whether the session's user proved their credentials
// (login or step-up) within window. Sensitive actions (user and 2FA changes, unlocking
// tool owners, backups) require it with window = 10 minutes (threat model E4).
func (s *Service) RecentlyReauthenticated(se store.Session, window time.Duration) bool {
	if se.ReauthAt.IsZero() {
		return false
	}
	age := s.now().Sub(se.ReauthAt)
	return age >= 0 && age <= window
}

// SessionCookie returns the session cookie for token: Secure, HttpOnly, SameSite=Strict,
// Path=/ and no Domain. It is a browser-session cookie (no "remember me" in v1); the
// server enforces the idle and absolute timeouts.
func SessionCookie(token string) *http.Cookie {
	return &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	}
}

// ClearSessionCookie returns a cookie that deletes the session cookie.
func ClearSessionCookie() *http.Cookie {
	c := SessionCookie("") //nolint:gosec // inherits Secure, HttpOnly and SameSite=Strict from SessionCookie
	c.MaxAge = -1
	c.Expires = time.Unix(0, 0)
	return c
}

// SessionTokenFromRequest returns the session token from the request cookie, or "".
func SessionTokenFromRequest(r *http.Request) string {
	c, err := r.Cookie(SessionCookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
