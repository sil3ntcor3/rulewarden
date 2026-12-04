package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Session is a row of the sessions table. The session ID itself is never stored, only
// IDHash = SHA-256(id).
type Session struct {
	IDHash    []byte
	UserID    int64
	MFAPassed bool
	IP        string
	UserAgent string
	CreatedAt time.Time
	LastSeen  time.Time
	ExpiresAt time.Time // absolute expiry
	ReauthAt  time.Time // last time the user proved their credentials (login or step-up)
}

const sessionColumns = `id_hash, user_id, mfa_passed, ip, user_agent, created_at, last_seen, expires_at, reauth_at`

func scanSession(sc rowScanner) (Session, error) {
	var (
		se                           Session
		mfa                          int
		created, lastSeen, expiresAt string
		reauth                       sql.NullString
	)
	if err := sc.Scan(&se.IDHash, &se.UserID, &mfa, &se.IP, &se.UserAgent, &created, &lastSeen, &expiresAt, &reauth); err != nil {
		return Session{}, notFound(err)
	}
	se.MFAPassed = mfa == 1
	var ts timeScanner
	ts.req(&se.CreatedAt, created)
	ts.req(&se.LastSeen, lastSeen)
	ts.req(&se.ExpiresAt, expiresAt)
	ts.opt(&se.ReauthAt, reauth)
	return se, ts.err
}

// CreateSession inserts a session. IDHash must be set and unique.
func (s *Store) CreateSession(ctx context.Context, se Session) error {
	if len(se.IDHash) == 0 || se.UserID == 0 || se.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: session needs id hash, user and expiry", ErrInvalid)
	}
	now := s.Now()
	if se.CreatedAt.IsZero() {
		se.CreatedAt = now
	}
	if se.LastSeen.IsZero() {
		se.LastSeen = se.CreatedAt
	}
	_, err := s.w.ExecContext(ctx, `INSERT INTO sessions (`+sessionColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		se.IDHash, se.UserID, boolInt(se.MFAPassed), se.IP, se.UserAgent,
		fmtTime(se.CreatedAt), fmtTime(se.LastSeen), fmtTime(se.ExpiresAt), fmtNullTime(se.ReauthAt))
	return err
}

// GetSession returns the session with the given ID hash.
func (s *Store) GetSession(ctx context.Context, idHash []byte) (Session, error) {
	return scanSession(s.r.QueryRowContext(ctx, `SELECT `+sessionColumns+` FROM sessions WHERE id_hash = ?`, idHash))
}

// ListUserSessions returns a user's sessions, most recently used first.
func (s *Store) ListUserSessions(ctx context.Context, userID int64) ([]Session, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT `+sessionColumns+` FROM sessions WHERE user_id = ? ORDER BY last_seen DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		se, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, se)
	}
	return out, rows.Err()
}

// TouchSession records activity on a session (sliding idle timeout).
func (s *Store) TouchSession(ctx context.Context, idHash []byte, at time.Time) error {
	return s.execOne(ctx, `UPDATE sessions SET last_seen = ? WHERE id_hash = ?`, fmtTime(at), idHash)
}

// SetSessionReauth records a successful step-up re-authentication.
func (s *Store) SetSessionReauth(ctx context.Context, idHash []byte, at time.Time) error {
	return s.execOne(ctx, `UPDATE sessions SET reauth_at = ?, last_seen = ? WHERE id_hash = ?`,
		fmtTime(at), fmtTime(at), idHash)
}

// RotateSession replaces a session's ID hash (keeping its creation time and absolute
// expiry), sets the MFA flag and, if reauthAt is non-zero, the re-authentication time.
// It returns ErrNotFound if oldHash does not exist.
func (s *Store) RotateSession(ctx context.Context, oldHash, newHash []byte, mfaPassed bool, reauthAt time.Time) error {
	if len(newHash) == 0 {
		return fmt.Errorf("%w: empty session hash", ErrInvalid)
	}
	now := fmtTime(s.Now())
	return s.execOne(ctx, `UPDATE sessions SET id_hash = ?, mfa_passed = ?, last_seen = ?,
		reauth_at = COALESCE(?, reauth_at) WHERE id_hash = ?`,
		newHash, boolInt(mfaPassed), now, fmtNullTime(reauthAt), oldHash)
}

// DeleteSession deletes one session. Deleting a missing session is not an error.
func (s *Store) DeleteSession(ctx context.Context, idHash []byte) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, idHash)
	return err
}

// DeleteUserSessions deletes all of a user's sessions and returns how many were removed.
func (s *Store) DeleteUserSessions(ctx context.Context, userID int64) (int64, error) {
	res, err := s.w.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteOtherUserSessions deletes all of a user's sessions except keepHash.
func (s *Store) DeleteOtherUserSessions(ctx context.Context, userID int64, keepHash []byte) (int64, error) {
	res, err := s.w.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id_hash <> ?`, userID, keepHash)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteExpiredSessions removes sessions past their absolute expiry or idle for longer
// than idle (if idle > 0) and returns how many were removed.
func (s *Store) DeleteExpiredSessions(ctx context.Context, idle time.Duration) (int64, error) {
	now := s.Now()
	idleCutoff := time.Time{}
	if idle > 0 {
		idleCutoff = now.Add(-idle)
	}
	res, err := s.w.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ? OR last_seen <= ?`,
		fmtTime(now), fmtTime(idleCutoff))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
