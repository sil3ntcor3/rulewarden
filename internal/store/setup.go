package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// TokenMatcher reports whether a stored setup-token hash matches the presented token. The
// auth package supplies a constant-time comparison; the store never sees the plaintext.
type TokenMatcher func(storedHash []byte) bool

// ReplaceSetupToken deletes every existing setup token and stores hash as the only valid
// one, expiring at expiresAt. It fails with ErrSetupUnavailable once any user exists.
func (s *Store) ReplaceSetupToken(ctx context.Context, hash []byte, expiresAt time.Time) error {
	if len(hash) == 0 {
		return fmt.Errorf("%w: empty setup token hash", ErrInvalid)
	}
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		if err := requireNoUsers(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM setup_tokens`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO setup_tokens (token_hash, created_at, expires_at) VALUES (?, ?, ?)`,
			hash, fmtTime(s.Now()), fmtTime(expiresAt))
		return err
	})
}

// DeleteSetupTokens removes all setup tokens.
func (s *Store) DeleteSetupTokens(ctx context.Context) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM setup_tokens`)
	return err
}

// MatchSetupToken reports whether match accepts an unused, unexpired setup token. It does
// not consume the token.
func (s *Store) MatchSetupToken(ctx context.Context, match TokenMatcher) (bool, error) {
	var ok bool
	err := s.readTx(ctx, func(tx *sql.Tx) error {
		id, err := findSetupToken(ctx, tx, match, s.Now())
		ok = id != 0
		return err
	})
	return ok, err
}

// CompleteSetup atomically checks that no user exists, consumes the setup token accepted
// by match and creates the first user (normally an admin). It fails with
// ErrSetupUnavailable if users exist or no valid token matches. All setup tokens are
// invalidated on success.
func (s *Store) CompleteSetup(ctx context.Context, match TokenMatcher, nu NewUser) (User, error) {
	if err := validateNewUser(nu); err != nil {
		return User{}, err
	}
	var id int64
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		if err := requireNoUsers(ctx, tx); err != nil {
			return err
		}
		now := s.Now()
		tokID, err := findSetupToken(ctx, tx, match, now)
		if err != nil {
			return err
		}
		if tokID == 0 {
			return ErrSetupUnavailable
		}
		if _, err := tx.ExecContext(ctx, `UPDATE setup_tokens SET used_at = ? WHERE id = ?`, fmtTime(now), tokID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM setup_tokens WHERE id <> ?`, tokID); err != nil {
			return err
		}
		id, err = insertUser(ctx, tx, nu, now)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return s.GetUser(ctx, id)
}

func requireNoUsers(ctx context.Context, tx *sql.Tx) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrSetupUnavailable
	}
	return nil
}

// findSetupToken returns the id of the active token accepted by match, or 0. Every active
// token is passed to match so the work done does not depend on which one matches.
func findSetupToken(ctx context.Context, tx *sql.Tx, match TokenMatcher, now time.Time) (int64, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, token_hash FROM setup_tokens
		WHERE used_at IS NULL AND expires_at > ?`, fmtTime(now))
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var found int64
	for rows.Next() {
		var id int64
		var h []byte
		if err := rows.Scan(&id, &h); err != nil {
			return 0, err
		}
		if match(h) && found == 0 {
			found = id
		}
	}
	return found, rows.Err()
}
