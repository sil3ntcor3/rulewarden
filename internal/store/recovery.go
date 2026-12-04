package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// RecoveryCode is a stored (hashed) 2FA recovery code.
type RecoveryCode struct {
	ID       int64
	UserID   int64
	CodeHash string
	UsedAt   time.Time
}

func replaceRecoveryCodes(ctx context.Context, tx *sql.Tx, userID int64, hashes []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, h := range hashes {
		if h == "" {
			return fmt.Errorf("%w: empty recovery code hash", ErrInvalid)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)`, userID, h); err != nil {
			return err
		}
	}
	return nil
}

// ReplaceRecoveryCodes atomically replaces all of a user's recovery codes with hashes.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID int64, hashes []string) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = ?`, userID).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		return replaceRecoveryCodes(ctx, tx, userID, hashes)
	})
}

// UnusedRecoveryCodes returns a user's recovery codes that have not been used.
func (s *Store) UnusedRecoveryCodes(ctx context.Context, userID int64) ([]RecoveryCode, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT id, user_id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RecoveryCode
	for rows.Next() {
		var rc RecoveryCode
		if err := rows.Scan(&rc.ID, &rc.UserID, &rc.CodeHash); err != nil {
			return nil, err
		}
		out = append(out, rc)
	}
	return out, rows.Err()
}

// UseRecoveryCode marks a recovery code as used. It returns false if the code was already
// used (or does not exist), so a code can be redeemed at most once even under races.
func (s *Store) UseRecoveryCode(ctx context.Context, id int64) (bool, error) {
	res, err := s.w.ExecContext(ctx, `UPDATE recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL`,
		fmtTime(s.Now()), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
