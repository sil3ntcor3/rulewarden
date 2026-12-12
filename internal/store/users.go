package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Role names as stored in users.role. The auth package defines the typed Role and its
// ordering; the store only needs to know which value is "admin" for the last-admin guard.
const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleAdmin    = "admin"
)

func validRole(r string) bool {
	return r == RoleViewer || r == RoleOperator || r == RoleAdmin
}

// User is a row of the users table.
type User struct {
	ID                 int64
	Username           string
	PasswordHash       string
	Role               string
	TOTPSecretEnc      []byte // AES-GCM sealed TOTP secret; nil when not enrolled
	TOTPPendingEnc     []byte // sealed secret of an enrolment that is not yet confirmed
	TOTPEnabled        bool
	TOTPLastStep       int64 // last accepted TOTP time-step (replay protection)
	Require2FA         bool
	MustChangePassword bool
	FailedLogins       int // consecutive failures since the last success or lockout
	LockoutCount       int // lockouts since the last successful login (drives escalation)
	LockedUntil        time.Time
	Disabled           bool
	LastLoginAt        time.Time
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// LockedAt reports whether the account is temporarily locked at now.
func (u User) LockedAt(now time.Time) bool {
	return !u.LockedUntil.IsZero() && now.Before(u.LockedUntil)
}

// Active reports whether the user is enabled. Temporary lockouts do not count.
func (u User) Active() bool { return !u.Disabled }

// NewUser holds the fields needed to create a user.
type NewUser struct {
	Username           string
	PasswordHash       string
	Role               string
	Require2FA         bool
	MustChangePassword bool
}

const userColumns = `id, username, password_hash, role, totp_secret_enc, totp_pending_enc,
	totp_enabled, totp_last_step, require_2fa, must_change_password, failed_logins,
	lockout_count, locked_until, disabled, last_login_at, created_at, updated_at`

func scanUser(sc rowScanner) (User, error) {
	var (
		u                       User
		lockedUntil, lastLogin  sql.NullString
		createdAt, updatedAt    string
		totpOn, req2fa, mustChg int
		disabled                int
		totpSecret, totpPending []byte
	)
	err := sc.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &totpSecret, &totpPending,
		&totpOn, &u.TOTPLastStep, &req2fa, &mustChg, &u.FailedLogins,
		&u.LockoutCount, &lockedUntil, &disabled, &lastLogin, &createdAt, &updatedAt)
	if err != nil {
		return User{}, notFound(err)
	}
	u.TOTPSecretEnc, u.TOTPPendingEnc = totpSecret, totpPending
	u.TOTPEnabled, u.Require2FA, u.MustChangePassword, u.Disabled = totpOn == 1, req2fa == 1, mustChg == 1, disabled == 1
	var ts timeScanner
	ts.opt(&u.LockedUntil, lockedUntil)
	ts.opt(&u.LastLoginAt, lastLogin)
	ts.req(&u.CreatedAt, createdAt)
	ts.req(&u.UpdatedAt, updatedAt)
	return u, ts.err
}

// MaxUsernameLength is the longest username, in characters (Unicode code points). The setup and
// user forms use the same maxlength.
const MaxUsernameLength = 64

// validateNewUser checks the invariants of a NewUser.
func validateNewUser(nu NewUser) error {
	if strings.TrimSpace(nu.Username) == "" || nu.Username != strings.TrimSpace(nu.Username) {
		return fmt.Errorf("%w: username must be non-empty without surrounding spaces", ErrInvalid)
	}
	if utf8.RuneCountInString(nu.Username) > MaxUsernameLength {
		return fmt.Errorf("%w: username is longer than %d characters", ErrInvalid, MaxUsernameLength)
	}
	if nu.PasswordHash == "" {
		return fmt.Errorf("%w: empty password hash", ErrInvalid)
	}
	if !validRole(nu.Role) {
		return fmt.Errorf("%w: role %q", ErrInvalid, nu.Role)
	}
	return nil
}

func insertUser(ctx context.Context, tx *sql.Tx, nu NewUser, now time.Time) (int64, error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO users
		(username, password_hash, role, require_2fa, must_change_password, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		nu.Username, nu.PasswordHash, nu.Role, boolInt(nu.Require2FA), boolInt(nu.MustChangePassword),
		fmtTime(now), fmtTime(now))
	if err != nil {
		if isUniqueViolation(err) {
			return 0, ErrUsernameTaken
		}
		return 0, err
	}
	return res.LastInsertId()
}

// CreateUser inserts a user and returns it. Usernames are unique case-insensitively.
func (s *Store) CreateUser(ctx context.Context, nu NewUser) (User, error) {
	if err := validateNewUser(nu); err != nil {
		return User{}, err
	}
	var id int64
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		var err error
		id, err = insertUser(ctx, tx, nu, s.Now())
		return err
	})
	if err != nil {
		return User{}, err
	}
	return s.GetUser(ctx, id)
}

// GetUser returns the user with the given id.
func (s *Store) GetUser(ctx context.Context, id int64) (User, error) {
	return scanUser(s.r.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id))
}

// GetUserByUsername looks a user up case-insensitively.
func (s *Store) GetUserByUsername(ctx context.Context, username string) (User, error) {
	return scanUser(s.r.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE username = ?`, username))
}

// ListUsers returns all users ordered by username.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+userColumns+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountUsers returns the number of users (enabled or not).
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// CountActiveAdmins returns the number of enabled admins.
func (s *Store) CountActiveAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = ? AND disabled = 0`, RoleAdmin).Scan(&n)
	return n, err
}

// guardLastAdmin returns ErrLastAdmin if user id is an active admin and no other active
// admin exists. It must run inside the write transaction that makes the change.
func guardLastAdmin(ctx context.Context, tx *sql.Tx, id int64) error {
	var role string
	var disabled int
	err := tx.QueryRowContext(ctx, `SELECT role, disabled FROM users WHERE id = ?`, id).Scan(&role, &disabled)
	if err != nil {
		return notFound(err)
	}
	if role != RoleAdmin || disabled == 1 {
		return nil
	}
	var others int
	err = tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM users WHERE role = ? AND disabled = 0 AND id <> ?`, RoleAdmin, id).Scan(&others)
	if err != nil {
		return err
	}
	if others == 0 {
		return ErrLastAdmin
	}
	return nil
}

// SetUserRole changes a user's role. Demoting the last active admin fails with
// ErrLastAdmin; the check and the update happen in one serialised transaction.
func (s *Store) SetUserRole(ctx context.Context, id int64, role string) error {
	if !validRole(role) {
		return fmt.Errorf("%w: role %q", ErrInvalid, role)
	}
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		if role != RoleAdmin {
			if err := guardLastAdmin(ctx, tx, id); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE users SET role = ?, updated_at = ? WHERE id = ?`,
			role, fmtTime(s.Now()), id)
		if err != nil {
			return err
		}
		return wantOneRow(res)
	})
}

// SetUserDisabled enables or disables a user. Disabling the last active admin fails with
// ErrLastAdmin. Disabling also deletes the user's sessions.
func (s *Store) SetUserDisabled(ctx context.Context, id int64, disabled bool) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		if disabled {
			if err := guardLastAdmin(ctx, tx, id); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE users SET disabled = ?, updated_at = ? WHERE id = ?`,
			boolInt(disabled), fmtTime(s.Now()), id)
		if err != nil {
			return err
		}
		if err := wantOneRow(res); err != nil {
			return err
		}
		if disabled {
			_, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id)
		}
		return err
	})
}

// DeleteUser deletes a user together with their sessions, recovery codes and draft. It
// fails with ErrLastAdmin for the last active admin and with ErrUserHasVersions if the
// user authored any version (disable them instead).
func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		if err := guardLastAdmin(ctx, tx, id); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM versions WHERE author_id = ?`, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrUserHasVersions
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
		if err != nil {
			return err
		}
		return wantOneRow(res)
	})
}

// SetPasswordHash stores a new password hash and the must-change-password flag.
func (s *Store) SetPasswordHash(ctx context.Context, id int64, hash string, mustChange bool) error {
	if hash == "" {
		return fmt.Errorf("%w: empty password hash", ErrInvalid)
	}
	return s.execOne(ctx, `UPDATE users SET password_hash = ?, must_change_password = ?, updated_at = ? WHERE id = ?`,
		hash, boolInt(mustChange), fmtTime(s.Now()), id)
}

// SetRequire2FA sets whether the user must have TOTP enabled.
func (s *Store) SetRequire2FA(ctx context.Context, id int64, require bool) error {
	return s.execOne(ctx, `UPDATE users SET require_2fa = ?, updated_at = ? WHERE id = ?`,
		boolInt(require), fmtTime(s.Now()), id)
}

// SetTOTPPending stores the sealed secret of a TOTP enrolment that still needs to be
// confirmed with a valid code. It does not affect an already enabled TOTP secret.
func (s *Store) SetTOTPPending(ctx context.Context, id int64, sealed []byte) error {
	return s.execOne(ctx, `UPDATE users SET totp_pending_enc = ?, updated_at = ? WHERE id = ?`,
		sealed, fmtTime(s.Now()), id)
}

// EnableTOTP makes sealed the active TOTP secret, clears the pending enrolment, records
// lastStep as the last accepted time-step and replaces the recovery codes with
// recoveryHashes, all in one transaction.
func (s *Store) EnableTOTP(ctx context.Context, id int64, sealed []byte, lastStep int64, recoveryHashes []string) error {
	if len(sealed) == 0 {
		return fmt.Errorf("%w: empty TOTP secret", ErrInvalid)
	}
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret_enc = ?, totp_pending_enc = NULL,
			totp_enabled = 1, totp_last_step = ?, updated_at = ? WHERE id = ?`,
			sealed, lastStep, fmtTime(s.Now()), id)
		if err != nil {
			return err
		}
		if err := wantOneRow(res); err != nil {
			return err
		}
		return replaceRecoveryCodes(ctx, tx, id, recoveryHashes)
	})
}

// DisableTOTP removes the user's TOTP secret, any pending enrolment and all recovery codes.
func (s *Store) DisableTOTP(ctx context.Context, id int64) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret_enc = NULL, totp_pending_enc = NULL,
			totp_enabled = 0, totp_last_step = 0, updated_at = ? WHERE id = ?`, fmtTime(s.Now()), id)
		if err != nil {
			return err
		}
		if err := wantOneRow(res); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, id)
		return err
	})
}

// AdvanceTOTPStep atomically records step as the last accepted TOTP time-step if it is
// strictly greater than the stored one. It returns false when the step (or a later one)
// was already used, which callers must treat as a replayed code.
func (s *Store) AdvanceTOTPStep(ctx context.Context, id int64, step int64) (bool, error) {
	res, err := s.w.ExecContext(ctx,
		`UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_enabled = 1 AND totp_last_step < ?`,
		step, id, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// LockoutPolicy configures per-account lockout. After Threshold consecutive failures the
// account is locked for Base; each further lockout (before a successful login) doubles the
// duration, capped at Max.
type LockoutPolicy struct {
	Threshold int
	Base      time.Duration
	Max       time.Duration
}

// Duration returns the lock duration of the n-th consecutive lockout (n >= 1).
func (p LockoutPolicy) Duration(n int) time.Duration {
	d := p.Base
	for i := 1; i < n && d < p.Max; i++ {
		d *= 2
	}
	if p.Max > 0 && d > p.Max {
		d = p.Max
	}
	return d
}

// LoginFailure is the result of RecordLoginFailure.
type LoginFailure struct {
	FailedLogins int       // consecutive failures after this one (0 right after a lockout)
	Locked       bool      // this failure triggered a lockout
	LockedUntil  time.Time // set when Locked
	LockoutCount int       // lockouts since the last success
}

// RecordLoginFailure counts a failed login for user id and, when the policy threshold is
// reached, locks the account. The read-modify-write is one serialised transaction.
func (s *Store) RecordLoginFailure(ctx context.Context, id int64, p LockoutPolicy) (LoginFailure, error) {
	if p.Threshold <= 0 || p.Base <= 0 {
		return LoginFailure{}, fmt.Errorf("%w: lockout policy %+v", ErrInvalid, p)
	}
	var out LoginFailure
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		var failed, lockouts int
		err := tx.QueryRowContext(ctx, `SELECT failed_logins, lockout_count FROM users WHERE id = ?`, id).
			Scan(&failed, &lockouts)
		if err != nil {
			return notFound(err)
		}
		now := s.Now()
		failed++
		var lockedUntil any
		if failed >= p.Threshold {
			lockouts++
			out.Locked = true
			out.LockedUntil = now.Add(p.Duration(lockouts))
			lockedUntil = fmtTime(out.LockedUntil)
			failed = 0
		}
		out.FailedLogins, out.LockoutCount = failed, lockouts
		_, err = tx.ExecContext(ctx, `UPDATE users SET failed_logins = ?, lockout_count = ?,
			locked_until = COALESCE(?, locked_until) WHERE id = ?`, failed, lockouts, lockedUntil, id)
		return err
	})
	return out, err
}

// RecordLoginSuccess resets the failure and lockout counters and records the login time.
func (s *Store) RecordLoginSuccess(ctx context.Context, id int64) error {
	return s.execOne(ctx, `UPDATE users SET failed_logins = 0, lockout_count = 0, locked_until = NULL,
		last_login_at = ? WHERE id = ?`, fmtTime(s.Now()), id)
}

// UnlockUser clears a lockout and all failure counters (admin action).
func (s *Store) UnlockUser(ctx context.Context, id int64) error {
	return s.execOne(ctx, `UPDATE users SET failed_logins = 0, lockout_count = 0, locked_until = NULL,
		updated_at = ? WHERE id = ?`, fmtTime(s.Now()), id)
}

// isUniqueViolation reports whether err is a SQLite UNIQUE or PRIMARY KEY constraint error.
func isUniqueViolation(err error) bool {
	var coder interface{ Code() int }
	if errors.As(err, &coder) {
		// SQLITE_CONSTRAINT_UNIQUE (2067) and SQLITE_CONSTRAINT_PRIMARYKEY (1555).
		return coder.Code() == 2067 || coder.Code() == 1555
	}
	return false
}
