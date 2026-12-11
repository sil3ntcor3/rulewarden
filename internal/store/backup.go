package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// emptySessions deletes every session from the database copy at path, overwriting the
// freed pages and leaving the file in rollback-journal mode (no -wal/-shm companions).
func emptySessions(ctx context.Context, path string) error {
	u := url.URL{Scheme: "file", Path: path, RawQuery: "_pragma=secure_delete(1)&_pragma=journal_mode(DELETE)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return fmt.Errorf("store: backup: open copy: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `DELETE FROM sessions`); err != nil {
		_ = db.Close()
		return fmt.Errorf("store: backup: empty sessions: %w", err)
	}
	if err := db.Close(); err != nil {
		return fmt.Errorf("store: backup: close copy: %w", err)
	}
	return nil
}

// CheckBackupFile opens the database at path read-only, requires PRAGMA integrity_check
// to report exactly "ok", and returns its schema version (highest applied migration).
// It never migrates or writes, and closes the file before returning. Errors wrap
// ErrInvalid.
func CheckBackupFile(ctx context.Context, path string) (int, error) {
	if path == "" || strings.ContainsAny(path, "?#") {
		return 0, fmt.Errorf("%w: invalid database path %q", ErrInvalid, path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	u := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return 0, fmt.Errorf("%w: open backup: %v", ErrInvalid, err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	rows, err := db.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return 0, fmt.Errorf("%w: integrity check: %v", ErrInvalid, err)
	}
	var results []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("%w: integrity check: %v", ErrInvalid, err)
		}
		results = append(results, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, fmt.Errorf("%w: integrity check: %v", ErrInvalid, err)
	}
	_ = rows.Close()
	if len(results) != 1 || results[0] != "ok" {
		return 0, fmt.Errorf("%w: integrity check failed: %s", ErrInvalid, strings.Join(results, "; "))
	}

	var v sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil {
		return 0, fmt.Errorf("%w: read schema version: %v", ErrInvalid, err)
	}
	return int(v.Int64), nil
}

// Backup writes a consistent, compacted copy of the database to destPath using
// VACUUM INTO, with the sessions table emptied, so a restore never brings back live
// sessions. destPath must not exist. The file is made readable by its owner only,
// because it contains password hashes and encrypted TOTP secrets (threat model I3).
// On any error after the copy starts, destPath is removed.
func (s *Store) Backup(ctx context.Context, destPath string) (err error) {
	if destPath == "" {
		return fmt.Errorf("%w: empty backup path", ErrInvalid)
	}
	if _, err := os.Lstat(destPath); err == nil {
		return fmt.Errorf("%w: backup destination %s already exists", ErrInvalid, destPath)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("store: backup: %w", err)
	}
	// Run on the writer connection: VACUUM INTO is not allowed on query_only readers,
	// and it gives a snapshot that includes every committed write.
	defer func() {
		if err != nil {
			_ = os.Remove(destPath)
			_ = os.Remove(destPath + "-wal")
			_ = os.Remove(destPath + "-shm")
			_ = os.Remove(destPath + "-journal")
		}
	}()
	if _, err := s.w.ExecContext(ctx, `VACUUM INTO ?`, destPath); err != nil {
		return fmt.Errorf("store: backup: %w", err)
	}
	if err := emptySessions(ctx, destPath); err != nil {
		return err
	}
	if err := os.Chmod(destPath, 0o600); err != nil {
		return fmt.Errorf("store: backup chmod: %w", err)
	}
	return nil
}

// BackupFileHasPending reports whether the database copy at path, opened read-only,
// holds an apply that is still pending. Backup uses it to prove the snapshot it took
// carries no unconfirmed apply.
func BackupFileHasPending(ctx context.Context, path string) (bool, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	u := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return false, fmt.Errorf("store: open backup copy: %w", err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM applies WHERE outcome = ?`, string(OutcomePending)).Scan(&n); err != nil {
		return false, fmt.Errorf("store: check backup copy: %w", err)
	}
	return n > 0, nil
}
