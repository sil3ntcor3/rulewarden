package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// Backup writes a consistent, compacted copy of the database to destPath using
// VACUUM INTO. destPath must not exist. The file is made readable by its owner only,
// because it contains password hashes and encrypted TOTP secrets (threat model I3).
func (s *Store) Backup(ctx context.Context, destPath string) error {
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
	if _, err := s.w.ExecContext(ctx, `VACUUM INTO ?`, destPath); err != nil {
		return fmt.Errorf("store: backup: %w", err)
	}
	if err := os.Chmod(destPath, 0o600); err != nil {
		return fmt.Errorf("store: backup chmod: %w", err)
	}
	return nil
}
