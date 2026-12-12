package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/sil3ntcor3/rulewarden/internal/archive"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// Errors returned by RestoreWeb.
var (
	ErrPeerRunning = errors.New("the executor is running: stop the stack first (docker compose down)")
	ErrNotEmpty    = errors.New("the data directory already holds a database: pass --replace to overwrite it")
	ErrTooNew      = errors.New("the archive was made by a newer rulewarden: install that version or newer to restore it")
)

// Peer reports whether the executor is answering on its socket.
type Peer interface {
	Status(ctx context.Context) (*executor.Status, error)
}

const dbName = "rulewarden.db"

// peerStopped returns nil only when the executor is clearly not running: its socket is
// missing or refuses connections. Anything else fails closed with ErrPeerRunning: a status
// reply, an error reply such as "peer not allowed", and also permission denied, a timeout or
// a malformed reply, any of which may come from a running executor.
func peerStopped(ctx context.Context, peer Peer) error {
	_, err := peer.Status(ctx)
	switch {
	case err == nil:
		return ErrPeerRunning
	case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ECONNREFUSED):
		return nil
	default:
		return fmt.Errorf("%w; could not confirm it is stopped: %v", ErrPeerRunning, err)
	}
}

// RestoreWeb puts the web database from the archive on r into dataDir. It refuses while the
// executor may be running (see peerStopped), and refuses to overwrite an
// existing database unless replace is set. The existing database is untouched until every
// check on the archive has passed. It never touches dataDir/tls and restores nothing of the
// executor's state.
func RestoreWeb(ctx context.Context, r io.Reader, dataDir string, replace bool, peer Peer) (*archive.Manifest, error) {
	if err := peerStopped(ctx, peer); err != nil {
		return nil, err
	}
	db := filepath.Join(dataDir, dbName)
	if !replace {
		for _, p := range []string{db, db + "-wal"} {
			if _, err := os.Lstat(p); err == nil {
				return nil, ErrNotEmpty
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("check %s: %w", p, err)
			}
		}
	}
	x, err := archive.Extract(r, dataDir, archive.MemberDB)
	if err != nil {
		return nil, err
	}
	defer x.Remove()
	tmp, ok := x.Files[archive.MemberDB]
	if !ok {
		return nil, fmt.Errorf("%w: no %s member", archive.ErrCorrupt, archive.MemberDB)
	}
	want := x.Manifest.SchemaVersion
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		return nil, err
	}
	if want > latest {
		return nil, fmt.Errorf("%w (archive schema %d, this build supports %d)", ErrTooNew, want, latest)
	}
	got, err := store.CheckBackupFile(ctx, tmp)
	if err != nil {
		return nil, err
	}
	if got != want {
		return nil, fmt.Errorf("%w: database schema %d does not match the manifest's %d", archive.ErrCorrupt, got, want)
	}

	// Every check passed: from here on the old database's journals may go. The rename
	// below replaces rulewarden.db itself atomically.
	if replace {
		for _, p := range []string{db + "-wal", db + "-shm"} {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("remove %s: %w", p, err)
			}
		}
	}
	if err := os.Rename(tmp, db); err != nil {
		return nil, fmt.Errorf("move database into place: %w", err)
	}
	if err := os.Chmod(db, 0o600); err != nil {
		return nil, fmt.Errorf("chmod database: %w", err)
	}
	if err := syncDir(dataDir); err != nil {
		return nil, fmt.Errorf("sync %s: %w", dataDir, err)
	}
	m := x.Manifest
	return &m, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the configured data directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
