package executor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/sil3ntcor3/rulewarden/internal/archive"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// ErrStateDirLocked means another process (a running executor, or another restore) holds the
// state directory lock.
var ErrStateDirLocked = errors.New("the executor is running: stop the stack first (docker compose down)")

// ErrStateNotEmpty means the state directory already holds confirmed state or outcomes.
var ErrStateNotEmpty = errors.New("the executor's state directory already holds data: pass --replace to overwrite it")

// ErrJournalPresent means an unconfirmed apply or hook repair is journalled; restoring over it
// would discard the only record needed to roll the kernel back.
var ErrJournalPresent = errors.New("an unconfirmed apply or hook repair is journalled in the state directory: run `docker compose run --rm executor rollback-pending` first")

// maxOutcomesBytes bounds the outcomes file a restore will accept.
const maxOutcomesBytes = 64 << 20

// LockStateDir takes an exclusive, non-blocking flock on dir/.lock (created 0600). It returns
// ErrStateDirLocked when the lock is held. The lock is released by the returned function, or
// by the kernel when the process exits.
func LockStateDir(dir string) (release func(), err error) {
	f, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // the executor's own state directory
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // fd fits in int
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrStateDirLocked
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil // closing drops the flock
}

func fileExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// RestoreState restores the executor's own state files (last-confirmed.rules, outcomes.json)
// from a backup archive read from r. It runs offline: it never touches the kernel, the boot
// file or the journal. The archive is fully verified and its content validated before any file
// in stateDir is written or removed.
func RestoreState(stateDir string, r io.Reader, replace bool) (*archive.Manifest, error) {
	release, err := LockStateDir(stateDir)
	if err != nil {
		return nil, err
	}
	defer release()

	for _, name := range []string{"pending.json", "repair.json"} {
		if ok, err := fileExists(filepath.Join(stateDir, name)); err != nil {
			return nil, err
		} else if ok {
			return nil, ErrJournalPresent
		}
	}
	confirmedPath := filepath.Join(stateDir, "last-confirmed.rules")
	outcomesPath := filepath.Join(stateDir, "outcomes.json")
	if !replace {
		for _, p := range []string{confirmedPath, outcomesPath} {
			if ok, err := fileExists(p); err != nil {
				return nil, err
			} else if ok {
				return nil, ErrStateNotEmpty
			}
		}
	}

	x, err := archive.Extract(r, stateDir, archive.MemberLastConfirmed, archive.MemberOutcomes)
	if err != nil {
		return nil, err
	}
	defer x.Remove()

	var confirmed, outcomes []byte
	if p, ok := x.Files[archive.MemberLastConfirmed]; ok {
		if confirmed, err = os.ReadFile(p); err != nil { //nolint:gosec // temp file Extract just created in the state directory
			return nil, err
		}
		if _, err := rules.ParseLive(string(confirmed)); err != nil {
			return nil, fmt.Errorf("archive: last-confirmed.rules is not a valid ruleset: %w", err)
		}
	}
	if p, ok := x.Files[archive.MemberOutcomes]; ok {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if fi.Size() > maxOutcomesBytes {
			return nil, fmt.Errorf("archive: outcomes.json is larger than %d MiB", maxOutcomesBytes>>20)
		}
		if outcomes, err = os.ReadFile(p); err != nil { //nolint:gosec // temp file Extract just created in the state directory
			return nil, err
		}
		var o []Outcome
		if err := json.Unmarshal(outcomes, &o); err != nil {
			return nil, fmt.Errorf("archive: outcomes.json is not valid: %w", err)
		}
	}

	// Everything validated; from here on we write. last-confirmed first: a failure between the
	// two leaves a confirmed state with older outcomes, which is harmless.
	for _, f := range []struct {
		path string
		data []byte
		has  bool
	}{
		{confirmedPath, confirmed, x.Files[archive.MemberLastConfirmed] != ""},
		{outcomesPath, outcomes, x.Files[archive.MemberOutcomes] != ""},
	} {
		switch {
		case f.has:
			if err := writeFileAtomic(f.path, f.data, 0o600); err != nil {
				return nil, err
			}
		case replace:
			// Absent from the archive: do not leave a stale file from the previous state.
			if err := os.Remove(f.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
	}
	if err := syncDir(stateDir); err != nil {
		return nil, err
	}
	m := x.Manifest
	return &m, nil
}
