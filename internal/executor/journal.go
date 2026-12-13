package executor

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// Pending is the journal entry for an apply awaiting confirmation. It is written and fsynced
// before the kernel is touched, so a crash at any point leaves enough information to roll back.
type Pending struct {
	rollbackOnly bool              // a failed rollback can only be retried, never confirmed
	SetStages    map[string]string `json:"set_stages,omitempty"`
	ApplyID      string            `json:"apply_id"`
	Actor        string            `json:"actor"`
	Started      time.Time         `json:"started"`
	Deadline     time.Time         `json:"deadline"`
	ChangeSet    rules.ChangeSet   `json:"change_set"`
	BaseText     string            `json:"base_text"`  // S0: full iptables-save (no counters) before apply
	Phase1       string            `json:"phase1"`     // apply payload
	Phase2       string            `json:"phase2"`     // chain deletions after confirm
	Rollback     string            `json:"rollback"`   // pre-validated plain rollback payload (R0)
	Rollback2    string            `json:"rollback2"`  // -X for chains the apply created (after R0)
	AfterText    string            `json:"after_text"` // B: observed state right after apply ("" until applied)
}

// RepairRecord is the journal entry for a hook repair in progress. It is written before the
// kernel is touched and deleted after verification; one left over at start-up means the
// executor stopped mid-repair.
type RepairRecord struct {
	Started    time.Time `json:"started"`
	Actor      string    `json:"actor"`
	Hooks      []string  `json:"hooks"`       // hooks.Ref strings being repaired
	BeforeText string    `json:"before_text"` // the touched parent chains before the repair
}

// Journal persists Pending (and RepairRecord) atomically in a directory.
type Journal struct{ Dir string }

func (j Journal) path() string { return filepath.Join(j.Dir, "pending.json") }

// Write stores p atomically: temp file, fsync, rename, fsync directory.
func (j Journal) Write(p *Pending) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return writeFileAtomic(j.path(), b, 0o600)
}

// Read returns the pending entry, or nil if none exists.
func (j Journal) Read() (*Pending, error) {
	b, err := os.ReadFile(j.path())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p Pending
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("corrupt journal %s: %w", j.path(), err)
	}
	return &p, nil
}

// Delete removes the pending entry (durably).
func (j Journal) Delete() error {
	err := os.Remove(j.path())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(j.Dir)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the executor's own state directory, not user input
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (j Journal) repairPath() string { return filepath.Join(j.Dir, "repair.json") }

// WriteRepair stores r atomically.
func (j Journal) WriteRepair(r *RepairRecord) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeFileAtomic(j.repairPath(), b, 0o600)
}

// ReadRepair returns the repair record, or nil if none exists.
func (j Journal) ReadRepair() (*RepairRecord, error) {
	b, err := os.ReadFile(j.repairPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r RepairRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("corrupt journal %s: %w", j.repairPath(), err)
	}
	return &r, nil
}

// DeleteRepair removes the repair record (durably).
func (j Journal) DeleteRepair() error {
	err := os.Remove(j.repairPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(j.Dir)
}
