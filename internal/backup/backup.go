// Package backup builds the rulewarden backup archive from web's database and the
// executor's confirmed state. Nothing is written to the output until every check has passed.
package backup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/archive"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// Errors returned by Create.
var (
	ErrPending     = errors.New("an apply or hook repair is in progress")
	ErrChanged     = errors.New("state changed during backup, run it again")
	ErrOldExecutor = errors.New("the executor does not support backups (it is older than this web service): upgrade it first")
)

// Exporter reads the executor's confirmed state.
type Exporter interface {
	ExportState(ctx context.Context) (*executor.ExportState, error)
}

// Deps are the inputs of Create.
type Deps struct {
	Store   *store.Store
	Exec    Exporter
	Version string
	TempDir string           // where the database copy goes; the CLI passes cfg.DataDir
	Now     func() time.Time // default time.Now

	afterPendingCheck func() // test hook: runs between the pending check and the snapshot
}

const retry = "confirm it or roll it back, then run the backup again"

func pendingErr(what string) error {
	if what == "" {
		what = "pending"
	}
	return fmt.Errorf("%w: %s; %s", ErrPending, what, retry)
}

func export(ctx context.Context, e Exporter) (*executor.ExportState, error) {
	st, err := e.ExportState(ctx)
	if err != nil {
		if executor.IsUnknownOp(err) {
			return nil, ErrOldExecutor
		}
		return nil, fmt.Errorf("read executor state: %w", err)
	}
	return st, nil
}

// Create writes one backup archive to w. It writes nothing to w unless the whole archive
// can be produced.
func Create(ctx context.Context, d Deps, w io.Writer) (*archive.Manifest, error) {
	now := d.Now
	if now == nil {
		now = time.Now
	}
	first, err := export(ctx, d.Exec)
	if err != nil {
		return nil, err
	}
	if first.Pending {
		return nil, pendingErr(first.PendingWhat)
	}
	switch ap, err := d.Store.PendingApply(ctx); {
	case err == nil:
		return nil, pendingErr("apply " + ap.ApplyID)
	case !errors.Is(err, store.ErrNotFound):
		return nil, fmt.Errorf("check pending apply: %w", err)
	}

	if d.afterPendingCheck != nil {
		d.afterPendingCheck()
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	tmp := filepath.Join(d.TempDir, ".backup-"+hex.EncodeToString(rnd[:])+".db")
	defer func() { _ = os.Remove(tmp) }()
	if err := d.Store.Backup(ctx, tmp); err != nil {
		return nil, fmt.Errorf("copy database: %w", err)
	}
	// An apply may have started after the check above and before the snapshot.
	switch pending, err := store.BackupFileHasPending(ctx, tmp); {
	case err != nil:
		return nil, fmt.Errorf("check database copy: %w", err)
	case pending:
		return nil, pendingErr("an apply started during the backup")
	}
	schema, err := d.Store.SchemaVersion(ctx)
	if err != nil {
		return nil, fmt.Errorf("schema version: %w", err)
	}

	second, err := export(ctx, d.Exec)
	if err != nil {
		return nil, err
	}
	if second.Pending || second.StateHash != first.StateHash || second.LatestOutcome != first.LatestOutcome {
		return nil, ErrChanged
	}

	members := []archive.Member{{Name: archive.MemberDB, Open: func() (io.ReadCloser, error) { return os.Open(tmp) }}} //nolint:gosec // our own temp file
	if first.HasConfirmed {
		members = append(members, strMember(archive.MemberLastConfirmed, first.LastConfirmed))
	}
	members = append(members, strMember(archive.MemberOutcomes, first.OutcomesJSON))
	return archive.Write(w, archive.Manifest{
		CreatedAt: now().UTC(), RulewardenVersion: d.Version, SchemaVersion: schema,
	}, members)
}

func strMember(name, s string) archive.Member {
	return archive.Member{Name: name, Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(s)), nil }}
}
