package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// DriftResolution is what happened to a detected drift.
type DriftResolution string

// Drift resolutions. Only open events can be resolved.
const (
	DriftOpen      DriftResolution = "open"
	DriftAdopted   DriftResolution = "adopted"
	DriftDiscarded DriftResolution = "discarded"
	DriftRepaired  DriftResolution = "repaired"
	DriftIgnored   DriftResolution = "ignored"
	DriftCleared   DriftResolution = "cleared" // the live ruleset matched the last confirmed version again
)

// DriftEvent is a detected difference between the live ruleset and the last confirmed
// version.
type DriftEvent struct {
	ID         int64
	DetectedAt time.Time
	Scope      string // e.g. "filter/INPUT", "hook", "persistence"
	DiffText   string
	Resolution DriftResolution
	ResolvedBy int64
	ResolvedAt time.Time
	VersionID  int64 // version the drift was resolved into (adopt; for an overwrite notice, the version that superseded it), 0 otherwise
}

// DriftFilter selects drift events.
type DriftFilter struct {
	OpenOnly bool
	Limit    int // default 50, max 500
	Offset   int
}

const driftColumns = `id, detected_at, scope, diff_text, resolution, resolved_by, resolved_at, version_id`

func scanDrift(sc rowScanner) (DriftEvent, error) {
	var (
		d                 DriftEvent
		detected, res     string
		resolvedAt        sql.NullString
		resolvedBy, verID sql.NullInt64
	)
	if err := sc.Scan(&d.ID, &detected, &d.Scope, &d.DiffText, &res, &resolvedBy, &resolvedAt, &verID); err != nil {
		return DriftEvent{}, notFound(err)
	}
	d.Resolution, d.ResolvedBy, d.VersionID = DriftResolution(res), resolvedBy.Int64, verID.Int64
	var ts timeScanner
	ts.req(&d.DetectedAt, detected)
	ts.opt(&d.ResolvedAt, resolvedAt)
	return d, ts.err
}

// InsertDriftEvent records a newly detected drift.
func (s *Store) InsertDriftEvent(ctx context.Context, scope, diff string) (DriftEvent, error) {
	if scope == "" {
		return DriftEvent{}, fmt.Errorf("%w: empty drift scope", ErrInvalid)
	}
	res, err := s.w.ExecContext(ctx, `INSERT INTO drift_events (detected_at, scope, diff_text) VALUES (?, ?, ?)`,
		fmtTime(s.Now()), scope, diff)
	if err != nil {
		return DriftEvent{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return DriftEvent{}, err
	}
	return s.GetDriftEvent(ctx, id)
}

// GetDriftEvent returns one drift event.
func (s *Store) GetDriftEvent(ctx context.Context, id int64) (DriftEvent, error) {
	return scanDrift(s.r.QueryRowContext(ctx, `SELECT `+driftColumns+` FROM drift_events WHERE id = ?`, id))
}

// ListDriftEvents returns drift events, newest first.
func (s *Store) ListDriftEvents(ctx context.Context, f DriftFilter) ([]DriftEvent, error) {
	limit, offset := pageBounds(f.Limit, f.Offset, 50, 500)
	q := `SELECT ` + driftColumns + ` FROM drift_events`
	args := []any{}
	if f.OpenOnly {
		q += ` WHERE resolution = ?`
		args = append(args, string(DriftOpen))
	}
	rows, err := s.r.QueryContext(ctx, q+` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DriftEvent
	for rows.Next() {
		d, err := scanDrift(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ResolveDriftEvent closes an open drift event. versionID links an adopted drift to the
// version it was recorded as (0 for none). It returns ErrConflict if the event is not open.
func (s *Store) ResolveDriftEvent(ctx context.Context, id int64, resolution DriftResolution, by, versionID int64) error {
	switch resolution {
	case DriftAdopted, DriftDiscarded, DriftRepaired, DriftIgnored, DriftCleared:
	default:
		return fmt.Errorf("%w: drift resolution %q", ErrInvalid, resolution)
	}
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		var cur string
		if err := tx.QueryRowContext(ctx, `SELECT resolution FROM drift_events WHERE id = ?`, id).Scan(&cur); err != nil {
			return notFound(err)
		}
		if DriftResolution(cur) != DriftOpen {
			return fmt.Errorf("%w: drift event %d is already %s", ErrConflict, id, cur)
		}
		_, err := tx.ExecContext(ctx, `UPDATE drift_events SET resolution = ?, resolved_by = ?, resolved_at = ?,
			version_id = ? WHERE id = ?`, string(resolution), nullID(by), fmtTime(s.Now()), nullID(versionID), id)
		return err
	})
}

// UpdateDriftDiff replaces the diff of an open drift event (the drift grew or shrank between
// scans). It returns ErrConflict if the event is no longer open.
func (s *Store) UpdateDriftDiff(ctx context.Context, id int64, diff string) error {
	res, err := s.w.ExecContext(ctx, `UPDATE drift_events SET diff_text = ? WHERE id = ? AND resolution = ?`, diff, id, string(DriftOpen))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		if _, err := s.GetDriftEvent(ctx, id); err != nil {
			return err
		}
		return fmt.Errorf("%w: drift event %d is not open", ErrConflict, id)
	}
	return nil
}
