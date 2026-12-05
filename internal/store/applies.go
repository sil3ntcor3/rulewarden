package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// ApplyOutcome is the state of an apply.
type ApplyOutcome string

// Apply outcomes. Only pending applies can change outcome.
const (
	OutcomePending    ApplyOutcome = "pending"
	OutcomeConfirmed  ApplyOutcome = "confirmed"
	OutcomeRolledBack ApplyOutcome = "rolled_back"
	OutcomeFailed     ApplyOutcome = "failed"
)

// Apply is a row of the applies table: one apply-and-confirm cycle of a version.
type Apply struct {
	ApplyID         string
	VersionID       int64
	RequestedBy     int64
	RollbackSeconds int
	RequestedAt     time.Time
	Deadline        time.Time
	ConfirmedAt     time.Time
	ConfirmedBy     int64
	RolledBackAt    time.Time
	Outcome         ApplyOutcome
	Reason          string // e.g. "timer", "manual", "executor restart", or the executor's error
}

const applyColumns = `apply_id, version_id, requested_by, rollback_seconds, requested_at, deadline,
	confirmed_at, confirmed_by, rolled_back_at, outcome, reason`

func scanApply(sc rowScanner) (Apply, error) {
	var (
		a                        Apply
		reqBy, confBy            sql.NullInt64
		reqAt, deadline, outcome string
		confAt, rolledAt         sql.NullString
	)
	err := sc.Scan(&a.ApplyID, &a.VersionID, &reqBy, &a.RollbackSeconds, &reqAt, &deadline,
		&confAt, &confBy, &rolledAt, &outcome, &a.Reason)
	if err != nil {
		return Apply{}, notFound(err)
	}
	a.RequestedBy, a.ConfirmedBy, a.Outcome = reqBy.Int64, confBy.Int64, ApplyOutcome(outcome)
	var ts timeScanner
	ts.req(&a.RequestedAt, reqAt)
	ts.req(&a.Deadline, deadline)
	ts.opt(&a.ConfirmedAt, confAt)
	ts.opt(&a.RolledBackAt, rolledAt)
	return a, ts.err
}

// InsertApply records a new pending apply. RequestedAt defaults to now.
func (s *Store) InsertApply(ctx context.Context, a Apply) error {
	if a.ApplyID == "" || a.VersionID == 0 || a.Deadline.IsZero() {
		return fmt.Errorf("%w: apply needs id, version and deadline", ErrInvalid)
	}
	if a.RequestedAt.IsZero() {
		a.RequestedAt = s.Now()
	}
	_, err := s.w.ExecContext(ctx, `INSERT INTO applies
		(apply_id, version_id, requested_by, rollback_seconds, requested_at, deadline, outcome, reason)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ApplyID, a.VersionID, nullID(a.RequestedBy), a.RollbackSeconds, fmtTime(a.RequestedAt),
		fmtTime(a.Deadline), string(OutcomePending), a.Reason)
	if isUniqueViolation(err) {
		return fmt.Errorf("%w: apply %s already exists", ErrConflict, a.ApplyID)
	}
	return err
}

// GetApply returns the apply with the given id.
func (s *Store) GetApply(ctx context.Context, applyID string) (Apply, error) {
	return scanApply(s.r.QueryRowContext(ctx, `SELECT `+applyColumns+` FROM applies WHERE apply_id = ?`, applyID))
}

// PendingApply returns the (single) pending apply, or ErrNotFound if none is pending.
func (s *Store) PendingApply(ctx context.Context) (Apply, error) {
	return scanApply(s.r.QueryRowContext(ctx, `SELECT `+applyColumns+` FROM applies
		WHERE outcome = ? ORDER BY requested_at DESC LIMIT 1`, string(OutcomePending)))
}

// ApplyResult finishes a pending apply.
type ApplyResult struct {
	ApplyID string
	Outcome ApplyOutcome // confirmed, rolled_back or failed
	Reason  string
	By      int64     // confirming user (confirmed only)
	At      time.Time // defaults to now
}

// FinishApply moves a pending apply to its final outcome and sets the matching status on
// its version in the same transaction. It returns ErrConflict if the apply is no longer
// pending and ErrNotFound if it does not exist.
func (s *Store) FinishApply(ctx context.Context, r ApplyResult) error {
	var status VersionStatus
	switch r.Outcome {
	case OutcomeConfirmed:
		status = StatusConfirmed
	case OutcomeRolledBack:
		status = StatusRolledBack
	case OutcomeFailed:
		status = StatusFailed
	default:
		return fmt.Errorf("%w: outcome %q", ErrInvalid, r.Outcome)
	}
	if r.At.IsZero() {
		r.At = s.Now()
	}
	var confAt, confBy, rolledAt any
	switch r.Outcome {
	case OutcomeConfirmed:
		confAt, confBy = fmtTime(r.At), nullID(r.By)
	case OutcomeRolledBack:
		rolledAt = fmtTime(r.At)
	}
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		var outcome string
		var versionID int64
		err := tx.QueryRowContext(ctx, `SELECT outcome, version_id FROM applies WHERE apply_id = ?`, r.ApplyID).
			Scan(&outcome, &versionID)
		if err != nil {
			return notFound(err)
		}
		if ApplyOutcome(outcome) != OutcomePending {
			return fmt.Errorf("%w: apply %s is already %s", ErrConflict, r.ApplyID, outcome)
		}
		_, err = tx.ExecContext(ctx, `UPDATE applies SET outcome = ?, reason = ?, confirmed_at = ?,
			confirmed_by = ?, rolled_back_at = ? WHERE apply_id = ?`,
			string(r.Outcome), r.Reason, confAt, confBy, rolledAt, r.ApplyID)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE versions SET status = ? WHERE id = ?`, string(status), versionID)
		return err
	})
}

// ApplyForVersion returns the most recent apply of a version.
func (s *Store) ApplyForVersion(ctx context.Context, versionID int64) (Apply, error) {
	return scanApply(s.r.QueryRowContext(ctx, `SELECT `+applyColumns+` FROM applies WHERE version_id = ?
		ORDER BY requested_at DESC, apply_id DESC LIMIT 1`, versionID))
}
