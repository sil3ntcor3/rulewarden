package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ToolEditStatus is where a recorded tool-owned edit stands.
type ToolEditStatus string

// Tool edit statuses.
const (
	ToolEditPending     ToolEditStatus = "pending"     // the apply is not confirmed yet
	ToolEditWatching    ToolEditStatus = "watching"    // confirmed; scans check it against the live chain
	ToolEditOverwritten ToolEditStatus = "overwritten" // the tool undid it
	ToolEditDismissed   ToolEditStatus = "dismissed"   // the operator dismissed the notice
	ToolEditSuperseded  ToolEditStatus = "superseded"  // newer versions took over or undid all of it
)

func (st ToolEditStatus) valid() bool {
	switch st {
	case ToolEditPending, ToolEditWatching, ToolEditOverwritten, ToolEditDismissed, ToolEditSuperseded:
		return true
	}
	return false
}

// ToolEdit is one owner's edit to one chain made by a version. Before and After are the
// whole chain, Added and Removed the tool-owned rules the edit added and removed, all as
// canonical rule lines. A newer confirmed version that takes over or undoes some of those
// rules reduces Added and Removed (and After with them, see ToolEditReduction): they hold
// what is still the edit's to watch.
type ToolEdit struct {
	ID, VersionID                 int64
	Owner, Table, Chain           string
	Before, After, Added, Removed []string
	Deleted                       bool // the edit deleted the chain (an emptied chain also has no After)
	Status                        ToolEditStatus
	DriftEventID                  int64 // 0 if none
	CreatedAt, UpdatedAt          time.Time
}

// NewToolEdit holds the fields for InsertToolEdits.
type NewToolEdit struct {
	Owner, Table, Chain           string
	Before, After, Added, Removed []string
	Deleted                       bool
}

const toolEditColumns = `id, version_id, owner, tbl, chain, before_text, after_text, added_text, removed_text,
	deleted, status, drift_event_id, created_at, updated_at`

func joinLines(l []string) string { return strings.Join(l, "\n") }

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func scanToolEdit(sc rowScanner) (ToolEdit, error) {
	var (
		e                                   ToolEdit
		before, after, added, removed, stat string
		created, updated                    string
		ev                                  sql.NullInt64
	)
	if err := sc.Scan(&e.ID, &e.VersionID, &e.Owner, &e.Table, &e.Chain, &before, &after, &added, &removed,
		&e.Deleted, &stat, &ev, &created, &updated); err != nil {
		return ToolEdit{}, notFound(err)
	}
	e.Before, e.After, e.Added, e.Removed = splitLines(before), splitLines(after), splitLines(added), splitLines(removed)
	e.Status, e.DriftEventID = ToolEditStatus(stat), ev.Int64
	var ts timeScanner
	ts.req(&e.CreatedAt, created)
	ts.req(&e.UpdatedAt, updated)
	return e, ts.err
}

// InsertToolEdits records a version's tool-owned edits as pending, in one transaction.
func (s *Store) InsertToolEdits(ctx context.Context, versionID int64, edits []NewToolEdit) error {
	for _, e := range edits {
		if e.Owner == "" || e.Table == "" || e.Chain == "" {
			return fmt.Errorf("%w: tool edit needs an owner, table and chain", ErrInvalid)
		}
	}
	now := fmtTime(s.Now())
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		for _, e := range edits {
			_, err := tx.ExecContext(ctx, `INSERT INTO tool_edits
				(version_id, owner, tbl, chain, before_text, after_text, added_text, removed_text, deleted, status, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				versionID, e.Owner, e.Table, e.Chain, joinLines(e.Before), joinLines(e.After),
				joinLines(e.Added), joinLines(e.Removed), e.Deleted, string(ToolEditPending), now, now)
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// ToolEditReduction is what a newer confirmed version leaves of an older watching or
// overwritten edit to a chain it changed: the edit's remaining After, Added and Removed, or
// nothing at all (Supersede).
type ToolEditReduction struct {
	ID                    int64
	After, Added, Removed []string
	Supersede             bool
}

// ActivateToolEdits makes a confirmed version's pending edits watching and, in the same
// transaction, applies reductions to older edits. A reduction applies only to an edit that
// is still watching or overwritten and belongs to a version older than versionID; any other
// is skipped. Superseded edits are returned so the caller can resolve their drift events;
// reduced ones keep their status.
func (s *Store) ActivateToolEdits(ctx context.Context, versionID int64, reductions []ToolEditReduction) ([]ToolEdit, error) {
	var superseded []ToolEdit
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		now := s.Now()
		for _, r := range reductions {
			e, err := scanToolEdit(tx.QueryRowContext(ctx, `SELECT `+toolEditColumns+` FROM tool_edits
				WHERE id = ? AND version_id < ? AND status IN (?, ?)`,
				r.ID, versionID, string(ToolEditWatching), string(ToolEditOverwritten)))
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if r.Supersede {
				if _, err := tx.ExecContext(ctx, `UPDATE tool_edits SET status = ?, updated_at = ? WHERE id = ?`,
					string(ToolEditSuperseded), fmtTime(now), e.ID); err != nil {
					return err
				}
				e.Status, e.UpdatedAt = ToolEditSuperseded, now
				superseded = append(superseded, e)
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE tool_edits SET after_text = ?, added_text = ?, removed_text = ?,
				updated_at = ? WHERE id = ?`, joinLines(r.After), joinLines(r.Added), joinLines(r.Removed), fmtTime(now), e.ID); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE tool_edits SET status = ?, updated_at = ? WHERE version_id = ? AND status = ?`,
			string(ToolEditWatching), fmtTime(now), versionID, string(ToolEditPending))
		return err
	})
	if err != nil {
		return nil, err
	}
	return superseded, nil
}

// DropPendingToolEdits deletes a version's pending edits (the apply was not confirmed).
func (s *Store) DropPendingToolEdits(ctx context.Context, versionID int64) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM tool_edits WHERE version_id = ? AND status = ?`,
		versionID, string(ToolEditPending))
	return err
}

// ListToolEdits returns tool edits, oldest first. With no statuses it returns all of them.
func (s *Store) ListToolEdits(ctx context.Context, statuses ...ToolEditStatus) ([]ToolEdit, error) {
	q := `SELECT ` + toolEditColumns + ` FROM tool_edits`
	var args []any
	if len(statuses) > 0 {
		q += ` WHERE status IN (?` + strings.Repeat(`, ?`, len(statuses)-1) + `)`
		for _, st := range statuses {
			args = append(args, string(st))
		}
	}
	rows, err := s.r.QueryContext(ctx, q+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolEdit
	for rows.Next() {
		e, err := scanToolEdit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetToolEdit returns one tool edit, or ErrNotFound.
func (s *Store) GetToolEdit(ctx context.Context, id int64) (ToolEdit, error) {
	return scanToolEdit(s.r.QueryRowContext(ctx, `SELECT `+toolEditColumns+` FROM tool_edits WHERE id = ?`, id))
}

// SetToolEditStatus sets a tool edit's status and its drift event (0 for none). It returns
// ErrNotFound if the edit does not exist.
func (s *Store) SetToolEditStatus(ctx context.Context, id int64, st ToolEditStatus, driftEventID int64) error {
	if !st.valid() {
		return fmt.Errorf("%w: tool edit status %q", ErrInvalid, st)
	}
	res, err := s.w.ExecContext(ctx, `UPDATE tool_edits SET status = ?, drift_event_id = ?, updated_at = ? WHERE id = ?`,
		string(st), nullID(driftEventID), fmtTime(s.Now()), id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}
