package store

import (
	"context"
	"database/sql"
	"encoding/json"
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
	ToolEditSuperseded  ToolEditStatus = "superseded"  // a newer edit to the same chain replaced it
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
// canonical rule lines.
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

// ActivateToolEdits makes a confirmed version's pending edits watching. In the same
// transaction, every watching or overwritten edit on the same (owner, table, chain) as one
// of them becomes superseded; those are returned so the caller can resolve their drift events.
func (s *Store) ActivateToolEdits(ctx context.Context, versionID int64) ([]ToolEdit, error) {
	var superseded []ToolEdit
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		var err error
		superseded, err = s.supersede(ctx, tx, supersedeByPendingSQL, versionID, string(ToolEditPending))
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE tool_edits SET status = ?, updated_at = ? WHERE version_id = ? AND status = ?`,
			string(ToolEditWatching), fmtTime(s.Now()), versionID, string(ToolEditPending))
		return err
	})
	if err != nil {
		return nil, err
	}
	return superseded, nil
}

// SupersedeToolEditsInChains marks superseded every watching or overwritten edit, of any
// owner, to one of chains ({table, chain}) that a version older than versionID recorded: a
// confirmed version that changes a chain replaces the older edits to it, even when it
// records no tool edit itself. The superseded edits are returned so the caller can resolve
// their drift events.
func (s *Store) SupersedeToolEditsInChains(ctx context.Context, versionID int64, chains [][2]string) ([]ToolEdit, error) {
	if len(chains) == 0 {
		return nil, nil
	}
	list, err := json.Marshal(chains)
	if err != nil {
		return nil, err
	}
	var superseded []ToolEdit
	err = s.writeTx(ctx, func(tx *sql.Tx) error {
		var err error
		superseded, err = s.supersede(ctx, tx, supersedeInChainsSQL, versionID, string(list))
		return err
	})
	if err != nil {
		return nil, err
	}
	return superseded, nil
}

// The two supersede selections. Each is a complete constant statement; the first two
// placeholders are the watching and overwritten statuses, the rest are the caller's.
const (
	supersedeByPendingSQL = `SELECT ` + toolEditColumns + ` FROM tool_edits o
		WHERE o.status IN (?, ?) AND EXISTS (SELECT 1 FROM tool_edits p WHERE p.version_id = ? AND p.status = ?
			AND p.owner = o.owner AND p.tbl = o.tbl AND p.chain = o.chain) ORDER BY o.id`
	// The chains arrive as one JSON array of [table, chain] pairs.
	supersedeInChainsSQL = `SELECT ` + toolEditColumns + ` FROM tool_edits o
		WHERE o.status IN (?, ?) AND o.version_id < ? AND EXISTS (SELECT 1 FROM json_each(?) c
			WHERE json_extract(c.value, '$[0]') = o.tbl AND json_extract(c.value, '$[1]') = o.chain) ORDER BY o.id`
)

// supersede marks superseded the watching or overwritten edits that query (one of the
// constants above) selects, and returns them.
func (s *Store) supersede(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]ToolEdit, error) {
	rows, err := tx.QueryContext(ctx, query,
		append([]any{string(ToolEditWatching), string(ToolEditOverwritten)}, args...)...)
	if err != nil {
		return nil, err
	}
	var out []ToolEdit
	for rows.Next() {
		e, err := scanToolEdit(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	now := s.Now()
	for i := range out {
		if _, err := tx.ExecContext(ctx, `UPDATE tool_edits SET status = ?, updated_at = ? WHERE id = ?`,
			string(ToolEditSuperseded), fmtTime(now), out[i].ID); err != nil {
			return nil, err
		}
		out[i].Status, out[i].UpdatedAt = ToolEditSuperseded, now
	}
	return out, nil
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
