package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// Draft is a user's unapplied change set. Each user has at most one draft.
type Draft struct {
	ID            int64
	UserID        int64
	BaseVersionID int64 // 0 when the draft is not based on a recorded version
	ChangeSet     rules.ChangeSet
	UpdatedAt     time.Time
}

// GetDraft returns the user's draft or ErrNotFound.
func (s *Store) GetDraft(ctx context.Context, userID int64) (Draft, error) {
	var (
		d       Draft
		base    sql.NullInt64
		csJSON  string
		updated string
	)
	err := s.r.QueryRowContext(ctx,
		`SELECT id, user_id, base_version_id, change_set, updated_at FROM drafts WHERE user_id = ?`, userID).
		Scan(&d.ID, &d.UserID, &base, &csJSON, &updated)
	if err != nil {
		return Draft{}, notFound(err)
	}
	d.BaseVersionID = base.Int64
	if err := json.Unmarshal([]byte(csJSON), &d.ChangeSet); err != nil {
		return Draft{}, fmt.Errorf("store: decode draft %d: %w", d.ID, err)
	}
	d.UpdatedAt, err = parseTime(updated)
	return d, err
}

// SaveDraft creates or replaces the user's draft.
func (s *Store) SaveDraft(ctx context.Context, userID, baseVersionID int64, cs rules.ChangeSet) (Draft, error) {
	b, err := json.Marshal(cs)
	if err != nil {
		return Draft{}, fmt.Errorf("store: encode draft: %w", err)
	}
	_, err = s.w.ExecContext(ctx, `INSERT INTO drafts (user_id, base_version_id, change_set, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT (user_id) DO UPDATE SET base_version_id = excluded.base_version_id,
			change_set = excluded.change_set, updated_at = excluded.updated_at`,
		userID, nullID(baseVersionID), string(b), fmtTime(s.Now()))
	if err != nil {
		return Draft{}, err
	}
	return s.GetDraft(ctx, userID)
}

// DeleteDraft removes the user's draft. Deleting a missing draft is not an error.
func (s *Store) DeleteDraft(ctx context.Context, userID int64) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM drafts WHERE user_id = ?`, userID)
	return err
}
