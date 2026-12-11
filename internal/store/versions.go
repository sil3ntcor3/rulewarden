package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// VersionKind says how a version came to be.
type VersionKind string

// Version kinds (docs/architecture.md §4.2).
const (
	KindBootstrap  VersionKind = "bootstrap"
	KindApply      VersionKind = "apply"
	KindRevert     VersionKind = "revert"
	KindAdopt      VersionKind = "adopt"
	KindImport     VersionKind = "import"
	KindDriftAdopt VersionKind = "drift-adopt"
)

func (k VersionKind) valid() bool {
	switch k {
	case KindBootstrap, KindApply, KindRevert, KindAdopt, KindImport, KindDriftAdopt:
		return true
	}
	return false
}

// VersionStatus is the lifecycle state of a version.
type VersionStatus string

// Version statuses.
const (
	StatusPending    VersionStatus = "pending"
	StatusConfirmed  VersionStatus = "confirmed"
	StatusRolledBack VersionStatus = "rolled_back"
	StatusFailed     VersionStatus = "failed"
)

func (st VersionStatus) valid() bool {
	switch st {
	case StatusPending, StatusConfirmed, StatusRolledBack, StatusFailed:
		return true
	}
	return false
}

// Version is a recorded ruleset version.
type Version struct {
	ID            int64
	ParentID      int64 // 0 for the first version
	Kind          VersionKind
	Status        VersionStatus
	ChangeSet     rules.ChangeSet
	SnapshotText  string // observed iptables-save output (no counters) after the apply, without the chains it deletes
	DiffText      string
	OwnersTouched []string
	Comment       string
	AuthorID      int64  // 0 for system-generated versions
	AuthorName    string // joined from users; empty if the author was removed or is the system
	CreatedAt     time.Time
}

// VersionSummary is the list view of a version, without the large text columns.
type VersionSummary struct {
	ID            int64
	ParentID      int64
	Kind          VersionKind
	Status        VersionStatus
	OwnersTouched []string
	Comment       string
	AuthorID      int64
	AuthorName    string
	CreatedAt     time.Time
}

// NewVersion holds the fields for InsertVersion.
type NewVersion struct {
	ParentID      int64
	Kind          VersionKind
	Status        VersionStatus
	ChangeSet     rules.ChangeSet
	SnapshotText  string
	DiffText      string
	OwnersTouched []string
	Comment       string
	AuthorID      int64
}

// VersionFilter selects versions for ListVersions. Zero fields do not filter.
type VersionFilter struct {
	Kinds    []VersionKind
	Statuses []VersionStatus
	AuthorID int64
	Since    time.Time // inclusive
	Until    time.Time // exclusive
	Text     string    // substring of the comment
	Limit    int       // default 50, max 500
	Offset   int
}

// VersionPage is one page of ListVersions, newest first.
type VersionPage struct {
	Items []VersionSummary
	Total int // total matching rows, ignoring Limit/Offset
}

// InsertVersion records a new version and returns it.
func (s *Store) InsertVersion(ctx context.Context, nv NewVersion) (Version, error) {
	if !nv.Kind.valid() || !nv.Status.valid() {
		return Version{}, fmt.Errorf("%w: version kind %q / status %q", ErrInvalid, nv.Kind, nv.Status)
	}
	cs, err := json.Marshal(nv.ChangeSet)
	if err != nil {
		return Version{}, fmt.Errorf("store: encode change set: %w", err)
	}
	owners := nv.OwnersTouched
	if owners == nil {
		owners = []string{}
	}
	ob, err := json.Marshal(owners)
	if err != nil {
		return Version{}, err
	}
	res, err := s.w.ExecContext(ctx, `INSERT INTO versions
		(parent_id, kind, status, change_set, snapshot_text, diff_text, owners_touched, comment, author_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		nullID(nv.ParentID), string(nv.Kind), string(nv.Status), string(cs), nv.SnapshotText, nv.DiffText,
		string(ob), nv.Comment, nullID(nv.AuthorID), fmtTime(s.Now()))
	if err != nil {
		return Version{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Version{}, err
	}
	return s.GetVersion(ctx, id)
}

const versionFrom = ` FROM versions v LEFT JOIN users u ON u.id = v.author_id`

// GetVersion returns the full version with the given id.
func (s *Store) GetVersion(ctx context.Context, id int64) (Version, error) {
	return scanVersion(s.r.QueryRowContext(ctx, `SELECT v.id, v.parent_id, v.kind, v.status, v.change_set,
		v.snapshot_text, v.diff_text, v.owners_touched, v.comment, v.author_id, COALESCE(u.username, ''), v.created_at`+
		versionFrom+` WHERE v.id = ?`, id))
}

// LatestVersion returns the newest version, optionally restricted to the given statuses.
func (s *Store) LatestVersion(ctx context.Context, statuses ...VersionStatus) (Version, error) {
	q := `SELECT v.id` + versionFrom
	args := []any{}
	if len(statuses) > 0 {
		q += ` WHERE v.status IN (` + placeholders(len(statuses)) + `)`
		for _, st := range statuses {
			args = append(args, string(st))
		}
	}
	var id int64
	if err := s.r.QueryRowContext(ctx, q+` ORDER BY v.id DESC LIMIT 1`, args...).Scan(&id); err != nil {
		return Version{}, notFound(err)
	}
	return s.GetVersion(ctx, id)
}

func scanVersion(sc rowScanner) (Version, error) {
	var (
		v                  Version
		parent, author     sql.NullInt64
		kind, status       string
		cs, owners, create string
	)
	err := sc.Scan(&v.ID, &parent, &kind, &status, &cs, &v.SnapshotText, &v.DiffText, &owners,
		&v.Comment, &author, &v.AuthorName, &create)
	if err != nil {
		return Version{}, notFound(err)
	}
	v.ParentID, v.AuthorID = parent.Int64, author.Int64
	v.Kind, v.Status = VersionKind(kind), VersionStatus(status)
	if err := json.Unmarshal([]byte(cs), &v.ChangeSet); err != nil {
		return Version{}, fmt.Errorf("store: decode version %d: %w", v.ID, err)
	}
	if err := json.Unmarshal([]byte(owners), &v.OwnersTouched); err != nil {
		return Version{}, fmt.Errorf("store: decode version %d owners: %w", v.ID, err)
	}
	v.CreatedAt, err = parseTime(create)
	return v, err
}

// ListVersions returns a page of version summaries, newest first.
func (s *Store) ListVersions(ctx context.Context, f VersionFilter) (VersionPage, error) {
	var where []string
	var args []any
	if len(f.Kinds) > 0 {
		where = append(where, `v.kind IN (`+placeholders(len(f.Kinds))+`)`)
		for _, k := range f.Kinds {
			args = append(args, string(k))
		}
	}
	if len(f.Statuses) > 0 {
		where = append(where, `v.status IN (`+placeholders(len(f.Statuses))+`)`)
		for _, st := range f.Statuses {
			args = append(args, string(st))
		}
	}
	if f.AuthorID != 0 {
		where = append(where, `v.author_id = ?`)
		args = append(args, f.AuthorID)
	}
	if !f.Since.IsZero() {
		where = append(where, `v.created_at >= ?`)
		args = append(args, fmtTime(f.Since))
	}
	if !f.Until.IsZero() {
		where = append(where, `v.created_at < ?`)
		args = append(args, fmtTime(f.Until))
	}
	if f.Text != "" {
		where = append(where, `v.comment LIKE ? ESCAPE '\'`)
		args = append(args, likePattern(f.Text))
	}
	cond := ""
	if len(where) > 0 {
		cond = ` WHERE ` + strings.Join(where, ` AND `)
	}
	limit, offset := pageBounds(f.Limit, f.Offset, 50, 500)

	var page VersionPage
	err := s.readTx(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*)`+versionFrom+cond, args...).Scan(&page.Total); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT v.id, v.parent_id, v.kind, v.status, v.owners_touched, v.comment,
			v.author_id, COALESCE(u.username, ''), v.created_at`+versionFrom+cond+
			` ORDER BY v.id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				vs             VersionSummary
				parent, author sql.NullInt64
				kind, status   string
				owners, create string
			)
			if err := rows.Scan(&vs.ID, &parent, &kind, &status, &owners, &vs.Comment, &author, &vs.AuthorName, &create); err != nil {
				return err
			}
			vs.ParentID, vs.AuthorID = parent.Int64, author.Int64
			vs.Kind, vs.Status = VersionKind(kind), VersionStatus(status)
			if err := json.Unmarshal([]byte(owners), &vs.OwnersTouched); err != nil {
				return fmt.Errorf("store: decode version %d owners: %w", vs.ID, err)
			}
			if vs.CreatedAt, err = parseTime(create); err != nil {
				return err
			}
			page.Items = append(page.Items, vs)
		}
		return rows.Err()
	})
	return page, err
}

// SetVersionStatus updates a version's status.
func (s *Store) SetVersionStatus(ctx context.Context, id int64, status VersionStatus) error {
	if !status.valid() {
		return fmt.Errorf("%w: status %q", ErrInvalid, status)
	}
	return s.execOne(ctx, `UPDATE versions SET status = ? WHERE id = ?`, string(status), id)
}

// SetVersionSnapshot stores the observed post-apply iptables-save text of a version.
func (s *Store) SetVersionSnapshot(ctx context.Context, id int64, snapshot string) error {
	return s.execOne(ctx, `UPDATE versions SET snapshot_text = ? WHERE id = ?`, snapshot, id)
}

// pageBounds applies a default and maximum to limit and clamps offset at 0.
func pageBounds(limit, offset, def, max int) (int, int) {
	if limit <= 0 {
		limit = def
	}
	if limit > max {
		limit = max
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}
