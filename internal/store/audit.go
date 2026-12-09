package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// AuditRow is a stored audit event. The audit package computes PrevHash and Hash; the
// store only persists and returns them.
type AuditRow struct {
	ID        int64
	TS        time.Time
	ActorID   int64 // 0 for the system
	ActorName string
	ActorIP   string
	Session   string // hash prefix of the acting session, if any
	Type      string
	Target    string
	Details   json.RawMessage
	PrevHash  []byte
	Hash      []byte
}

// AuditHead is the newest audit row's id and hash (zero values for an empty log).
type AuditHead struct {
	ID   int64
	Hash []byte
}

// AuditFilter selects audit rows. Zero fields do not filter.
type AuditFilter struct {
	Since   time.Time // inclusive
	Until   time.Time // exclusive
	ActorID int64
	// SystemOnly selects rows with no actor; ignored when ActorID is set.
	SystemOnly bool
	Types      []string // exact types; an entry ending in ".*" matches a prefix ("auth.*")
	Text       string   // substring of actor name, IP, type, target or details
	AfterID    int64    // only rows with id > AfterID
	Limit      int      // ListAudit: default 100, max 1000; EachAudit: 0 means no limit
	Offset     int
	Newest     bool // newest first (default oldest first)
}

const auditColumns = `id, ts, actor_id, actor_name, actor_ip, session, type, target, details, prev_hash, hash`

func scanAudit(sc rowScanner) (AuditRow, error) {
	var (
		a       AuditRow
		ts      string
		actor   sql.NullInt64
		details string
	)
	err := sc.Scan(&a.ID, &ts, &actor, &a.ActorName, &a.ActorIP, &a.Session, &a.Type, &a.Target, &details, &a.PrevHash, &a.Hash)
	if err != nil {
		return AuditRow{}, notFound(err)
	}
	a.ActorID, a.Details = actor.Int64, json.RawMessage(details)
	a.TS, err = parseTime(ts)
	return a, err
}

// AppendAudit appends one audit row inside a serialised write transaction. build receives
// the current head (the row the new one chains onto) and returns the complete row,
// including ID (head.ID+1) and hashes. Because the head is read and the new row inserted in
// the same BEGIN IMMEDIATE transaction on the single writer connection, concurrent appends
// always form a linear chain.
func (s *Store) AppendAudit(ctx context.Context, build func(head AuditHead) (AuditRow, error)) (AuditRow, error) {
	var row AuditRow
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		head, err := auditHead(ctx, tx)
		if err != nil {
			return err
		}
		row, err = build(head)
		if err != nil {
			return err
		}
		if len(row.Hash) == 0 || len(row.PrevHash) == 0 {
			return fmt.Errorf("%w: audit row without hashes", ErrInvalid)
		}
		if row.ID != head.ID+1 {
			return fmt.Errorf("%w: audit row id %d does not follow head %d", ErrInvalid, row.ID, head.ID)
		}
		details := string(row.Details)
		if details == "" {
			details = "{}"
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO audit_events (`+auditColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			row.ID, fmtTime(row.TS), nullID(row.ActorID), row.ActorName, row.ActorIP, row.Session, row.Type,
			row.Target, details, row.PrevHash, row.Hash)
		return err
	})
	return row, err
}

// GetAuditHead returns the newest audit row's id and hash.
func (s *Store) GetAuditHead(ctx context.Context) (AuditHead, error) {
	var h AuditHead
	err := s.readTx(ctx, func(tx *sql.Tx) error {
		var err error
		h, err = auditHead(ctx, tx)
		return err
	})
	return h, err
}

func auditHead(ctx context.Context, tx *sql.Tx) (AuditHead, error) {
	var h AuditHead
	err := tx.QueryRowContext(ctx, `SELECT id, hash FROM audit_events ORDER BY id DESC LIMIT 1`).Scan(&h.ID, &h.Hash)
	if err == sql.ErrNoRows {
		return AuditHead{}, nil
	}
	return h, err
}

func auditWhere(f AuditFilter) (string, []any) {
	var where []string
	var args []any
	if !f.Since.IsZero() {
		where = append(where, `ts >= ?`)
		args = append(args, fmtTime(f.Since))
	}
	if !f.Until.IsZero() {
		where = append(where, `ts < ?`)
		args = append(args, fmtTime(f.Until))
	}
	if f.ActorID != 0 {
		where = append(where, `actor_id = ?`)
		args = append(args, f.ActorID)
	} else if f.SystemOnly {
		where = append(where, `actor_id IS NULL`)
	}
	if f.AfterID > 0 {
		where = append(where, `id > ?`)
		args = append(args, f.AfterID)
	}
	if len(f.Types) > 0 {
		var ors []string
		for _, t := range f.Types {
			if prefix, ok := strings.CutSuffix(t, ".*"); ok {
				ors = append(ors, `type LIKE ? ESCAPE '\'`)
				args = append(args, likeEscape(prefix+".")+"%")
			} else {
				ors = append(ors, `type = ?`)
				args = append(args, t)
			}
		}
		where = append(where, `(`+strings.Join(ors, ` OR `)+`)`)
	}
	if f.Text != "" {
		var ors []string
		for _, col := range []string{"actor_name", "actor_ip", "type", "target", "details"} {
			ors = append(ors, col+` LIKE ? ESCAPE '\'`)
			args = append(args, likePattern(f.Text))
		}
		where = append(where, `(`+strings.Join(ors, ` OR `)+`)`)
	}
	if len(where) == 0 {
		return "", args
	}
	// Every clause is a constant with ? placeholders; values only ever go in args.
	return ` WHERE ` + strings.Join(where, ` AND `), args
}

// ListAudit returns one page of audit rows matching f, and the total number of matches.
func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]AuditRow, int, error) {
	cond, args := auditWhere(f)
	limit, offset := pageBounds(f.Limit, f.Offset, 100, 1000)
	order := ` ORDER BY id ASC`
	if f.Newest {
		order = ` ORDER BY id DESC`
	}
	var (
		out   []AuditRow
		total int
	)
	err := s.readTx(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events`+cond, args...).Scan(&total); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT `+auditColumns+` FROM audit_events`+cond+order+` LIMIT ? OFFSET ?`, //nolint:gosec // constant fragments, see auditWhere
			append(args, limit, offset)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanAudit(rows)
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, total, err
}

// EachAudit streams the rows matching f to fn from one consistent read snapshot. A
// non-nil error from fn stops the iteration and is returned.
func (s *Store) EachAudit(ctx context.Context, f AuditFilter, fn func(AuditRow) error) error {
	cond, args := auditWhere(f)
	order := ` ORDER BY id ASC`
	if f.Newest {
		order = ` ORDER BY id DESC`
	}
	q := `SELECT ` + auditColumns + ` FROM audit_events` + cond + order //nolint:gosec // constant fragments, see auditWhere
	if f.Limit > 0 || f.Offset > 0 {
		limit := f.Limit
		if limit <= 0 {
			limit = -1
		}
		q += ` LIMIT ? OFFSET ?`
		args = append(args, limit, max(f.Offset, 0))
	}
	return s.readTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanAudit(rows)
			if err != nil {
				return err
			}
			if err := fn(a); err != nil {
				return err
			}
		}
		return rows.Err()
	})
}

// AuditActor is a user that appears as the actor of audit events.
type AuditActor struct {
	ID   int64
	Name string
}

// ListAuditActors returns every distinct non-system actor id with the name it had on its
// newest event, ordered by name.
func (s *Store) ListAuditActors(ctx context.Context) ([]AuditActor, error) {
	var out []AuditActor
	err := s.readTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT actor_id, actor_name FROM audit_events
			WHERE id IN (SELECT MAX(id) FROM audit_events WHERE actor_id IS NOT NULL GROUP BY actor_id)
			ORDER BY actor_name, actor_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a AuditActor
			if err := rows.Scan(&a.ID, &a.Name); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}
