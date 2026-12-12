package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// nativeChangeKeep is how many native table changes are kept.
const nativeChangeKeep = 200

// NativeTable is the recorded stateless text of one native nftables table.
type NativeTable struct {
	Family, Name, Fingerprint, Text string
	FirstSeen, LastChanged          time.Time
}

// NativeChangeRow is one table added, removed or changed. Kind is "added", "removed" or "changed".
type NativeChangeRow struct {
	ID                 int64
	DetectedAt         time.Time
	Family, Name, Kind string
	Diff               string
}

// NativeTables returns the recorded tables, ordered by family and name.
func (s *Store) NativeTables(ctx context.Context) ([]NativeTable, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT family, name, fingerprint, text, first_seen, last_changed
		FROM native_tables ORDER BY family, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NativeTable
	for rows.Next() {
		var (
			t           NativeTable
			first, last string
		)
		if err := rows.Scan(&t.Family, &t.Name, &t.Fingerprint, &t.Text, &first, &last); err != nil {
			return nil, err
		}
		var ts timeScanner
		ts.req(&t.FirstSeen, first)
		ts.req(&t.LastChanged, last)
		if ts.err != nil {
			return nil, ts.err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RecordNativeScan records one scan in one transaction: its changes (a zero DetectedAt
// becomes now), pruned to the newest 200, and tables as the recorded set. If any part fails
// nothing is recorded, so the next scan reports the same changes once.
func (s *Store) RecordNativeScan(ctx context.Context, tables []NativeTable, changes []NativeChangeRow) error {
	for _, t := range tables {
		if t.Family == "" || t.Name == "" {
			return fmt.Errorf("%w: native table needs a family and name", ErrInvalid)
		}
	}
	for _, c := range changes {
		switch c.Kind {
		case "added", "removed", "changed":
		default:
			return fmt.Errorf("%w: native change kind %q", ErrInvalid, c.Kind)
		}
	}
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		for _, c := range changes {
			at := c.DetectedAt
			if at.IsZero() {
				at = s.Now()
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO native_changes (detected_at, family, name, kind, diff_text)
				VALUES (?, ?, ?, ?, ?)`, fmtTime(at), c.Family, c.Name, c.Kind, c.Diff); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM native_changes WHERE id NOT IN
			(SELECT id FROM native_changes ORDER BY id DESC LIMIT ?)`, nativeChangeKeep); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM native_tables`); err != nil {
			return err
		}
		for _, t := range tables {
			if _, err := tx.ExecContext(ctx, `INSERT INTO native_tables (family, name, fingerprint, text, first_seen, last_changed)
				VALUES (?, ?, ?, ?, ?, ?)`, t.Family, t.Name, t.Fingerprint, t.Text, fmtTime(t.FirstSeen), fmtTime(t.LastChanged)); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListNativeChanges returns the newest changes first; limit <= 0 means all that are kept.
func (s *Store) ListNativeChanges(ctx context.Context, limit int) ([]NativeChangeRow, error) {
	if limit <= 0 {
		limit = nativeChangeKeep
	}
	rows, err := s.r.QueryContext(ctx, `SELECT id, detected_at, family, name, kind, diff_text
		FROM native_changes ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NativeChangeRow
	for rows.Next() {
		var (
			c  NativeChangeRow
			at string
		)
		if err := rows.Scan(&c.ID, &at, &c.Family, &c.Name, &c.Kind, &c.Diff); err != nil {
			return nil, err
		}
		var err error
		if c.DetectedAt, err = parseTime(at); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
