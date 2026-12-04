package store

import (
	"context"
	"encoding/json"
	"fmt"
)

// GetSetting decodes the JSON value stored under key into dst. It returns ErrNotFound if
// the key has never been set, so callers can fall back to their default.
func (s *Store) GetSetting(ctx context.Context, key string, dst any) error {
	var raw string
	if err := s.r.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&raw); err != nil {
		return notFound(err)
	}
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		return fmt.Errorf("store: decode setting %q: %w", key, err)
	}
	return nil
}

// SetSetting stores value (encoded as JSON) under key. by is the acting user (0 for the
// system).
func (s *Store) SetSetting(ctx context.Context, key string, value any, by int64) error {
	if key == "" {
		return fmt.Errorf("%w: empty setting key", ErrInvalid)
	}
	b, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("%w: setting %q: %v", ErrInvalid, key, err)
	}
	_, err = s.w.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at,
			updated_by = excluded.updated_by`,
		key, string(b), fmtTime(s.Now()), nullID(by))
	return err
}

// ListSettings returns every stored setting as raw JSON.
func (s *Store) ListSettings(ctx context.Context) (map[string]json.RawMessage, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT key, value FROM settings ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = json.RawMessage(v)
	}
	return out, rows.Err()
}

// DeleteSetting removes a setting so its default applies again.
func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	return err
}
