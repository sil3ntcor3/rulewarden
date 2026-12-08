package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Template is a reusable, parameterised rule template.
type Template struct {
	ID           int64
	Name         string
	Description  string
	Builtin      bool
	ParamsSchema json.RawMessage // JSON object
	Rules        json.RawMessage // JSON array
	CreatedBy    int64
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

const templateColumns = `id, name, description, builtin, params_schema, rules, created_by, created_at, updated_at`

func scanTemplate(sc rowScanner) (Template, error) {
	var (
		t                 Template
		builtin           int
		schema, rulesJSON string
		createdBy         sql.NullInt64
		created, updated  string
	)
	if err := sc.Scan(&t.ID, &t.Name, &t.Description, &builtin, &schema, &rulesJSON, &createdBy, &created, &updated); err != nil {
		return Template{}, notFound(err)
	}
	t.Builtin, t.CreatedBy = builtin == 1, createdBy.Int64
	t.ParamsSchema, t.Rules = json.RawMessage(schema), json.RawMessage(rulesJSON)
	var ts timeScanner
	ts.req(&t.CreatedAt, created)
	ts.req(&t.UpdatedAt, updated)
	return t, ts.err
}

// normaliseTemplate validates t and fills JSON defaults.
func normaliseTemplate(t *Template) error {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		return fmt.Errorf("%w: template name is empty", ErrInvalid)
	}
	if len(t.ParamsSchema) == 0 {
		t.ParamsSchema = json.RawMessage(`{}`)
	}
	if len(t.Rules) == 0 {
		t.Rules = json.RawMessage(`[]`)
	}
	if !json.Valid(t.ParamsSchema) || !json.Valid(t.Rules) {
		return fmt.Errorf("%w: template %q has invalid JSON", ErrInvalid, t.Name)
	}
	return nil
}

// CreateTemplate inserts a user template (Builtin is forced to false) and returns it.
func (s *Store) CreateTemplate(ctx context.Context, t Template) (Template, error) {
	if err := normaliseTemplate(&t); err != nil {
		return Template{}, err
	}
	now := fmtTime(s.Now())
	res, err := s.w.ExecContext(ctx, `INSERT INTO templates
		(name, description, builtin, params_schema, rules, created_by, created_at, updated_at)
		VALUES (?, ?, 0, ?, ?, ?, ?, ?)`,
		t.Name, t.Description, string(t.ParamsSchema), string(t.Rules), nullID(t.CreatedBy), now, now)
	if err != nil {
		if isUniqueViolation(err) {
			return Template{}, ErrNameTaken
		}
		return Template{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Template{}, err
	}
	return s.GetTemplate(ctx, id)
}

// UpsertBuiltinTemplate creates or refreshes a built-in template by name. It is used to
// seed the templates shipped with the binary. A user template that already has the name is
// left alone and ErrNameTaken is returned.
func (s *Store) UpsertBuiltinTemplate(ctx context.Context, t Template) error {
	if err := normaliseTemplate(&t); err != nil {
		return err
	}
	now := fmtTime(s.Now())
	res, err := s.w.ExecContext(ctx, `INSERT INTO templates
		(name, description, builtin, params_schema, rules, created_by, created_at, updated_at)
		VALUES (?, ?, 1, ?, ?, NULL, ?, ?)
		ON CONFLICT (name) DO UPDATE SET description = excluded.description,
			params_schema = excluded.params_schema, rules = excluded.rules, updated_at = excluded.updated_at
		WHERE templates.builtin = 1`,
		t.Name, t.Description, string(t.ParamsSchema), string(t.Rules), now, now)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNameTaken
	}
	return nil
}

// PruneBuiltinTemplates deletes the built-in templates whose names are not in keep: the ones
// an earlier version shipped and this one no longer does.
func (s *Store) PruneBuiltinTemplates(ctx context.Context, keep []string) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		drop, err := builtinsNotIn(ctx, tx, keep)
		if err != nil {
			return err
		}
		for _, id := range drop {
			if _, err := tx.ExecContext(ctx, `DELETE FROM templates WHERE id = ?`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// GetTemplate returns the template with the given id.
func (s *Store) GetTemplate(ctx context.Context, id int64) (Template, error) {
	return scanTemplate(s.r.QueryRowContext(ctx, `SELECT `+templateColumns+` FROM templates WHERE id = ?`, id))
}

// ListTemplates returns all templates, built-ins first, then by name.
func (s *Store) ListTemplates(ctx context.Context) ([]Template, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+templateColumns+` FROM templates ORDER BY builtin DESC, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Template
	for rows.Next() {
		t, err := scanTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// UpdateTemplate replaces the name, description, schema and rules of a user template.
func (s *Store) UpdateTemplate(ctx context.Context, t Template) error {
	if err := normaliseTemplate(&t); err != nil {
		return err
	}
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		if err := requireUserTemplate(ctx, tx, t.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE templates SET name = ?, description = ?, params_schema = ?,
			rules = ?, updated_at = ? WHERE id = ?`,
			t.Name, t.Description, string(t.ParamsSchema), string(t.Rules), fmtTime(s.Now()), t.ID)
		if isUniqueViolation(err) {
			return ErrNameTaken
		}
		return err
	})
}

// DeleteTemplate deletes a user template.
func (s *Store) DeleteTemplate(ctx context.Context, id int64) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		if err := requireUserTemplate(ctx, tx, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM templates WHERE id = ?`, id)
		return err
	})
}

// builtinsNotIn returns the ids of the built-in templates whose names are not in keep.
func builtinsNotIn(ctx context.Context, tx *sql.Tx, keep []string) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name FROM templates WHERE builtin = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var drop []int64
	for rows.Next() {
		var (
			id   int64
			name string
		)
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		if !slices.Contains(keep, name) {
			drop = append(drop, id)
		}
	}
	return drop, rows.Err()
}

func requireUserTemplate(ctx context.Context, tx *sql.Tx, id int64) error {
	var builtin int
	if err := tx.QueryRowContext(ctx, `SELECT builtin FROM templates WHERE id = ?`, id).Scan(&builtin); err != nil {
		return notFound(err)
	}
	if builtin == 1 {
		return ErrBuiltinTemplate
	}
	return nil
}
