package store

import (
	"database/sql"
	"fmt"
	"time"
)

// timeLayout is a fixed-width UTC layout. Unlike time.RFC3339Nano it never trims zeros, so
// stored values sort and compare correctly as plain strings in SQL.
const timeLayout = "2006-01-02T15:04:05.000000000Z"

// fmtTime renders t in UTC with timeLayout.
func fmtTime(t time.Time) string {
	return t.UTC().Format(timeLayout)
}

// fmtNullTime renders t, or SQL NULL when t is the zero time.
func fmtNullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return fmtTime(t)
}

// parseTime parses a value written by fmtTime.
func parseTime(s string) (time.Time, error) {
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("store: bad timestamp %q: %w", s, err)
	}
	return t.UTC(), nil
}

// parseNullTime parses an optional timestamp; NULL becomes the zero time.
func parseNullTime(ns sql.NullString) (time.Time, error) {
	if !ns.Valid || ns.String == "" {
		return time.Time{}, nil
	}
	return parseTime(ns.String)
}

// timeScanner collects scanned timestamp columns and parses them in one go.
type timeScanner struct {
	err error
}

func (ts *timeScanner) req(dst *time.Time, s string) {
	if ts.err != nil {
		return
	}
	*dst, ts.err = parseTime(s)
}

func (ts *timeScanner) opt(dst *time.Time, s sql.NullString) {
	if ts.err != nil {
		return
	}
	*dst, ts.err = parseNullTime(s)
}
