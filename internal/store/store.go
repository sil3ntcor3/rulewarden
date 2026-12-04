// Package store is rulewarden's persistence layer: a SQLite database (pure Go driver
// modernc.org/sqlite) accessed through database/sql, with embedded versioned migrations
// and typed repository methods for users, sessions, drafts, versions, applies, settings,
// templates, drift events, setup tokens and the raw audit-event rows.
//
// The store owns the data model of docs/architecture.md §4.2. It does not hash passwords,
// encrypt secrets or compute audit hashes; the auth and audit packages do that and hand the
// store opaque values.
//
// Concurrency: all writes go through a dedicated single-connection pool whose transactions
// start with BEGIN IMMEDIATE, so writers are serialised inside the process and SQLite's
// write lock is taken up front (no lock upgrades, no SQLITE_BUSY surprises between
// processes). Reads use a separate pool of read-only connections and, thanks to WAL, never
// block the writer.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

// Clock supplies the current time. Inject a fake in tests for deterministic timestamps.
type Clock interface {
	Now() time.Time
}

// SystemClock is the real wall clock.
type SystemClock struct{}

// Now returns time.Now().
func (SystemClock) Now() time.Time { return time.Now() }

// Options tunes Open. The zero value is a sensible production default.
type Options struct {
	// Clock is used for every timestamp the store generates itself. Default: SystemClock.
	Clock Clock
	// BusyTimeout is how long a connection waits for a lock held by another process.
	// Default: 5s.
	BusyTimeout time.Duration
	// MaxReaders caps the read-only connection pool. Default: 4.
	MaxReaders int
}

// Store is a handle to the rulewarden database. It is safe for concurrent use.
type Store struct {
	w     *sql.DB // exactly one connection; every write goes through it
	r     *sql.DB // read-only pool
	clock Clock
}

// Open opens (creating if needed) the database at path with default Options and brings
// the schema up to date. See OpenWithOptions.
func Open(path string) (*Store, error) {
	return OpenWithOptions(path, Options{})
}

// OpenWithOptions opens the database at path in WAL mode with foreign keys enforced,
// applies any pending migrations, and refuses to start if the database was written by a
// newer rulewarden (ErrSchemaTooNew).
func OpenWithOptions(path string, opts Options) (*Store, error) {
	if path == "" || strings.ContainsAny(path, "?#") {
		return nil, fmt.Errorf("store: invalid database path %q", path)
	}
	if opts.Clock == nil {
		opts.Clock = SystemClock{}
	}
	if opts.BusyTimeout <= 0 {
		opts.BusyTimeout = 5 * time.Second
	}
	if opts.MaxReaders <= 0 {
		opts.MaxReaders = 4
	}

	common := "_pragma=busy_timeout(" + strconv.FormatInt(opts.BusyTimeout.Milliseconds(), 10) + ")" +
		"&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"

	w, err := sql.Open("sqlite", path+"?"+common+"&_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("store: open writer: %w", err)
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	w.SetConnMaxLifetime(0)
	w.SetConnMaxIdleTime(0)

	// Make sure the file exists and WAL is on before readers (query_only) connect.
	if err := w.Ping(); err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}

	r, err := sql.Open("sqlite", path+"?"+common+"&_pragma=query_only(1)")
	if err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("store: open reader: %w", err)
	}
	r.SetMaxOpenConns(opts.MaxReaders)
	r.SetMaxIdleConns(opts.MaxReaders)

	s := &Store{w: w, r: r, clock: opts.Clock}
	if err := s.migrate(context.Background()); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := r.Ping(); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("store: open reader: %w", err)
	}
	return s, nil
}

// Close closes both connection pools.
func (s *Store) Close() error {
	return errors.Join(s.r.Close(), s.w.Close())
}

// Now returns the store clock's current time in UTC.
func (s *Store) Now() time.Time { return s.clock.Now().UTC() }

// Clock returns the clock the store was opened with.
func (s *Store) Clock() Clock { return s.clock }

// writeTx runs fn inside a write transaction (BEGIN IMMEDIATE on the single writer
// connection) and commits if fn returns nil.
func (s *Store) writeTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit: %w", err)
	}
	return nil
}

// readTx runs fn inside a read transaction, giving it a consistent snapshot.
func (s *Store) readTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.r.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	return fn(tx)
}

// execOne runs a single-statement write and returns ErrNotFound when it affected no rows.
func (s *Store) execOne(ctx context.Context, query string, args ...any) error {
	res, err := s.w.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	return wantOneRow(res)
}

func wantOneRow(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// rowScanner is satisfied by *sql.Row and *sql.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

// notFound maps sql.ErrNoRows to ErrNotFound.
func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// nullID maps 0 to SQL NULL for optional foreign keys.
func nullID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

// likeEscape escapes the LIKE wildcards in s for use with "ESCAPE '\'".
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// likePattern returns a LIKE pattern matching s as a substring.
func likePattern(s string) string {
	return "%" + likeEscape(s) + "%"
}

// placeholders returns "?, ?, ?" for n parameters.
func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", n), ", ")
}
