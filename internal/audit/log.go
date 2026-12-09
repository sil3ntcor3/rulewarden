package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// ErrUnknownType means Append was called with an event type that is not defined here.
var ErrUnknownType = errors.New("audit: unknown event type")

// errStop ends an iteration early.
var errStop = errors.New("audit: stop")

// Event is what callers record. The log assigns the id, timestamp and hashes.
type Event struct {
	ActorID   int64  // 0 for the system (executor, drift scanner, start-up)
	ActorName string // username at the time of the event
	ActorIP   string
	Session   string // auth.SessionRef of the acting session, if any
	Type      Type
	Target    string // what was acted on: a username, "v42", "filter/INPUT", ...
	// Details is free-form context (diffs, old/new values). Values under sensitive keys
	// (password, secret, totp, token, ...) are redacted. time.Time values are stored as
	// RFC 3339 nano UTC.
	Details map[string]any
}

// Record is a stored audit event.
type Record struct {
	ID        int64           `json:"id"`
	TS        time.Time       `json:"ts"`
	ActorID   int64           `json:"actor_id"`
	ActorName string          `json:"actor_name"`
	ActorIP   string          `json:"actor_ip"`
	Session   string          `json:"session"`
	Type      Type            `json:"type"`
	Target    string          `json:"target"`
	Details   json.RawMessage `json:"details"`
	PrevHash  []byte          `json:"-"`
	Hash      []byte          `json:"-"`
	// Redacted lists detail keys whose values were replaced (Append only; not stored).
	Redacted []string `json:"-"`
}

func recordFromRow(r store.AuditRow) Record {
	return Record{ID: r.ID, TS: r.TS, ActorID: r.ActorID, ActorName: r.ActorName, ActorIP: r.ActorIP,
		Session: r.Session, Type: Type(r.Type), Target: r.Target, Details: r.Details, PrevHash: r.PrevHash, Hash: r.Hash}
}

// Log appends to and verifies the audit chain. It is safe for concurrent use.
type Log struct {
	st    *store.Store
	clock store.Clock

	mu       sync.Mutex
	head     store.AuditHead // newest event appended by this process (tail-truncation check)
	onAppend func()
}

// OnAppend registers f to be called after every successful Append, once the event is
// committed. There is one registered function; a later call replaces it. Append calls f
// synchronously, so f must not block (the syslog sender does a non-blocking send).
func (l *Log) OnAppend(f func()) {
	l.mu.Lock()
	l.onAppend = f
	l.mu.Unlock()
}

// New returns a Log backed by st. clock stamps events (nil means the system clock).
func New(st *store.Store, clock store.Clock) *Log {
	if clock == nil {
		clock = store.SystemClock{}
	}
	return &Log{st: st, clock: clock}
}

// Append records ev. The id, previous hash and new hash are computed inside the store's
// serialised write transaction, so the chain stays linear under concurrent appends.
func (l *Log) Append(ctx context.Context, ev Event) (Record, error) {
	if !ev.Type.Valid() {
		return Record{}, fmt.Errorf("%w: %q", ErrUnknownType, ev.Type)
	}
	details, redactedKeys, err := canonicalDetails(ev.Details)
	if err != nil {
		return Record{}, err
	}
	var rec Record
	row, err := l.st.AppendAudit(ctx, func(head store.AuditHead) (store.AuditRow, error) {
		prev := head.Hash
		if head.ID == 0 {
			prev = genesisHash()
		}
		rec = Record{
			ID: head.ID + 1, TS: l.clock.Now().UTC(), ActorID: ev.ActorID, ActorName: ev.ActorName,
			ActorIP: ev.ActorIP, Session: ev.Session, Type: ev.Type, Target: ev.Target, Details: details,
			PrevHash: prev,
		}
		h, err := computeHash(prev, rec)
		if err != nil {
			return store.AuditRow{}, err
		}
		rec.Hash = h
		return store.AuditRow{ID: rec.ID, TS: rec.TS, ActorID: rec.ActorID, ActorName: rec.ActorName,
			ActorIP: rec.ActorIP, Session: rec.Session, Type: string(rec.Type), Target: rec.Target,
			Details: rec.Details, PrevHash: rec.PrevHash, Hash: rec.Hash}, nil
	})
	if err != nil {
		return Record{}, err
	}
	l.mu.Lock()
	if row.ID > l.head.ID {
		l.head = store.AuditHead{ID: row.ID, Hash: row.Hash}
	}
	hook := l.onAppend
	l.mu.Unlock()
	if hook != nil {
		hook()
	}
	rec.Redacted = redactedKeys
	return rec, nil
}

// Verify walks the whole chain from one consistent snapshot and recomputes every hash.
// It returns ok=false and the id of the first event that does not verify when a row was
// modified, deleted, inserted or reordered. Deleting the newest events is only detectable
// for events this process appended (it remembers the head it wrote); an off-host copy
// (syslog, NDJSON export) is needed to detect older truncation.
func (l *Log) Verify(ctx context.Context) (ok bool, brokenAt int64, err error) {
	l.mu.Lock()
	known := l.head
	l.mu.Unlock()

	prev := genesisHash()
	var lastID int64
	knownSeen := known.ID == 0
	err = l.st.EachAudit(ctx, store.AuditFilter{}, func(row store.AuditRow) error {
		r := recordFromRow(row)
		if r.ID != lastID+1 || !bytes.Equal(r.PrevHash, prev) {
			brokenAt = r.ID
			return errStop
		}
		h, err := computeHash(prev, r)
		if err != nil || !bytes.Equal(h, r.Hash) {
			brokenAt = r.ID
			return errStop
		}
		if r.ID == known.ID {
			if !bytes.Equal(r.Hash, known.Hash) {
				brokenAt = r.ID
				return errStop
			}
			knownSeen = true
		}
		prev, lastID = r.Hash, r.ID
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return false, 0, err
	}
	if brokenAt != 0 {
		return false, brokenAt, nil
	}
	if !knownSeen {
		return false, lastID + 1, nil // events this process appended have disappeared
	}
	return true, 0, nil
}

// Head returns the id and timestamp of the newest event (zero values for an empty log),
// for the "Chain verified: N events, last at HH:MM" banner.
func (l *Log) Head(ctx context.Context) (Record, error) {
	rows, _, err := l.st.ListAudit(ctx, store.AuditFilter{Newest: true, Limit: 1})
	if err != nil || len(rows) == 0 {
		return Record{}, err
	}
	return recordFromRow(rows[0]), nil
}
