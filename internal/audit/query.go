package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// Filter selects events for List and Export. Zero fields do not filter.
type Filter struct {
	Since   time.Time // inclusive
	Until   time.Time // exclusive
	ActorID int64
	// SystemOnly selects events with no actor (the executor, scanners); ignored when ActorID is set.
	SystemOnly bool
	// Types holds exact types ("auth.login") or category patterns ("auth.*"); see
	// CategoryTypes.
	Types  []string
	Text   string // substring of actor, IP, type, target or details (case-insensitive ASCII)
	Limit  int    // List: default 100, max 1000; Export: 0 = everything
	Offset int
	Newest bool // newest first (default: oldest first)
}

func (f Filter) store() store.AuditFilter {
	return store.AuditFilter{Since: f.Since, Until: f.Until, ActorID: f.ActorID, SystemOnly: f.SystemOnly, Types: f.Types, Text: f.Text,
		Limit: f.Limit, Offset: f.Offset, Newest: f.Newest}
}

// Page is one page of List.
type Page struct {
	Records []Record
	Total   int // matching events, ignoring Limit/Offset
}

// List returns one page of events matching f.
func (l *Log) List(ctx context.Context, f Filter) (Page, error) {
	rows, total, err := l.st.ListAudit(ctx, f.store())
	if err != nil {
		return Page{}, err
	}
	p := Page{Total: total, Records: make([]Record, len(rows))}
	for i, r := range rows {
		p.Records[i] = recordFromRow(r)
	}
	return p, nil
}

// exportLine is one NDJSON line: the canonical event fields plus hex hashes.
type exportLine struct {
	ID        int64           `json:"id"`
	TS        string          `json:"ts"`
	ActorID   int64           `json:"actor_id"`
	ActorName string          `json:"actor_name"`
	ActorIP   string          `json:"actor_ip"`
	Session   string          `json:"session"`
	Type      string          `json:"type"`
	Target    string          `json:"target"`
	Details   json.RawMessage `json:"details"`
	PrevHash  string          `json:"prev_hash"`
	Hash      string          `json:"hash"`
}

// ExportLine returns the NDJSON line Export writes for r, without the trailing newline:
// the canonical event fields plus prev_hash and hash in hex. The syslog sender uses it as
// the message body, so a remote copy verifies with VerifyNDJSON.
func ExportLine(r Record) ([]byte, error) {
	details := r.Details
	if len(details) == 0 {
		details = json.RawMessage(`{}`)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(exportLine{
		ID: r.ID, TS: r.TS.UTC().Format(time.RFC3339Nano), ActorID: r.ActorID, ActorName: r.ActorName,
		ActorIP: r.ActorIP, Session: r.Session, Type: string(r.Type), Target: r.Target, Details: details,
		PrevHash: hex.EncodeToString(r.PrevHash), Hash: hex.EncodeToString(r.Hash),
	})
	if err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Export writes the events matching f as NDJSON (one ExportLine per line), oldest first
// unless f.Newest, including prev_hash and hash in hex so the chain can be verified
// offline: drop both hash fields, re-encode canonically and hash with the previous
// line's hash (see VerifyNDJSON).
func (l *Log) Export(ctx context.Context, w io.Writer, f Filter) error {
	bw := bufio.NewWriter(w)
	err := l.st.EachAudit(ctx, f.store(), func(r store.AuditRow) error {
		line, err := ExportLine(recordFromRow(r))
		if err != nil {
			return err
		}
		_, err = bw.Write(append(line, '\n'))
		return err
	})
	if err != nil {
		return err
	}
	return bw.Flush()
}

// VerifyNDJSON checks an Export stream offline. Every line's hash must match its content
// and prev_hash; consecutive ids must chain (a line's prev_hash equals the previous line's
// hash), and an export that starts at id 1 must start from the genesis hash. Filtered
// exports with gaps are checked per line only. It returns the first failing id.
func VerifyNDJSON(r io.Reader) (ok bool, brokenAt int64, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 64*1024*1024)
	var prevID int64
	var prevHash []byte
	line := 0
	for sc.Scan() {
		line++
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var el exportLine
		if err := json.Unmarshal(sc.Bytes(), &el); err != nil {
			return false, 0, fmt.Errorf("audit: line %d: %w", line, err)
		}
		ts, err := time.Parse(time.RFC3339Nano, el.TS)
		if err != nil {
			return false, el.ID, nil //nolint:nilerr // a malformed record is a broken chain, reported as such
		}
		ph, err1 := hex.DecodeString(el.PrevHash)
		h, err2 := hex.DecodeString(el.Hash)
		if err1 != nil || err2 != nil {
			return false, el.ID, nil //nolint:nilerr // a malformed record is a broken chain, reported as such
		}
		rec := Record{ID: el.ID, TS: ts, ActorID: el.ActorID, ActorName: el.ActorName, ActorIP: el.ActorIP,
			Session: el.Session, Type: Type(el.Type), Target: el.Target, Details: el.Details}
		want, err := computeHash(ph, rec)
		if err != nil || !bytes.Equal(want, h) {
			return false, el.ID, nil //nolint:nilerr // a malformed record is a broken chain, reported as such
		}
		if el.ID == 1 && !bytes.Equal(ph, genesisHash()) {
			return false, el.ID, nil //nolint:nilerr // a malformed record is a broken chain, reported as such
		}
		if prevHash != nil && el.ID == prevID+1 && !bytes.Equal(ph, prevHash) {
			return false, el.ID, nil //nolint:nilerr // a malformed record is a broken chain, reported as such
		}
		prevID, prevHash = el.ID, h
	}
	if err := sc.Err(); err != nil {
		return false, 0, err
	}
	return true, 0, nil
}
