package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/store"
	"github.com/sil3ntcor3/rulewarden/internal/syslog"
)

// Settings keys of syslog forwarding.
const (
	settingSyslog       = "syslog"        // syslog.Config
	settingSyslogCursor = "syslog.cursor" // int64: id of the last delivered event
)

const (
	forwardBatch     = 500 // events read and sent per batch
	forwardWarnEvery = time.Minute
	forwardTestMsgID = "rulewarden.test"
)

// forwardStatus is what the Settings and Audit pages show about forwarding.
type forwardStatus struct {
	Config     syslog.Config // CAPEM is always empty here
	Cursor     int64         // last delivered event
	Newest     int64         // newest event in the log
	LastSentAt time.Time
	LastErr    string
	RetryAt    time.Time
	Missed     int64 // after the last switch the previous destination missed events after this id (0: none)
}

// Summary is the one-line status, e.g. "Forwarding to tls://logs.example.com:6514: up to
// date (#1234 at 14:31 UTC)" or "…: 3 events behind; last error: …, retrying at 14:32 UTC".
func (st forwardStatus) Summary() string {
	if !st.Config.Enabled {
		return "Forwarding is off."
	}
	s := "Forwarding to " + st.Config.String() + ": "
	behind := st.Newest - st.Cursor
	if behind <= 0 {
		s += "up to date (#" + strconv.FormatInt(st.Cursor, 10)
		if !st.LastSentAt.IsZero() {
			s += " at " + hhmm(st.LastSentAt)
		}
		return s + ")"
	}
	if behind == 1 {
		s += "1 event behind"
	} else {
		s += strconv.FormatInt(behind, 10) + " events behind"
	}
	if st.LastErr != "" {
		s += "; last error: " + st.LastErr
	}
	if !st.RetryAt.IsZero() {
		s += ", retrying at " + hhmm(st.RetryAt)
	}
	return s
}

// Trouble reports a status the admin should look at.
func (st forwardStatus) Trouble() bool { return st.LastErr != "" || st.Missed > 0 }

func hhmm(t time.Time) string { return t.UTC().Format("15:04 UTC") }

// forwarder sends every audit event, in order, to the configured syslog destination. One
// goroutine (run) sends; switchTo runs in the request that changes the setting. Whoever
// holds sem is the only one sending: it owns conn, the cursor and the backoff.
type forwarder struct {
	st       *store.Store
	log      *slog.Logger
	hostname string
	dial     func(context.Context, syslog.Config) (syslog.Conn, error)
	// Timings; tests shorten them.
	poll, backoffMin, backoffMax, switchLimit time.Duration

	wake chan struct{} // capacity 1: an event was appended
	kick chan struct{} // capacity 1: the configuration changed, retry now
	sem  chan struct{} // capacity 1: held while sending

	backoff time.Duration // guarded by sem

	mu         sync.Mutex
	cfg        syslog.Config
	cursor     int64
	lastSentAt time.Time
	lastErr    string
	retryAt    time.Time
	missed     int64
	conn       syslog.Conn        // set by the sem holder; abort may close it
	cancelPass context.CancelFunc // cancels run's current pass

	warnMu sync.Mutex
	warned map[string]time.Time
}

// newForwarder loads the stored configuration and cursor.
func newForwarder(ctx context.Context, st *store.Store, log *slog.Logger, hostname string) *forwarder {
	f := &forwarder{st: st, log: log, hostname: hostname, dial: syslog.Dial,
		poll: 5 * time.Second, backoffMin: time.Second, backoffMax: 60 * time.Second, switchLimit: 5 * time.Second,
		wake: make(chan struct{}, 1), kick: make(chan struct{}, 1), sem: make(chan struct{}, 1),
		warned: map[string]time.Time{}}
	if err := st.GetSetting(ctx, settingSyslog, &f.cfg); err != nil && !errors.Is(err, store.ErrNotFound) {
		log.Warn("syslog: cannot read the forwarding setting; forwarding is off", "err", err)
		f.cfg = syslog.Config{}
	}
	if err := st.GetSetting(ctx, settingSyslogCursor, &f.cursor); err != nil && !errors.Is(err, store.ErrNotFound) {
		log.Warn("syslog: cannot read the forwarding cursor", "err", err)
	}
	return f
}

// notify is the audit log's append hook. It never blocks.
func (f *forwarder) notify() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// config returns the configuration in force.
func (f *forwarder) config() syslog.Config {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg
}

// status reports the forwarding state for display.
func (f *forwarder) status() forwardStatus {
	f.mu.Lock()
	st := forwardStatus{Config: f.cfg, Cursor: f.cursor, LastSentAt: f.lastSentAt, LastErr: f.lastErr, RetryAt: f.retryAt, Missed: f.missed}
	f.mu.Unlock()
	st.Config.CAPEM = ""
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	head, err := f.st.GetAuditHead(ctx)
	if err != nil {
		f.warn("syslog: cannot read the newest audit event", "err", err)
		head.ID = st.Cursor
	}
	st.Newest = head.ID
	return st
}

// run sends events until ctx ends: on every append, every poll interval, and after a
// failure once the backoff (backoffMin doubling to backoffMax) has passed.
func (f *forwarder) run(ctx context.Context) {
	stop := context.AfterFunc(ctx, f.abort)
	defer stop()
	tick := time.NewTicker(f.poll)
	defer tick.Stop()
	for ctx.Err() == nil {
		if delay := f.pass(ctx); delay > 0 {
			retry := time.NewTimer(delay)
			select {
			case <-ctx.Done():
			case <-retry.C:
			case <-f.kick:
			}
			retry.Stop()
			continue
		}
		select {
		case <-ctx.Done():
		case <-f.wake:
		case <-f.kick:
		case <-tick.C:
		}
	}
	f.sem <- struct{}{}
	f.closeConn()
	<-f.sem
}

// pass delivers everything pending. It returns the delay before the next attempt after a
// failure, or 0.
func (f *forwarder) pass(ctx context.Context) time.Duration {
	select {
	case f.sem <- struct{}{}:
	case <-ctx.Done():
		return 0
	}
	defer func() { <-f.sem }()
	// This pass sees the newest configuration; a kick sent before it must not cut short
	// the backoff after it.
	select {
	case <-f.kick:
	default:
	}
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	f.mu.Lock()
	f.cancelPass = cancel
	f.mu.Unlock()
	err := f.deliver(pctx, 0)
	f.mu.Lock()
	f.cancelPass = nil
	f.mu.Unlock()
	switch {
	case err == nil:
		f.backoff = 0
		f.mu.Lock()
		f.lastErr, f.retryAt = "", time.Time{}
		f.mu.Unlock()
		return 0
	case pctx.Err() != nil:
		return 0 // aborted by switchTo (which kicks run) or shutdown
	}
	f.backoff = min(max(2*f.backoff, f.backoffMin), f.backoffMax)
	f.mu.Lock()
	f.lastErr, f.retryAt = err.Error(), time.Now().Add(f.backoff)
	dest := f.cfg.String()
	f.mu.Unlock()
	f.warn("syslog: delivery failed", "destination", dest, "err", err)
	return f.backoff
}

// abort makes the sender give up quickly: it cancels run's pass and closes the connection,
// which also ends a write blocked on a stalled collector.
func (f *forwarder) abort() {
	f.mu.Lock()
	if f.cancelPass != nil {
		f.cancelPass()
	}
	c := f.conn
	f.mu.Unlock()
	// Close outside mu: it may take a moment (tls close_notify), and status must not wait.
	if c != nil {
		_ = c.Close()
	}
}

// closeConn closes the connection. The caller holds sem.
func (f *forwarder) closeConn() {
	f.mu.Lock()
	c := f.conn
	f.conn = nil
	f.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

// deliver sends the events after the cursor in batches, up to and including upTo when it
// is not 0. The caller holds sem.
func (f *forwarder) deliver(ctx context.Context, upTo int64) error {
	for {
		f.mu.Lock()
		cfg, cursor := f.cfg, f.cursor
		f.mu.Unlock()
		if !cfg.Enabled {
			f.closeConn()
			return nil
		}
		if upTo > 0 && cursor >= upTo {
			return nil
		}
		var rows []store.AuditRow
		err := f.st.EachAudit(ctx, store.AuditFilter{AfterID: cursor, Limit: forwardBatch}, func(r store.AuditRow) error {
			rows = append(rows, r)
			return nil
		})
		if err != nil {
			return err
		}
		full := len(rows) == forwardBatch
		if upTo > 0 {
			for len(rows) > 0 && rows[len(rows)-1].ID > upTo {
				rows = rows[:len(rows)-1]
			}
		}
		if len(rows) == 0 {
			return nil
		}
		if err := f.send(ctx, cfg, cursor, rows); err != nil {
			return err
		}
		if !full {
			return nil
		}
	}
}

// send writes rows to the destination and advances the cursor past what was written. After
// a write error the connection is closed (a stream holds a partial frame) and the error
// returned; the cursor still covers the events written before it. The caller holds sem.
func (f *forwarder) send(ctx context.Context, cfg syslog.Config, cursor int64, rows []store.AuditRow) error {
	f.mu.Lock()
	conn := f.conn
	f.mu.Unlock()
	if conn != nil && !conn.Alive() {
		f.closeConn()
		conn = nil
	}
	if conn == nil {
		c, err := f.dial(ctx, cfg)
		if err != nil {
			return err
		}
		f.mu.Lock()
		f.conn, conn = c, c
		f.mu.Unlock()
	}
	sent := cursor
	var werr error
	for _, r := range rows {
		line, err := audit.ExportLine(recordOf(r))
		if err != nil {
			// Only a row altered behind the log's back fails here. Skipping it leaves a gap
			// the remote copy shows; retrying it would stop forwarding for good.
			f.warn(fmt.Sprintf("syslog: event #%d cannot be encoded and was not sent", r.ID), "err", err)
			sent = r.ID
			continue
		}
		msg := syslog.Format(f.hostname, syslog.Message{Time: r.TS, Severity: syslog.Severity(r.Type), MsgID: r.Type, Body: line})
		if err := conn.Write(ctx, msg); err != nil {
			if errors.Is(err, syslog.ErrTooLarge) {
				f.warn(fmt.Sprintf("syslog: event #%d is too large for one udp datagram and was not sent", r.ID))
				sent = r.ID
				continue
			}
			f.closeConn()
			werr = err
			break
		}
		sent = r.ID
	}
	if sent > cursor {
		f.mu.Lock()
		f.cursor, f.lastSentAt = sent, time.Now()
		f.mu.Unlock()
		f.storeCursor(ctx, sent)
	}
	return werr
}

// storeCursor persists the cursor, even when ctx was cancelled after the writes.
func (f *forwarder) storeCursor(ctx context.Context, id int64) {
	if err := f.st.SetSetting(context.WithoutCancel(ctx), settingSyslogCursor, id, 0); err != nil {
		f.warn("syslog: cannot store the forwarding cursor", "err", err)
	}
}

// switchTo makes next the configuration in force. eventID is the settings.changed event
// that records the change, already appended; by is the acting user. When the destination
// changes or forwarding is turned off, the old destination first gets everything up to and
// including eventID, within switchLimit; if it can't, the switch still happens and
// missedAfter is the last event it got. A new destination starts at eventID. Re-saving the
// same destination keeps the cursor.
//
// The setting, then the cursor, are stored before the change takes effect and before the
// sender may run again, so the stored pair never has the old destination with a cursor the
// new one advanced. If the setting can't be stored the change does not take effect and the
// error is returned.
func (f *forwarder) switchTo(ctx context.Context, next syslog.Config, eventID, by int64) (missedAfter int64, err error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), f.switchLimit)
	defer cancel()
	select {
	case f.sem <- struct{}{}:
	case <-ctx.Done():
		f.abort() // run is stuck on the old destination; it lets go promptly
		f.sem <- struct{}{}
	}
	defer func() { <-f.sem }()
	defer func() {
		select {
		case f.kick <- struct{}{}:
		default:
		}
	}()

	f.mu.Lock()
	old := f.cfg
	f.mu.Unlock()
	same := old.Enabled && next.Enabled && old.String() == next.String()
	if old.Enabled && !same {
		missedAfter = f.flush(ctx, eventID)
	}
	// Stored without the switch deadline: the flush may have used it up.
	sctx := context.WithoutCancel(ctx)
	if err := f.st.SetSetting(sctx, settingSyslog, next, by); err != nil {
		return 0, err
	}
	if missedAfter > 0 {
		f.warn("syslog: the previous destination missed events", "destination", old.String(), "after", missedAfter)
	}
	newDest := next.Enabled && !same
	if newDest {
		// A crash before this write leaves the new setting with the old cursor: the new
		// destination then gets a few earlier events too, but none is lost.
		f.storeCursor(sctx, eventID-1)
	}
	f.closeConn()
	f.backoff = 0
	f.mu.Lock()
	f.cfg = next
	f.lastErr, f.retryAt = "", time.Time{}
	if !same {
		f.missed = missedAfter
	}
	if newDest {
		f.cursor = eventID - 1
	}
	f.mu.Unlock()
	return missedAfter, nil
}

// flush delivers up to and including upTo, retrying until ctx ends. It returns 0 on
// success, otherwise the last delivered event. The caller holds sem.
func (f *forwarder) flush(ctx context.Context, upTo int64) int64 {
	for {
		err := f.deliver(ctx, upTo)
		if err == nil {
			return 0
		}
		select {
		case <-ctx.Done():
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.cursor
		case <-time.After(f.backoffMin):
		}
	}
}

// sendTest sends one test message (not an audit event) to cfg.
func (f *forwarder) sendTest(ctx context.Context, cfg syslog.Config) error {
	c, err := f.dial(ctx, cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	return c.Write(ctx, syslog.Format(f.hostname, syslog.Message{Time: time.Now(), Severity: 5, MsgID: forwardTestMsgID, Body: []byte(`{"test":true}`)}))
}

// warn logs at most once per forwardWarnEvery for each distinct message and arguments.
func (f *forwarder) warn(msg string, args ...any) {
	key := msg + fmt.Sprint(args...)
	now := time.Now()
	f.warnMu.Lock()
	for k, t := range f.warned {
		if now.Sub(t) >= forwardWarnEvery {
			delete(f.warned, k)
		}
	}
	_, seen := f.warned[key]
	if !seen {
		f.warned[key] = now
	}
	f.warnMu.Unlock()
	if !seen {
		f.log.Warn(msg, args...)
	}
}

func recordOf(r store.AuditRow) audit.Record {
	return audit.Record{ID: r.ID, TS: r.TS, ActorID: r.ActorID, ActorName: r.ActorName, ActorIP: r.ActorIP, Session: r.Session,
		Type: audit.Type(r.Type), Target: r.Target, Details: r.Details, PrevHash: r.PrevHash, Hash: r.Hash}
}

// syslogAuditView is c as recorded in audit details: the CA PEM becomes its SHA-256
// fingerprint.
func syslogAuditView(c syslog.Config) syslog.Config {
	if c.CAPEM != "" {
		sum := sha256.Sum256([]byte(c.CAPEM))
		c.CAPEM = "sha256:" + hex.EncodeToString(sum[:])
	}
	return c
}
