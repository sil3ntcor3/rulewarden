package web

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/store"
	"github.com/sil3ntcor3/rulewarden/internal/syslog"
)

// frame is one received syslog message: the header fields and the MSG part.
type frame struct {
	Header []string // PRI+VERSION, TIMESTAMP, HOSTNAME, APP-NAME, PROCID, MSGID, SD
	MsgID  string
	Msg    string
	ID     int64 // audit event id from MSG (0 for non-audit messages)
}

// collector is a TCP syslog listener that can restart on the same port.
type collector struct {
	t    *testing.T
	addr string

	mu     sync.Mutex
	ln     net.Listener
	conns  []net.Conn
	frames []frame
	wg     sync.WaitGroup
}

func newCollector(t *testing.T) *collector {
	t.Helper()
	c := &collector{t: t, addr: "127.0.0.1:0"}
	c.start()
	c.addr = c.ln.Addr().String()
	t.Cleanup(c.stop)
	return c
}

func (c *collector) port() string {
	_, p, _ := net.SplitHostPort(c.addr)
	return p
}

func (c *collector) start() {
	c.t.Helper()
	ln, err := net.Listen("tcp", c.addr)
	if err != nil {
		c.t.Fatal(err)
	}
	c.mu.Lock()
	c.ln = ln
	c.mu.Unlock()
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			c.mu.Lock()
			c.conns = append(c.conns, conn)
			c.mu.Unlock()
			c.wg.Add(1)
			go func() {
				defer c.wg.Done()
				c.read(conn)
			}()
		}
	}()
}

// stop closes the listener and every accepted connection.
func (c *collector) stop() {
	c.mu.Lock()
	if c.ln != nil {
		_ = c.ln.Close()
		c.ln = nil
	}
	for _, conn := range c.conns {
		_ = conn.Close()
	}
	c.conns = nil
	c.mu.Unlock()
	c.wg.Wait()
}

func (c *collector) read(conn net.Conn) {
	br := bufio.NewReader(conn)
	for {
		lenStr, err := br.ReadString(' ')
		if err != nil {
			return
		}
		n, err := strconv.Atoi(strings.TrimSuffix(lenStr, " "))
		if err != nil {
			c.t.Errorf("bad frame length %q", lenStr)
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		parts := strings.SplitN(string(buf), " ", 8)
		if len(parts) != 8 {
			c.t.Errorf("bad frame %q", buf)
			return
		}
		f := frame{Header: parts[:7], MsgID: parts[5], Msg: parts[7]}
		var ev struct {
			ID int64 `json:"id"`
		}
		if json.Unmarshal([]byte(f.Msg), &ev) == nil {
			f.ID = ev.ID
		}
		c.mu.Lock()
		c.frames = append(c.frames, f)
		c.mu.Unlock()
	}
}

func (c *collector) got() []frame {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]frame(nil), c.frames...)
}

func (c *collector) ids() []int64 {
	var out []int64
	for _, f := range c.got() {
		out = append(out, f.ID)
	}
	return out
}

// waitIDs waits until the collector has received an event with every id in want.
func (c *collector) waitIDs(want ...int64) {
	c.t.Helper()
	eventually(c.t, func() bool {
		have := map[int64]bool{}
		for _, id := range c.ids() {
			have[id] = true
		}
		for _, id := range want {
			if !have[id] {
				return false
			}
		}
		return true
	}, func() string { return "collector has " + fmtIDs(c.ids()) + ", want " + fmtIDs(want) })
}

func fmtIDs(ids []int64) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = strconv.FormatInt(id, 10)
	}
	return "[" + strings.Join(s, " ") + "]"
}

// eventually polls cond every 10 ms for up to 5 s.
func eventually(t *testing.T, cond func() bool, msg func() string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out: " + msg())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// fastForwarder shortens the forwarder's timings so the tests run quickly.
func fastForwarder(f *forwarder) {
	f.poll, f.backoffMin, f.backoffMax, f.switchLimit = 100*time.Millisecond, 20*time.Millisecond, 200*time.Millisecond, 500*time.Millisecond
}

// runForwarder runs f's sender until the test ends.
func runForwarder(t *testing.T, f *forwarder) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func syslogForm(enabled bool, port string) url.Values {
	v := url.Values{"transport": {"tcp"}, "host": {"127.0.0.1"}, "port": {port}}
	if enabled {
		v.Set("enabled", "on")
	}
	return v
}

func (h *harness) newestID() int64 {
	h.t.Helper()
	head, err := h.st.GetAuditHead(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	return head.ID
}

func (h *harness) storedCursor() int64 {
	h.t.Helper()
	var c int64
	if err := h.st.GetSetting(context.Background(), settingSyslogCursor, &c); err != nil && !errors.Is(err, store.ErrNotFound) {
		h.t.Fatal(err)
	}
	return c
}

// driftAction performs one cheap audited action and returns its event id.
func (h *harness) driftAction(n int) int64 {
	h.t.Helper()
	h.post("/admin/settings/drift", url.Values{"interval": {strconv.Itoa(10 + n)}}, 200)
	return h.newestID()
}

func TestForwardCatchUp(t *testing.T) {
	h := newHarness(t)
	h.setup()
	fastForwarder(h.srv.fwd)
	runForwarder(t, h.srv.fwd)
	col := newCollector(t)

	h.post("/admin/settings/syslog", syslogForm(true, col.port()), 200)
	enable := h.newestID()
	want := []int64{enable}
	for i := range 3 {
		want = append(want, h.driftAction(i))
	}
	col.waitIDs(want...)
	frames := col.got()
	if got := col.ids(); fmtIDs(got) != fmtIDs(want) {
		t.Fatalf("ids = %v, want %v", got, want)
	}
	if frames[0].MsgID != string(audit.SettingsChanged) || !strings.Contains(frames[0].Msg, `"area":"syslog"`) {
		t.Fatalf("first frame: %+v", frames[0])
	}
	if frames[0].Header[0] != "<109>1" || frames[0].Header[2] != "test" || frames[0].Header[3] != "rulewarden" {
		t.Fatalf("header: %q", frames[0].Header)
	}
	var lines strings.Builder
	for _, f := range frames {
		lines.WriteString(f.Msg + "\n")
	}
	if ok, at, err := audit.VerifyNDJSON(strings.NewReader(lines.String())); !ok || err != nil {
		t.Fatalf("remote copy does not verify: broken at %d, %v\n%s", at, err, lines.String())
	}
	// The MSG is the export line byte for byte.
	var exp strings.Builder
	if err := h.srv.Audit.Export(context.Background(), &exp, audit.Filter{}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(exp.String(), lines.String()) {
		t.Fatalf("MSG differs from the export:\n%s\nvs\n%s", lines.String(), exp.String())
	}
	eventually(t, func() bool { return h.storedCursor() == want[3] }, func() string { return "cursor not stored" })
	if body := h.get("/admin/settings", 200); !strings.Contains(body, "up to date") {
		t.Fatalf("settings status\n%s", excerpt(body))
	}
	if body := h.get("/audit", 200); !strings.Contains(body, "Forwarding to tcp://127.0.0.1:"+col.port()) {
		t.Fatalf("audit page status\n%s", excerpt(body))
	}
}

func TestForwardOutage(t *testing.T) {
	h := newHarness(t)
	h.setup()
	fastForwarder(h.srv.fwd)
	runForwarder(t, h.srv.fwd)
	col := newCollector(t)
	h.post("/admin/settings/syslog", syslogForm(true, col.port()), 200)
	enable := h.newestID()
	col.waitIDs(enable)

	col.stop()
	a, b := h.driftAction(1), h.driftAction(2)
	eventually(t, func() bool { return h.srv.fwd.status().LastErr != "" }, func() string { return "no error recorded" })
	body := html.UnescapeString(h.get("/admin/settings", 200))
	if !strings.Contains(body, "events behind") || !strings.Contains(body, "last error:") || !strings.Contains(body, "retrying at") {
		t.Fatalf("outage status\n%s", excerpt(body))
	}

	col.start()
	col.waitIDs(a, b)
	eventually(t, func() bool { st := h.srv.fwd.status(); return st.Cursor == st.Newest && st.LastErr == "" },
		func() string { return "not caught up" })
	if body := h.get("/admin/settings", 200); !strings.Contains(body, "up to date") {
		t.Fatalf("status after outage\n%s", excerpt(body))
	}
}

func TestForwardRestart(t *testing.T) {
	h := newHarness(t)
	h.setup()
	fastForwarder(h.srv.fwd)
	col := newCollector(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.srv.fwd.run(ctx)
	}()
	h.post("/admin/settings/syslog", syslogForm(true, col.port()), 200)
	last := h.driftAction(1)
	col.waitIDs(last)
	eventually(t, func() bool { return h.storedCursor() == last }, func() string { return "cursor not stored" })
	cancel()
	<-done

	// Events appended while no sender runs, then a new server on the same store.
	pending := []int64{h.driftAction(2), h.driftAction(3)}
	cursor := h.storedCursor()
	before := len(col.got())
	d := h.srv.Deps
	d.Audit = audit.New(h.st, h.clk)
	d.Log = slog.New(slog.NewTextHandler(tWriter{t}, &slog.HandlerOptions{Level: slog.LevelWarn}))
	s2, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	fastForwarder(s2.fwd)
	runForwarder(t, s2.fwd)
	rec, err := s2.Audit.Append(context.Background(), audit.Event{Type: audit.AuthLogin, Target: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	pending = append(pending, rec.ID)
	col.waitIDs(pending...)
	for _, f := range col.got()[before:] {
		if f.ID <= cursor {
			t.Fatalf("event #%d re-sent after restart (cursor %d)", f.ID, cursor)
		}
	}
}

func TestForwardSwitch(t *testing.T) {
	h := newHarness(t)
	h.setup()
	fastForwarder(h.srv.fwd)
	runForwarder(t, h.srv.fwd)
	colA, colB := newCollector(t), newCollector(t)

	h.post("/admin/settings/syslog", syslogForm(true, colA.port()), 200)
	e1 := h.newestID()
	colA.waitIDs(e1)

	// Switch A -> B: the change reaches A, and B starts with it.
	h.post("/admin/settings/syslog", syslogForm(true, colB.port()), 200)
	e2 := h.newestID()
	colA.waitIDs(e2)
	colB.waitIDs(e2)
	if ids := colB.ids(); ids[0] != e2 {
		t.Fatalf("B starts at %d, want %d", ids[0], e2)
	}
	e3 := h.driftAction(1)
	colB.waitIDs(e3)
	if ids := colA.ids(); ids[len(ids)-1] != e2 {
		t.Fatalf("A got events after the switch: %v", ids)
	}

	// Off: the disabling event reaches B.
	body := h.post("/admin/settings/syslog", syslogForm(false, colB.port()), 200)
	e4 := h.newestID()
	colB.waitIDs(e4)
	if !strings.Contains(body, "Forwarding is off") {
		t.Fatalf("status when off\n%s", excerpt(body))
	}

	// On to A again, then switch to B with A unreachable: bounded, and the page says so.
	h.post("/admin/settings/syslog", syslogForm(true, colA.port()), 200)
	e5 := h.newestID()
	colA.waitIDs(e5)
	colA.stop()
	start := time.Now()
	body = html.UnescapeString(h.post("/admin/settings/syslog", syslogForm(true, colB.port()), 200))
	if el := time.Since(start); el > h.srv.fwd.switchLimit+3*time.Second {
		t.Fatalf("switch took %v", el)
	}
	e6 := h.newestID()
	want := "missed events after #" + strconv.FormatInt(e5, 10)
	if !strings.Contains(body, want) {
		t.Fatalf("no %q\n%s", want, excerpt(body))
	}
	colB.waitIDs(e6)
	if body := html.UnescapeString(h.get("/admin/settings", 200)); !strings.Contains(body, want) {
		t.Fatalf("settings page lost the missed notice\n%s", excerpt(body))
	}
}

func TestForwardSwitchProductionLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 5 s")
	}
	h := newHarness(t)
	h.setup()
	f := h.srv.fwd
	f.poll, f.backoffMin, f.backoffMax = 100*time.Millisecond, 20*time.Millisecond, 200*time.Millisecond
	if f.switchLimit != 5*time.Second {
		t.Fatalf("switch limit %v", f.switchLimit)
	}
	runForwarder(t, f)
	colA, colB := newCollector(t), newCollector(t)
	h.post("/admin/settings/syslog", syslogForm(true, colA.port()), 200)
	colA.waitIDs(h.newestID())
	colA.stop()
	start := time.Now()
	h.post("/admin/settings/syslog", syslogForm(true, colB.port()), 200)
	if el := time.Since(start); el < 4*time.Second || el > 7*time.Second {
		t.Fatalf("switch with the old destination down took %v, want about 5 s", el)
	}
	colB.waitIDs(h.newestID())
}

// blockingConn is a syslog.Conn whose writes block until it is closed.
type blockingConn struct {
	once   sync.Once
	closed chan struct{}
	writes chan struct{}
}

func (c *blockingConn) Write(ctx context.Context, _ []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case c.writes <- struct{}{}:
	default:
	}
	<-c.closed
	return net.ErrClosed
}

func (c *blockingConn) Alive() bool { return true }

func (c *blockingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// stallForwarder waits until the sender is blocked in its first write.
// Further dials use the real transport so a destination switch can recover.
func (h *harness) stallForwarder() *blockingConn {
	h.t.Helper()
	f := h.srv.fwd
	fastForwarder(f)
	bc := &blockingConn{closed: make(chan struct{}), writes: make(chan struct{}, 1)}
	var dials atomic.Int32
	f.dial = func(ctx context.Context, c syslog.Config) (syslog.Conn, error) {
		if dials.Add(1) == 1 {
			return bc, nil
		}
		return syslog.Dial(ctx, c)
	}
	runForwarder(h.t, f)
	h.post("/admin/settings/syslog", syslogForm(true, "514"), 200)
	select {
	case <-bc.writes:
	case <-time.After(5 * time.Second):
		h.t.Fatal("sender never wrote")
	}
	return bc
}

func TestForwardSwitchAbortsBlockedWrite(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.stallForwarder()
	f := h.srv.fwd
	col := newCollector(t)
	start := time.Now()
	body := html.UnescapeString(h.post("/admin/settings/syslog", syslogForm(true, col.port()), 200))
	if el := time.Since(start); el > f.switchLimit+3*time.Second {
		t.Fatalf("switch took %v", el)
	}
	if !strings.Contains(body, "missed events after #") {
		t.Fatalf("no missed notice\n%s", excerpt(body))
	}
	col.waitIDs(h.newestID())
}

func TestSenderStalledServer(t *testing.T) {
	h := newHarness(t)
	h.setup()
	bc := h.stallForwarder()
	// Time the audited requests alone. TestWriteDeadline in internal/syslog
	// covers the real TCP write to a collector that never reads.
	h.c.Timeout = time.Second
	before := h.srv.fwd.status()
	const actions = 20
	for i := range actions {
		start := time.Now()
		h.driftAction(i)
		if el := time.Since(start); el >= time.Second {
			t.Fatalf("action %d took %v", i, el)
		}
	}
	select {
	case <-bc.closed:
		t.Fatal("the blocked write ended before the actions completed")
	default:
	}
	after := h.srv.fwd.status()
	if after.Cursor != before.Cursor || after.Newest != before.Newest+actions {
		t.Fatalf("expected %d new events with delivery stalled, cursor %d -> %d, newest %d -> %d",
			actions, before.Cursor, after.Cursor, before.Newest, after.Newest)
	}
}

// failingConn fails every write the way a write past its deadline does.
type failingConn struct{}

func (failingConn) Write(context.Context, []byte) error { return os.ErrDeadlineExceeded }
func (failingConn) Alive() bool                         { return true }
func (failingConn) Close() error                        { return nil }

func TestForwardRetriesAfterWriteDeadline(t *testing.T) {
	h := newHarness(t)
	h.setup()
	f := h.srv.fwd
	fastForwarder(f)
	f.backoffMin = 300 * time.Millisecond // long enough to see the error
	var dials atomic.Int32
	f.dial = func(ctx context.Context, c syslog.Config) (syslog.Conn, error) {
		if dials.Add(1) == 1 {
			return failingConn{}, nil
		}
		return syslog.Dial(ctx, c)
	}
	runForwarder(t, f)
	col := newCollector(t)
	h.post("/admin/settings/syslog", syslogForm(true, col.port()), 200)
	enable := h.newestID()
	eventually(t, func() bool { return strings.Contains(f.status().LastErr, "i/o timeout") },
		func() string {
			return fmt.Sprintf("no timeout error in status: %+v dials %d ids %v", f.status(), dials.Load(), col.ids())
		})
	col.waitIDs(enable)
	if n := dials.Load(); n < 2 {
		t.Fatalf("dials = %d, want a redial", n)
	}
	eventually(t, func() bool { return f.status().LastErr == "" }, func() string { return "error not cleared" })
}

// stalledTLSCollector is a tls collector for 127.0.0.1 whose connections complete the
// handshake and are never read. It returns the port and the CA PEM.
func stalledTLSCollector(t *testing.T) (string, string) {
	t.Helper()
	caCert, caKey, caPEM := testCA(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	t.Cleanup(func() {
		close(done)
		_ = ln.Close()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = c.(*tls.Conn).Handshake()
				<-done
				_ = c.Close()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port, caPEM
}

// TestForwardSwitchStalledTLS: the switch flushes to a tls collector that stopped reading.
// The write times out at the switch limit, and closing the connection must not add the
// close_notify alert's own 5 s.
func TestForwardSwitchStalledTLS(t *testing.T) {
	h := newHarness(t)
	h.setup()
	f := h.srv.fwd
	fastForwarder(f)
	f.switchLimit = 200 * time.Millisecond // a short stall leaves the socket buffers full for close_notify
	port, caPEM := stalledTLSCollector(t)
	h.post("/admin/settings/syslog", url.Values{"enabled": {"on"}, "transport": {"tls"}, "host": {"127.0.0.1"},
		"port": {port}, "ca_pem": {caPEM}}, 200)
	blob := strings.Repeat("x", 1<<20)
	for range 20 {
		h.appendEvent(audit.Event{Type: audit.AuthLogin, Target: "alice", Details: map[string]any{"blob": blob}})
	}
	col := newCollector(t)
	start := time.Now()
	body := html.UnescapeString(h.post("/admin/settings/syslog", syslogForm(true, col.port()), 200))
	if el := time.Since(start); el > f.switchLimit+3*time.Second {
		t.Fatalf("switch took %v, limit %v", el, f.switchLimit)
	}
	if !strings.Contains(body, "missed events after #") {
		t.Fatalf("no missed notice\n%s", excerpt(body))
	}
}

// slowCloseConn is a syslog.Conn whose Close blocks until released.
type slowCloseConn struct {
	closing, release chan struct{}
}

func (c *slowCloseConn) Write(context.Context, []byte) error { return nil }
func (c *slowCloseConn) Alive() bool                         { return true }
func (c *slowCloseConn) Close() error {
	close(c.closing)
	<-c.release
	return nil
}

// TestAbortDoesNotBlockStatus: a slow Close (tls close_notify to a stalled collector) in
// abort must not hold the lock the Settings and Audit pages read status through.
func TestAbortDoesNotBlockStatus(t *testing.T) {
	h := newHarness(t)
	h.setup()
	f := h.srv.fwd
	c := &slowCloseConn{closing: make(chan struct{}), release: make(chan struct{})}
	f.mu.Lock()
	f.conn = c
	f.mu.Unlock()
	aborted := make(chan struct{})
	go func() {
		defer close(aborted)
		f.abort()
	}()
	<-c.closing
	got := make(chan struct{})
	go func() {
		defer close(got)
		_ = f.status()
		_ = f.config()
	}()
	select {
	case <-got:
	case <-time.After(time.Second):
		t.Error("status blocked while abort closed the connection")
	}
	close(c.release)
	<-aborted
	<-got
}

// testCA returns a self-signed CA certificate, its key and its PEM.
func testCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestSyslogSettingsValidation(t *testing.T) {
	h := newHarness(t)
	h.setup()
	fastForwarder(h.srv.fwd)
	// Switching away flushes to the old destination; tests never leave this host.
	h.srv.fwd.dial = func(context.Context, syslog.Config) (syslog.Conn, error) { return nil, errors.New("offline") }
	ctx := context.Background()

	bad := syslogForm(true, "514")
	bad.Set("host", "bad host!")
	body := html.UnescapeString(h.post("/admin/settings/syslog", bad, 422))
	if !strings.Contains(body, "Host must be a DNS name or IPv4 address.") || !fieldValue("host", "bad host!").MatchString(body) {
		t.Fatalf("no field error or value lost\n%s", excerpt(body))
	}
	bad = syslogForm(true, "70000")
	if body := h.post("/admin/settings/syslog", bad, 422); !strings.Contains(body, "Port must be between 1 and 65535.") {
		t.Fatalf("no port error\n%s", excerpt(body))
	}
	if n := h.auditCount(audit.SettingsChanged); n != 0 {
		t.Fatalf("audited %d after 422", n)
	}

	_, _, ca := testCA(t)
	good := url.Values{"enabled": {"on"}, "transport": {"tls"}, "host": {"logs.example.com"}, "port": {""}, "ca_pem": {ca}}
	body = html.UnescapeString(h.post("/admin/settings/syslog", good, 200))
	if !strings.Contains(body, "Syslog settings saved.") || !strings.Contains(body, "tls://logs.example.com:6514") {
		t.Fatalf("saved page\n%s", excerpt(body))
	}
	// No sender runs here, so the cursor is where enabling put it: before the enabling event.
	if c := h.storedCursor(); c != h.newestID()-1 {
		t.Fatalf("cursor = %d, want %d", c, h.newestID()-1)
	}
	var stored syslog.Config
	if err := h.st.GetSetting(ctx, settingSyslog, &stored); err != nil || stored.CAPEM != strings.TrimSpace(ca) || stored.Host != "logs.example.com" {
		t.Fatalf("stored %+v %v", stored, err)
	}
	// Turning it off audits the old config, PEM included, as a fingerprint.
	h.post("/admin/settings/syslog", url.Values{"transport": {"tls"}, "host": {"logs.example.com"}, "ca_pem": {ca}}, 200)

	p, err := h.srv.Audit.List(ctx, audit.Filter{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	var fp int
	for _, r := range p.Records {
		if strings.Contains(string(r.Details), "BEGIN CERTIFICATE") || strings.Contains(string(r.Details), "MII") {
			t.Fatalf("PEM in audit event #%d: %s", r.ID, r.Details)
		}
		fp += strings.Count(string(r.Details), `"ca_pem":"sha256:`)
	}
	if fp != 3 { // new on enable; old and new on disable
		t.Fatalf("fingerprints = %d, want 3", fp)
	}
	p, err = h.srv.Audit.List(ctx, audit.Filter{Types: []string{string(audit.SettingsChanged)}, Limit: 10, Newest: true})
	if err != nil || len(p.Records) != 2 {
		t.Fatalf("settings events: %v %d", err, len(p.Records))
	}
	var d struct {
		Area string        `json:"area"`
		Old  syslog.Config `json:"old"`
		New  syslog.Config `json:"new"`
	}
	if err := json.Unmarshal(p.Records[0].Details, &d); err != nil || d.Area != "syslog" || !d.Old.Enabled || d.New.Enabled || d.Old.Host != "logs.example.com" {
		t.Fatalf("details: %v %s", err, p.Records[0].Details)
	}
	if p.Records[0].Target != "syslog" {
		t.Fatalf("target %q", p.Records[0].Target)
	}

	// Step-up is required.
	h.clk.advance(11 * time.Minute)
	body = html.UnescapeString(h.post("/admin/settings/syslog", syslogForm(true, "514"), 200))
	if !strings.Contains(body, "Confirm it's you first") || h.auditCount(audit.SettingsChanged) != 2 {
		t.Fatalf("no step-up\n%s", excerpt(body))
	}
	body = html.UnescapeString(h.post("/admin/settings/syslog/test", syslogForm(true, "514"), 200))
	if !strings.Contains(body, "Confirm it's you first") {
		t.Fatalf("test button without step-up\n%s", excerpt(body))
	}
}

func TestSyslogTestButton(t *testing.T) {
	h := newHarness(t)
	h.setup()
	col := newCollector(t)
	before, events := h.storedCursor(), h.newestID()
	body := html.UnescapeString(h.post("/admin/settings/syslog/test", syslogForm(false, col.port()), 200))
	if !strings.Contains(body, "Test message sent to tcp://127.0.0.1:"+col.port()) {
		t.Fatalf("no result\n%s", excerpt(body))
	}
	if !fieldValue("port", col.port()).MatchString(body) {
		t.Fatalf("form values lost\n%s", excerpt(body))
	}
	eventually(t, func() bool { return len(col.got()) == 1 }, func() string { return "no test frame" })
	f := col.got()[0]
	if f.MsgID != "rulewarden.test" || f.Msg != `{"test":true}` {
		t.Fatalf("frame %+v", f)
	}
	if h.storedCursor() != before || h.newestID() != events {
		t.Fatal("test message changed the cursor or was audited")
	}
	var cfg syslog.Config
	if err := h.st.GetSetting(context.Background(), settingSyslog, &cfg); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("test saved the config: %+v %v", cfg, err)
	}

	col.stop()
	body = html.UnescapeString(h.post("/admin/settings/syslog/test", syslogForm(false, col.port()), 200))
	if !strings.Contains(body, "Test message to tcp://127.0.0.1:"+col.port()+" failed:") {
		t.Fatalf("no failure\n%s", excerpt(body))
	}
	if len(col.got()) != 1 {
		t.Fatal("extra frames")
	}
}

func TestForwardUDPSkipsLarge(t *testing.T) {
	h := newHarness(t)
	h.setup()
	f := h.srv.fwd
	fastForwarder(f)
	var mu sync.Mutex
	var logs strings.Builder
	f.log = slog.New(slog.NewTextHandler(lockedWriter{&mu, &logs}, nil))
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	go func() {
		buf := make([]byte, 128*1024)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			parts := strings.SplitN(string(buf[:n]), " ", 8)
			var ev struct {
				ID int64 `json:"id"`
			}
			if len(parts) == 8 && json.Unmarshal([]byte(parts[7]), &ev) == nil {
				mu.Lock()
				ids = append(ids, ev.ID)
				mu.Unlock()
			}
		}
	}()
	t.Cleanup(func() { _ = pc.Close() })
	runForwarder(t, f)
	port := strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port)
	h.post("/admin/settings/syslog", url.Values{"enabled": {"on"}, "transport": {"udp"}, "host": {"127.0.0.1"}, "port": {port}}, 200)
	enable := h.newestID()
	h.appendEvent(audit.Event{Type: audit.AuthLogin, Target: "alice", Details: map[string]any{"blob": strings.Repeat("x", 61*1024)}})
	big := h.newestID()
	small := h.driftAction(1)
	eventually(t, func() bool { return h.storedCursor() == small }, func() string { return "cursor did not pass the large event" })
	eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(ids) > 0 && ids[len(ids)-1] == small
	}, func() string { return "small event not received" })
	mu.Lock()
	defer mu.Unlock()
	if fmtIDs(ids) != fmtIDs([]int64{enable, small}) {
		t.Fatalf("received %v, want [%d %d] (#%d skipped)", ids, enable, small, big)
	}
	if want := "event #" + strconv.FormatInt(big, 10) + " is too large"; !strings.Contains(logs.String(), want) {
		t.Fatalf("no %q in log:\n%s", want, logs.String())
	}
}

func TestForwardSkipsUnencodable(t *testing.T) {
	h := newHarness(t)
	h.setup()
	f := h.srv.fwd
	fastForwarder(f)
	var mu sync.Mutex
	var logs strings.Builder
	f.log = slog.New(slog.NewTextHandler(lockedWriter{&mu, &logs}, nil))
	col := newCollector(t)
	h.post("/admin/settings/syslog", syslogForm(true, col.port()), 200)
	enable := h.newestID()
	bad := h.driftAction(1)
	db, err := sql.Open("sqlite", filepath.Join(h.srv.Cfg.DataDir, "rw.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE audit_events SET details = 'not json' WHERE id = ?`, bad); err != nil {
		t.Fatal(err)
	}
	next := h.driftAction(2)
	runForwarder(t, f)
	col.waitIDs(enable, next)
	if got := fmtIDs(col.ids()); got != fmtIDs([]int64{enable, next}) {
		t.Fatalf("received %s", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(logs.String(), "event #"+strconv.FormatInt(bad, 10)+" cannot be encoded") {
		t.Fatalf("no warning:\n%s", logs.String())
	}
}

// TestSwitchStoresConfig: switchTo stores the new setting and cursor itself, before the
// sender is kicked, so a crash can never leave the old setting with a cursor that the new
// destination advanced.
func TestSwitchStoresConfig(t *testing.T) {
	h := newHarness(t)
	h.setup()
	f := h.srv.fwd
	fastForwarder(f)
	ctx := context.Background()
	col := newCollector(t)
	port, _ := strconv.Atoi(col.port())
	next := syslog.Config{Enabled: true, Transport: "tcp", Host: "127.0.0.1", Port: port}
	rec, err := h.srv.Audit.Append(ctx, audit.Event{Type: audit.SettingsChanged, Target: "syslog"})
	if err != nil {
		t.Fatal(err)
	}
	missed, err := f.switchTo(ctx, next, rec.ID, h.userID("alice"))
	if err != nil || missed != 0 {
		t.Fatalf("switchTo = %d, %v", missed, err)
	}
	var stored syslog.Config
	if err := h.st.GetSetting(ctx, settingSyslog, &stored); err != nil || stored != next {
		t.Fatalf("stored %#v, %v", stored, err)
	}
	if c := h.storedCursor(); c != rec.ID-1 {
		t.Fatalf("cursor %d, want %d", c, rec.ID-1)
	}
}

// TestSwitchKeepsOldConfigWhenStoreFails: if the setting can't be stored, the change does
// not take effect.
func TestSwitchKeepsOldConfigWhenStoreFails(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "rw.db"))
	if err != nil {
		t.Fatal(err)
	}
	f := newForwarder(context.Background(), st, slog.New(slog.NewTextHandler(tWriter{t}, nil)), "test")
	_ = st.Close()
	_, err = f.switchTo(context.Background(), syslog.Config{Enabled: true, Transport: "tcp", Host: "127.0.0.1"}, 5, 1)
	if err == nil {
		t.Fatal("no error with a closed store")
	}
	if st := f.status(); st.Config.Enabled || st.Cursor != 0 {
		t.Fatalf("change took effect: %+v", st)
	}
}
