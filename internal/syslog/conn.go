package syslog

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync/atomic"
	"time"
)

// ErrTooLarge is returned for a udp message that does not fit one datagram.
var ErrTooLarge = errors.New("syslog: message too large for udp")

var (
	writeTimeout = 10 * time.Second
	dialTimeout  = 10 * time.Second
	// closeNotifyWait bounds Close of a healthy tls connection: crypto/tls gives its
	// close_notify alert a fixed 5 s, which a collector that stopped reading would use up.
	closeNotifyWait = 250 * time.Millisecond
)

// Conn sends already-formatted syslog messages to a collector.
type Conn interface {
	Write(ctx context.Context, msg []byte) error
	// Alive reports whether a tcp or tls connection can still be written to. It is false
	// once the collector closed its end: a write would then appear to succeed while the
	// message is lost, so the caller should redial. udp connections are always alive. Not
	// safe for concurrent use with Write.
	Alive() bool
	// Close closes the connection without blocking for long: a tls connection sends its
	// close_notify alert only if no write failed, and waits at most closeNotifyWait for
	// it. Close may be called while a Write is blocked, to end it.
	Close() error
}

// Dial connects to the collector described by c.
func Dial(ctx context.Context, c Config) (Conn, error) {
	d := net.Dialer{Timeout: dialTimeout}
	switch c.Transport {
	case "udp":
		nc, err := d.DialContext(ctx, "udp", c.Addr())
		if err != nil {
			return nil, err
		}
		return &conn{nc: nc, udp: true}, nil
	case "tcp":
		nc, err := d.DialContext(ctx, "tcp", c.Addr())
		if err != nil {
			return nil, err
		}
		return &conn{nc: nc}, nil
	case "tls":
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if c.CAPEM != "" && !pool.AppendCertsFromPEM([]byte(c.CAPEM)) {
			return nil, errors.New("syslog: no certificate found in CA PEM")
		}
		td := tls.Dialer{NetDialer: &d, Config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: c.Host,
			RootCAs:    pool,
		}}
		nc, err := td.DialContext(ctx, "tcp", c.Addr())
		if err != nil {
			return nil, err
		}
		return &conn{nc: nc}, nil
	}
	return nil, fmt.Errorf("syslog: unknown transport %q", c.Transport)
}

type conn struct {
	nc     net.Conn
	udp    bool
	failed atomic.Bool // a write failed: the stream may hold a partial frame or record
}

func (c *conn) Write(ctx context.Context, msg []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.udp && len(msg) > maxUDP {
		return ErrTooLarge
	}
	deadline := time.Now().Add(writeTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if err := c.nc.SetWriteDeadline(deadline); err != nil {
		return err
	}
	if c.udp {
		_, err := c.nc.Write(msg)
		return err
	}
	frame := append([]byte(strconv.Itoa(len(msg))+" "), msg...)
	_, err := c.nc.Write(frame)
	if err != nil {
		c.failed.Store(true)
	}
	return err
}

// aliveProbe is how long Alive waits for a pending close from the collector.
const aliveProbe = time.Millisecond

func (c *conn) Alive() bool {
	if c.udp {
		return true
	}
	// Collectors never send data, so a read that times out means the connection is open;
	// EOF or a reset means the collector went away. A tls.Conn handles post-handshake
	// messages (session tickets) itself and stays usable after a read timeout.
	if err := c.nc.SetReadDeadline(time.Now().Add(aliveProbe)); err != nil {
		return false
	}
	var b [1]byte
	n, err := c.nc.Read(b[:])
	if n > 0 {
		return true // unexpected data from the collector, but the connection is open
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (c *conn) Close() error {
	tc, ok := c.nc.(*tls.Conn)
	if !ok {
		return c.nc.Close()
	}
	if c.failed.Load() {
		// No close_notify after a failed write: crypto/tls would still try to send it and
		// block for up to 5 s on a collector that stopped reading.
		return tc.NetConn().Close()
	}
	done := make(chan error, 1)
	go func() { done <- tc.Close() }()
	select {
	case err := <-done:
		return err
	case <-time.After(closeNotifyWait):
		err := tc.NetConn().Close() // ends the blocked close_notify write
		if cerr := <-done; err == nil {
			err = cerr // reports the abandoned alert
		}
		return err
	}
}
