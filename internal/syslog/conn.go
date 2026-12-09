package syslog

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"
)

// ErrTooLarge is returned for a udp message that does not fit one datagram.
var ErrTooLarge = errors.New("syslog: message too large for udp")

var (
	writeTimeout = 10 * time.Second
	dialTimeout  = 10 * time.Second
)

// Conn sends already-formatted syslog messages to a collector.
type Conn interface {
	Write(ctx context.Context, msg []byte) error
	// Alive reports whether a tcp or tls connection can still be written to. It is false
	// once the collector closed its end: a write would then appear to succeed while the
	// message is lost, so the caller should redial. udp connections are always alive. Not
	// safe for concurrent use with Write.
	Alive() bool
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
	nc  net.Conn
	udp bool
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
	_, err := c.nc.Read(b[:])
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (c *conn) Close() error { return c.nc.Close() }
