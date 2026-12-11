package syslog

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFormat(t *testing.T) {
	tm := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	got := string(Format("test", Message{Time: tm, Severity: 5, MsgID: "user.created", Body: []byte(`{"id":1}`)}))
	want := `<109>1 2026-12-08T10:00:00.000000Z test rulewarden - user.created - {"id":1}`
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestFormatEdgeCases(t *testing.T) {
	loc := time.FixedZone("x", 3600)
	tm := time.Date(2026, 12, 8, 11, 0, 0, 123456000, loc)
	got := string(Format("", Message{Time: tm, Severity: 4, MsgID: "", Body: []byte("b")}))
	want := "<108>1 2026-12-08T10:00:00.123456Z - rulewarden - - - b"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	long := strings.Repeat("a", 40)
	got = string(Format("h h\x01é"+strings.Repeat("z", 300), Message{Time: tm, MsgID: "a \t" + long}))
	parts := strings.SplitN(got, " ", 8)
	if parts[2] != "hh"+strings.Repeat("z", 253) {
		t.Fatalf("hostname = %q (len %d)", parts[2], len(parts[2]))
	}
	if parts[5] != strings.Repeat("a", 32) {
		t.Fatalf("msgid = %q", parts[5])
	}
}

func TestSeverity(t *testing.T) {
	cases := map[string]int{
		"auth.login_failed": 4, "auth.login_throttled": 4, "auth.locked": 4, "apply.failed": 4,
		"apply.rolled_back": 4, "drift.detected": 4,
		"user.created": 5, "auth.login": 5,
	}
	for et, want := range cases {
		if got := Severity(et); got != want {
			t.Errorf("Severity(%q) = %d, want %d", et, got, want)
		}
	}
}

func TestValidate(t *testing.T) {
	_, caPEM := newCA(t)
	cases := []struct {
		name string
		c    Config
		bad  bool
	}{
		{"disabled empty", Config{}, false},
		{"udp ok", Config{Enabled: true, Transport: "udp", Host: "logs.example.com", Port: 514}, false},
		{"default port", Config{Enabled: true, Transport: "tcp", Host: "192.0.2.10"}, false},
		{"tls with ca", Config{Enabled: true, Transport: "tls", Host: "logs.example.com", CAPEM: caPEM}, false},
		{"bad transport", Config{Enabled: true, Transport: "http", Host: "logs.example.com"}, true},
		{"empty host enabled", Config{Enabled: true, Transport: "udp"}, true},
		{"host space", Config{Enabled: true, Transport: "udp", Host: "logs example.com"}, true},
		{"host leading dot", Config{Enabled: true, Transport: "udp", Host: ".example.com"}, true},
		{"host leading hyphen", Config{Enabled: true, Transport: "udp", Host: "-example.com"}, true},
		{"port high", Config{Enabled: true, Transport: "udp", Host: "logs.example.com", Port: 70000}, true},
		{"port negative", Config{Enabled: true, Transport: "udp", Host: "logs.example.com", Port: -1}, true},
		{"ca with udp", Config{Enabled: true, Transport: "udp", Host: "logs.example.com", CAPEM: caPEM}, true},
		{"garbage pem", Config{Enabled: true, Transport: "tls", Host: "logs.example.com", CAPEM: "not a pem"}, true},
		{"pem not cert", Config{Enabled: true, Transport: "tls", Host: "logs.example.com",
			CAPEM: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"}, true},
		{"ca too big", Config{Enabled: true, Transport: "tls", Host: "logs.example.com", CAPEM: caPEM + strings.Repeat("#", 64*1024)}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errs := tc.c.Validate()
			if (len(errs) > 0) != tc.bad {
				t.Fatalf("errs = %v, bad = %v", errs, tc.bad)
			}
			for _, e := range errs {
				if strings.Contains(e, "BEGIN") {
					t.Errorf("message echoes PEM: %q", e)
				}
			}
		})
	}
}

func TestAddrString(t *testing.T) {
	cases := []struct {
		c         Config
		addr, str string
	}{
		{Config{Transport: "udp", Host: "logs.example.com"}, "logs.example.com:514", "udp://logs.example.com:514"},
		{Config{Transport: "tcp", Host: "logs.example.com"}, "logs.example.com:514", "tcp://logs.example.com:514"},
		{Config{Transport: "tls", Host: "logs.example.com"}, "logs.example.com:6514", "tls://logs.example.com:6514"},
		{Config{Transport: "tls", Host: "logs.example.com", Port: 7000}, "logs.example.com:7000", "tls://logs.example.com:7000"},
	}
	for _, tc := range cases {
		if got := tc.c.Addr(); got != tc.addr {
			t.Errorf("Addr = %q want %q", got, tc.addr)
		}
		if got := tc.c.String(); got != tc.str {
			t.Errorf("String = %q want %q", got, tc.str)
		}
	}
}

// readFrames reads n octet-counted frames from r.
func readFrames(t *testing.T, r io.Reader, n int) []string {
	t.Helper()
	br := bufio.NewReader(r)
	var out []string
	for i := 0; i < n; i++ {
		lenStr, err := br.ReadString(' ')
		if err != nil {
			t.Fatalf("read length: %v", err)
		}
		l, err := strconv.Atoi(strings.TrimSuffix(lenStr, " "))
		if err != nil {
			t.Fatalf("bad length %q", lenStr)
		}
		buf := make([]byte, l)
		if _, err := io.ReadFull(br, buf); err != nil {
			t.Fatalf("read body: %v", err)
		}
		out = append(out, lenStr+string(buf))
	}
	return out
}

func writeTwo(t *testing.T, c Conn) {
	t.Helper()
	ctx := context.Background()
	if err := c.Write(ctx, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := c.Write(ctx, []byte("world!")); err != nil {
		t.Fatal(err)
	}
}

func TestTCPFraming(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		got <- readFrames(t, c, 2)
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	c, err := Dial(context.Background(), Config{Enabled: true, Transport: "tcp", Host: "127.0.0.1", Port: port})
	if err != nil {
		t.Fatal(err)
	}
	writeTwo(t, c)
	frames := <-got
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 || frames[0] != "5 hello" || frames[1] != "6 world!" {
		t.Fatalf("frames = %q", frames)
	}
}

func TestTLS(t *testing.T) {
	ca, caPEM := newCA(t)
	cert := newServerCert(t, ca)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		got <- readFrames(t, c, 2)
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	c, err := Dial(context.Background(), Config{Enabled: true, Transport: "tls", Host: "localhost", Port: port, CAPEM: caPEM})
	if err != nil {
		t.Fatal(err)
	}
	writeTwo(t, c)
	frames := <-got
	_ = c.Close()
	if len(frames) != 2 || frames[0] != "5 hello" || frames[1] != "6 world!" {
		t.Fatalf("frames = %q", frames)
	}
}

func TestAlive(t *testing.T) {
	ca, caPEM := newCA(t)
	cert := newServerCert(t, ca)
	for _, transport := range []string{"tcp", "tls"} {
		t.Run(transport, func(t *testing.T) {
			var ln net.Listener
			var err error
			if transport == "tls" {
				ln, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
			} else {
				ln, err = net.Listen("tcp", "127.0.0.1:0")
			}
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			accepted, closeIt := make(chan struct{}), make(chan struct{})
			go func() {
				c, err := ln.Accept()
				if err != nil {
					close(accepted)
					return
				}
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				_, _ = c.Write([]byte("unexpected data from the collector"))
				close(accepted)
				<-closeIt
				_ = c.Close()
			}()
			port := ln.Addr().(*net.TCPAddr).Port
			c, err := Dial(context.Background(), Config{Enabled: true, Transport: transport, Host: "localhost", Port: port, CAPEM: map[bool]string{true: caPEM}[transport == "tls"]})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			<-accepted
			for i := range 3 { // the collector sent data: still alive, not a close
				if !c.Alive() {
					t.Fatalf("open connection reported dead (probe %d)", i)
				}
				time.Sleep(5 * time.Millisecond)
			}
			if err := c.Write(context.Background(), []byte("hello")); err != nil {
				t.Fatalf("write after Alive: %v", err)
			}
			close(closeIt)
			deadline := time.Now().Add(5 * time.Second)
			for c.Alive() {
				if time.Now().After(deadline) {
					t.Fatal("closed connection still reported alive")
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	c, err := Dial(context.Background(), Config{Enabled: true, Transport: "udp", Host: "127.0.0.1", Port: pc.LocalAddr().(*net.UDPAddr).Port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !c.Alive() {
		t.Fatal("udp reported dead")
	}
}

func TestTLSWrongCA(t *testing.T) {
	ca, _ := newCA(t)
	_, otherPEM := newCA(t)
	cert := newServerCert(t, ca)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	c, err := Dial(context.Background(), Config{Enabled: true, Transport: "tls", Host: "localhost", Port: port, CAPEM: otherPEM})
	if err == nil {
		_ = c.Close()
		t.Fatal("expected handshake error")
	}
}

func TestTLSBadCAPEM(t *testing.T) {
	_, err := Dial(context.Background(), Config{Enabled: true, Transport: "tls", Host: "localhost", Port: 1, CAPEM: "junk"})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	c, err := Dial(context.Background(), Config{Enabled: true, Transport: "udp", Host: "127.0.0.1", Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Write(context.Background(), []byte("dgram")); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 100)
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "dgram" {
		t.Fatalf("n=%d err=%v buf=%q", n, err, buf[:n])
	}
	err = c.Write(context.Background(), make([]byte, 60*1024+1))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestDialErrors(t *testing.T) {
	if _, err := Dial(context.Background(), Config{Transport: "bogus", Host: "127.0.0.1"}); err == nil {
		t.Error("bogus transport: expected error")
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	if _, err := Dial(context.Background(), Config{Transport: "tcp", Host: "127.0.0.1", Port: port}); err == nil {
		t.Error("closed port: expected error")
	}
}

func TestWriteCancelledContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			_, _ = io.Copy(io.Discard, c)
		}
	}()
	c, err := Dial(context.Background(), Config{Transport: "tcp", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Write(ctx, []byte("x")); err == nil {
		t.Fatal("expected error for cancelled context")
	}
}

func TestWriteDeadline(t *testing.T) {
	old := writeTimeout
	writeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { writeTimeout = old })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		<-done // accept and never read
		_ = c.Close()
	}()
	c, err := Dial(context.Background(), Config{Transport: "tcp", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	err = c.Write(context.Background(), make([]byte, 8<<20))
	if err == nil {
		t.Fatal("expected deadline error")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("write took %v", d)
	}
}

// stalledTLS returns a tls listener port whose connections complete the handshake and are
// then never read.
func stalledTLS(t *testing.T) (port int, caPEM string) {
	t.Helper()
	ca, caPEM := newCA(t)
	cert := newServerCert(t, ca)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		_ = ln.Close()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			go func() {
				<-done
				_ = c.Close()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, caPEM
}

// TestTLSCloseBounded: closing a tls connection to a collector that stopped reading never
// blocks on the close_notify alert for long, whether or not a write failed first.
func TestTLSCloseBounded(t *testing.T) {
	old := writeTimeout
	writeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { writeTimeout = old })
	port, caPEM := stalledTLS(t)
	cfg := Config{Enabled: true, Transport: "tls", Host: "localhost", Port: port, CAPEM: caPEM}

	t.Run("after a failed write", func(t *testing.T) {
		c, err := Dial(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		for {
			if err := c.Write(context.Background(), make([]byte, 1<<20)); err != nil {
				break
			}
		}
		start := time.Now()
		_ = c.Close()
		if d := time.Since(start); d > time.Second {
			t.Fatalf("Close took %v", d)
		}
	})
	t.Run("idle with full buffers", func(t *testing.T) {
		c, err := Dial(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		// Fill the socket buffers behind the tls layer, so no Write of ours failed.
		raw := c.(*conn).nc.(*tls.Conn).NetConn()
		for timeouts := 0; timeouts < 3; {
			_ = raw.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
			if n, err := raw.Write(make([]byte, 4096)); err != nil && n == 0 {
				timeouts++
			} else {
				timeouts = 0
			}
		}
		_ = raw.SetWriteDeadline(time.Time{})
		start := time.Now()
		_ = c.Close()
		if d := time.Since(start); d > time.Second {
			t.Fatalf("Close took %v", d)
		}
	})
}

func newCA(t *testing.T) (*x509.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "test ca " + fmt.Sprint(time.Now().UnixNano())},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	caKeys[cert] = key
	return cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

var caKeys = map[*x509.Certificate]*ecdsa.PrivateKey{}

func newServerCert(t *testing.T, ca *x509.Certificate) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKeys[ca])
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
