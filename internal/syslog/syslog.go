// Package syslog formats RFC 5424 messages and ships them over udp, tcp or tls.
package syslog

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	facility     = 13 // log audit
	maxCAPEM     = 64 * 1024
	maxUDP       = 60 * 1024
	defaultPlain = 514
	defaultTLS   = 6514
	maxMsgID     = 32
	maxHostname  = 255
)

var hostRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

// Config is the syslog forwarding configuration.
type Config struct {
	Enabled   bool   `json:"enabled"`
	Transport string `json:"transport"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	CAPEM     string `json:"ca_pem"`
}

// Validate returns one human-readable message per problem; empty means valid.
func (c Config) Validate() []string {
	var errs []string
	switch c.Transport {
	case "udp", "tcp", "tls":
	case "":
		if c.Enabled {
			errs = append(errs, "Transport must be udp, tcp or tls.")
		}
	default:
		errs = append(errs, "Transport must be udp, tcp or tls.")
	}
	if c.Host == "" {
		if c.Enabled {
			errs = append(errs, "Host is required.")
		}
	} else if !hostRE.MatchString(c.Host) {
		errs = append(errs, "Host must be a DNS name or IPv4 address.")
	}
	if c.Port < 0 || c.Port > 65535 {
		errs = append(errs, "Port must be between 1 and 65535.")
	}
	if c.CAPEM != "" {
		switch {
		case c.Transport != "tls":
			errs = append(errs, "A CA certificate can only be used with tls.")
		case len(c.CAPEM) > maxCAPEM:
			errs = append(errs, "CA certificate must be at most 64 KiB.")
		case !hasCertificate(c.CAPEM):
			errs = append(errs, "CA certificate must contain at least one PEM certificate.")
		}
	}
	return errs
}

func hasCertificate(p string) bool {
	rest := []byte(p)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return false
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(b.Bytes); err == nil {
			return true
		}
	}
}

// Addr returns host:port with the transport's default port applied.
func (c Config) Addr() string {
	port := c.Port
	if port == 0 {
		port = defaultPlain
		if c.Transport == "tls" {
			port = defaultTLS
		}
	}
	return c.Host + ":" + strconv.Itoa(port)
}

// String renders the destination, e.g. tls://logs.example.com:6514.
func (c Config) String() string { return c.Transport + "://" + c.Addr() }

// Message is one syslog event.
type Message struct {
	Time     time.Time
	Severity int
	MsgID    string
	Body     []byte
}

// Severity maps an audit event type to a syslog severity.
func Severity(eventType string) int {
	switch eventType {
	case "auth.login_failed", "auth.login_throttled", "auth.locked", "apply.failed", "apply.rolled_back", "drift.detected":
		return 4
	}
	return 5
}

// Format renders m as an RFC 5424 message (without framing).
func Format(hostname string, m Message) []byte {
	out := fmt.Sprintf("<%d>1 %s %s rulewarden - %s - ",
		facility*8+m.Severity,
		m.Time.UTC().Format("2006-01-02T15:04:05.000000Z"),
		field(hostname, maxHostname),
		field(m.MsgID, maxMsgID))
	return append([]byte(out), m.Body...)
}

// field keeps printable ASCII 33-126, truncates to max and maps empty to "-".
func field(s string, max int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < max; i++ {
		if s[i] >= 33 && s[i] <= 126 {
			b.WriteByte(s[i])
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}
