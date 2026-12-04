package web

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
)

// Config is the web service configuration, read from RULEWARDEN_* environment variables.
type Config struct {
	Listen         string         // RULEWARDEN_LISTEN, default 0.0.0.0:9473
	DataDir        string         // RULEWARDEN_DATA_DIR, default /data
	Socket         string         // RULEWARDEN_SOCKET, default /run/rulewarden/executor.sock
	TrustedProxies []netip.Prefix // RULEWARDEN_TRUSTED_PROXIES
	SSHPorts       []uint16       // RULEWARDEN_SSH_PORTS, default 22
	TLSCert        string         // RULEWARDEN_TLS_CERT; empty: self-signed in DataDir/tls
	TLSKey         string         // RULEWARDEN_TLS_KEY
	HostLabel      string         // RULEWARDEN_HOST_LABEL: display name in the header
	Version        string
}

// UIPort returns the port the UI listens on.
func (c Config) UIPort() uint16 {
	ap, err := netip.ParseAddrPort(c.Listen)
	if err != nil {
		if i := strings.LastIndexByte(c.Listen, ':'); i >= 0 {
			if n, err := strconv.ParseUint(c.Listen[i+1:], 10, 16); err == nil {
				return uint16(n)
			}
		}
		return 0
	}
	return ap.Port()
}

// DBPath is the SQLite database path.
func (c Config) DBPath() string { return filepath.Join(c.DataDir, "rulewarden.db") }

// LoadConfig reads the configuration from getenv.
func LoadConfig(getenv func(string) string) (Config, error) {
	get := func(k, def string) string {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
		return def
	}
	c := Config{
		Listen:    get("RULEWARDEN_LISTEN", "0.0.0.0:9473"),
		DataDir:   get("RULEWARDEN_DATA_DIR", "/data"),
		Socket:    get("RULEWARDEN_SOCKET", "/run/rulewarden/executor.sock"),
		TLSCert:   get("RULEWARDEN_TLS_CERT", ""),
		TLSKey:    get("RULEWARDEN_TLS_KEY", ""),
		HostLabel: get("RULEWARDEN_HOST_LABEL", ""),
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return c, fmt.Errorf("set both RULEWARDEN_TLS_CERT and RULEWARDEN_TLS_KEY, or neither")
	}
	if c.UIPort() == 0 {
		return c, fmt.Errorf("RULEWARDEN_LISTEN %q: want host:port", c.Listen)
	}
	for _, s := range splitList(get("RULEWARDEN_TRUSTED_PROXIES", "")) {
		p, err := parsePrefixOrAddr(s)
		if err != nil {
			return c, fmt.Errorf("RULEWARDEN_TRUSTED_PROXIES: %w", err)
		}
		c.TrustedProxies = append(c.TrustedProxies, p)
	}
	for _, s := range splitList(get("RULEWARDEN_SSH_PORTS", "22")) {
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil || n == 0 {
			return c, fmt.Errorf("RULEWARDEN_SSH_PORTS: %q is not a port", s)
		}
		c.SSHPorts = append(c.SSHPorts, uint16(n))
	}
	return c, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parsePrefixOrAddr(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// osGetenv is os.Getenv, as a variable for tests.
