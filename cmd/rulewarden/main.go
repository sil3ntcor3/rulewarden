// Command rulewarden is the unprivileged web service. It has no capabilities; every change to
// the ruleset goes through rulewarden-executor over a Unix socket.
//
// Usage:
//
//	rulewarden [serve]     run the HTTPS UI (default)
//	rulewarden healthcheck probe /healthz on the local listener (for the container HEALTHCHECK)
//	rulewarden recover     unlock, reset-2fa, reset-password, security-defaults or list-admins
//	                       for an admin locked out of the UI (run on the host; see the runbook)
//	rulewarden backup      write one archive of web and executor state to stdout
//	                       (docker compose exec -T web rulewarden backup > rulewarden-<ts>.tar)
//	rulewarden restore [--replace]
//	                       put the web database from an archive on stdin into the data directory
//	                       (stack stopped: docker compose run --rm --no-deps -T web restore < rulewarden-<ts>.tar)
//	rulewarden verify-audit [file]
//	                       check a remote copy of the audit log (syslog lines or NDJSON; stdin
//	                       when the file is omitted or "-"); needs no configuration
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/auth"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/recovery"
	"github.com/sil3ntcor3/rulewarden/internal/store"
	"github.com/sil3ntcor3/rulewarden/internal/web"
)

var version = "dev"

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "serve":
		if err := serve(); err != nil {
			slog.Error("fatal", "err", err)
			os.Exit(1)
		}
	case "healthcheck":
		if err := healthcheck(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "recover":
		os.Exit(recoverCmd(os.Args[2:]))
	case "backup":
		os.Exit(backupCmd(os.Args[2:], os.Stdout, os.Stderr, isTerminal(os.Stdout)))
	case "restore":
		os.Exit(restoreCmd(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	case "verify-audit":
		os.Exit(verifyAuditCmd(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q (want serve, healthcheck, recover, backup, restore, verify-audit or version)\n", cmd)
		os.Exit(2)
	}
}

// verifyAuditCmd checks a remote copy of the audit log, read from the named file or from
// stdin. It needs no configuration or database. Exit codes: 0 verified, 1 broken (hash or
// chain mismatch, or conflicting duplicate), 2 usage, read error or no audit events,
// 3 every hash checks out but events are missing inside the copied range.
func verifyAuditCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 1 {
		fmt.Fprintln(stderr, "usage: rulewarden verify-audit [file]")
		return 2
	}
	in := stdin
	if len(args) == 1 && args[0] != "-" {
		f, err := os.Open(args[0]) //nolint:gosec // the operator names the file to check
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		defer f.Close()
		in = f
	}
	res, err := audit.VerifyCopy(in)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if res.Events == 0 {
		msg := "No audit events found."
		if res.Skipped > 0 {
			msg += " If your collector wraps each line (for example in JSON), extract the message field first."
		}
		fmt.Fprintln(stderr, msg)
		return 2
	}
	code := 0
	switch {
	case res.BrokenAt != 0:
		fmt.Fprintf(stdout, "Audit copy broken at event #%d.\n", res.BrokenAt)
		code = 1
	case len(res.Missing) > 0:
		fmt.Fprintf(stdout, "Audit copy intact but incomplete: %d events (#%d–#%d), %s.\n",
			res.Events, res.First, res.Last, formatMissing(res.Missing))
		code = 3
	default:
		fmt.Fprintf(stdout, "Audit copy verified: %d events (#%d–#%d).\n", res.Events, res.First, res.Last)
	}
	if res.Skipped > 0 {
		fmt.Fprintf(stdout, "Skipped %d lines that are not audit events.\n", res.Skipped)
	}
	return code
}

// maxMissingRanges is how many missing ranges verify-audit lists before summarising.
const maxMissingRanges = 20

// formatMissing renders missing id ranges compactly: "missing #17, #40–#45".
func formatMissing(m []audit.IDRange) string {
	var parts []string
	for i, r := range m {
		if i == maxMissingRanges {
			parts = append(parts, fmt.Sprintf("… and %d more", len(m)-maxMissingRanges))
			break
		}
		if r.From == r.To {
			parts = append(parts, fmt.Sprintf("#%d", r.From))
		} else {
			parts = append(parts, fmt.Sprintf("#%d–#%d", r.From, r.To))
		}
	}
	return "missing " + strings.Join(parts, ", ")
}

// recoverCmd opens the database the way serve does, without starting HTTP or touching the
// executor, and runs one recovery command. It returns the exit code.
func recoverCmd(args []string) int {
	cfg, err := web.LoadConfig(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	key, err := auth.LoadSecretKey(os.Getenv, os.ReadFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "secret key:", err)
		return 1
	}
	box, err := auth.NewSecretBox(key, rand.Reader)
	if err != nil {
		fmt.Fprintln(os.Stderr, "secret key:", err)
		return 1
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "database:", err)
		return 1
	}
	defer st.Close()
	authSvc, err := auth.New(st, box, auth.Config{})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return recovery.Run(context.Background(), recovery.Deps{Store: st, Auth: authSvc, Audit: audit.New(st, store.SystemClock{})},
		args, os.Stdout, os.Stderr)
}

// healthcheck connects to the local listener and accepts exactly the certificate this
// service presents (the self-signed one in the data directory, or RULEWARDEN_TLS_CERT), so
// no certificate check is ever disabled.
func healthcheck() error {
	cfg, err := web.LoadConfig(os.Getenv)
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return err
	}
	if a, err := netip.ParseAddr(host); err != nil || a.IsUnspecified() {
		host = "127.0.0.1"
		if err == nil && a.Is6() {
			host = "::1"
		}
	}
	tc, err := pinnedTLS(cfg)
	if err != nil {
		return err
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}
	resp, err := c.Get("https://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: %s", resp.Status)
	}
	return nil
}

// pinnedTLS trusts only the served certificate chain and verifies it for the first name the
// leaf certificate carries.
func pinnedTLS(cfg web.Config) (*tls.Config, error) {
	path := cfg.TLSCert
	if path == "" {
		path = filepath.Join(cfg.DataDir, "tls", "cert.pem")
	}
	data, err := os.ReadFile(path) //nolint:gosec // the service's own certificate path
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("no certificate in %s", path)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no certificate in %s", path)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	name := ""
	switch {
	case len(leaf.DNSNames) > 0:
		name = leaf.DNSNames[0]
	case len(leaf.IPAddresses) > 0:
		name = leaf.IPAddresses[0].String()
	default:
		return nil, fmt.Errorf("certificate %s has no DNS or IP name", path)
	}
	return &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}, nil
}

func serve() error {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})).With("component", "web")
	slog.SetDefault(log)

	cfg, err := web.LoadConfig(os.Getenv)
	if err != nil {
		return err
	}
	cfg.Version = version

	key, err := auth.LoadSecretKey(os.Getenv, os.ReadFile)
	if err != nil {
		return fmt.Errorf("secret key: %w", err)
	}
	box, err := auth.NewSecretBox(key, rand.Reader)
	if err != nil {
		return fmt.Errorf("secret key: %w", err)
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer st.Close()

	authSvc, err := auth.New(st, box, auth.Config{})
	if err != nil {
		return err
	}
	auditLog := audit.New(st, store.SystemClock{})

	cert, selfSigned, err := web.LoadOrCreateCert(cfg, time.Now())
	if err != nil {
		return fmt.Errorf("tls: %w", err)
	}
	fp := ""
	if selfSigned {
		fp = web.Fingerprint(cert)
		log.Info("using a self-signed certificate; check this fingerprint when your browser warns", "sha256", fp)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if need, err := authSvc.SetupRequired(ctx); err != nil {
		return err
	} else if need {
		tok, err := authSvc.EnsureSetupToken(ctx)
		if err != nil {
			return err
		}
		// The setup token is printed once per start so the operator can read it with
		// `docker compose logs web`. It is single-use and expires.
		log.Warn("first-run setup required: open /setup and enter this token", "setup_token", tok)
	}

	srv, err := web.New(web.Deps{
		Cfg: cfg, Store: st, Auth: authSvc, Audit: auditLog,
		Exec: executor.Client{Path: cfg.Socket}, Log: log, SelfSignedFingerprint: fp,
	})
	if err != nil {
		return err
	}
	srv.Start(ctx)

	if host, _, err := net.SplitHostPort(cfg.Listen); err == nil {
		if a, err := netip.ParseAddr(host); err == nil && a.IsUnspecified() {
			log.Warn("listening on all interfaces; set RULEWARDEN_LISTEN to a management address to narrow exposure", "listen", cfg.Listen)
		}
	}

	hs := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		TLSConfig:         web.TLSConfig(cert),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      150 * time.Second, // an apply waits for the executor (up to 2 min)
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", cfg.Listen, "version", version)
		errc <- hs.ListenAndServeTLS("", "")
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
		sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}
	return nil
}
