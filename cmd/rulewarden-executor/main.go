// Command rulewarden-executor is rulewarden's privileged component. It holds CAP_NET_ADMIN,
// accepts only structured operations from the web service over a Unix socket, and owns the
// rollback timer. See docs/adr/0002-privilege-separation.md and 0003-apply-and-rollback.md.
//
// Usage:
//
//	rulewarden-executor [serve]          run the socket server (default)
//	rulewarden-executor rollback-pending roll back an unconfirmed apply and exit (break-glass)
//	rulewarden-executor restore [--replace]  restore the executor state from an archive on stdin (offline)
//	rulewarden-executor status           print status from a running executor
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/owners"
)

var version = "dev"

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// timerBounds reads the rollback timer window from RULEWARDEN_MIN_TIMER and
// RULEWARDEN_MAX_TIMER (seconds; defaults 15 and 600). Both must lie within 15-600 s and the
// minimum must not exceed the maximum (CLAUDE.md invariant 3); anything else is a start-up error.
func timerBounds(getenv func(string) string) (minTimer, maxTimer time.Duration, err error) {
	const lo, hi = 15, 600
	read := func(k string, def int) (int, error) {
		v := getenv(k)
		if v == "" {
			return def, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < lo || n > hi {
			return 0, fmt.Errorf("%s must be a whole number of seconds from %d to %d, got %q", k, lo, hi, v)
		}
		return n, nil
	}
	minS, err := read("RULEWARDEN_MIN_TIMER", lo)
	if err != nil {
		return 0, 0, err
	}
	maxS, err := read("RULEWARDEN_MAX_TIMER", hi)
	if err != nil {
		return 0, 0, err
	}
	if minS > maxS {
		return 0, 0, fmt.Errorf("RULEWARDEN_MIN_TIMER (%d) is greater than RULEWARDEN_MAX_TIMER (%d)", minS, maxS)
	}
	return time.Duration(minS) * time.Second, time.Duration(maxS) * time.Second, nil
}

// timerConfig returns the timer window for the engine and, separately, an error that stops
// serve after start-up recovery. A bad window must never block recovery: rollback-pending arms
// no timer and ignores the variables, and serve recovers with the defaults before it refuses.
func timerConfig(cmd string, getenv func(string) string) (minTimer, maxTimer time.Duration, refuse error) {
	const lo, hi = 15 * time.Second, 600 * time.Second
	if cmd == "rollback-pending" {
		return lo, hi, nil
	}
	minTimer, maxTimer, err := timerBounds(getenv)
	if err != nil {
		return lo, hi, fmt.Errorf("refusing to serve (start-up recovery has run): %w", err)
	}
	return minTimer, maxTimer, nil
}

func parsePrefixes(s string) ([]owners.Prefix, error) {
	var out []owners.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, o, ok := strings.Cut(part, "=")
		if !ok || p == "" || o == "" {
			return nil, fmt.Errorf("RULEWARDEN_EXTRA_TOOL_PREFIXES: %q is not PREFIX=owner", part)
		}
		out = append(out, owners.Prefix{Prefix: p, Owner: o})
	}
	return out, nil
}

// hostSettings are the executor's host settings other than the timer window.
type hostSettings struct {
	foreign   string // "allow" or "deny"
	persist   string // executor.PersistNetfilter or executor.PersistNone
	extra     []owners.Prefix
	noRestore string // non-empty: skip the start-up restore of missing chains, with this reason
}

// settingsConfig reads RULEWARDEN_FOREIGN_EDITS, RULEWARDEN_PERSIST and
// RULEWARDEN_EXTRA_TOOL_PREFIXES. Like timerConfig, a bad value never blocks recovery:
// rollback-pending ignores the first two (it never serves), and serve recovers with the safe
// default for each bad value (deny, none) and gets an error to return after recovery. Recovery
// needs valid extra prefixes only for the start-up restore, which tells tool-owned chains from
// the rest; with bad ones both commands roll back a pending apply but skip that restore.
func settingsConfig(cmd string, getenv func(string) string) (s hostSettings, refuse error) {
	read := func(k, def string) string {
		if v := getenv(k); v != "" {
			return strings.ToLower(v)
		}
		return def
	}
	var errs []error
	extra, err := parsePrefixes(getenv("RULEWARDEN_EXTRA_TOOL_PREFIXES"))
	if err != nil {
		errs = append(errs, err)
		s.noRestore = "start-up restore skipped: " + err.Error()
	} else {
		s.extra = extra
	}
	if cmd == "rollback-pending" {
		s.foreign, s.persist = "deny", executor.PersistNone
		return s, nil
	}
	switch s.foreign = read("RULEWARDEN_FOREIGN_EDITS", "allow"); s.foreign {
	case "allow", "deny":
	default:
		errs = append(errs, fmt.Errorf("RULEWARDEN_FOREIGN_EDITS must be allow or deny, got %q", s.foreign))
		s.foreign = "deny"
	}
	switch s.persist = read("RULEWARDEN_PERSIST", executor.PersistNetfilter); s.persist {
	case executor.PersistNetfilter, executor.PersistNone:
	default:
		errs = append(errs, fmt.Errorf("RULEWARDEN_PERSIST must be %s or %s, got %q", executor.PersistNetfilter, executor.PersistNone, s.persist))
		s.persist = executor.PersistNone
	}
	if len(errs) > 0 {
		return s, fmt.Errorf("refusing to serve (start-up recovery has run): %w", errors.Join(errs...))
	}
	return s, nil
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})).With("component", "executor")
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	if cmd == "version" {
		fmt.Println(version)
		return
	}
	if cmd == "restore" {
		os.Exit(restoreCmd(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	socket := env("RULEWARDEN_SOCKET", "/run/rulewarden/executor.sock")

	if cmd == "status" {
		st, err := executor.Client{Path: socket}.Status(context.Background())
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_ = json.NewEncoder(os.Stdout).Encode(st)
		return
	}
	if cmd != "serve" && cmd != "rollback-pending" {
		fmt.Fprintf(os.Stderr, "unknown command %q (want serve, rollback-pending, restore, status or version)\n", cmd)
		os.Exit(2)
	}

	if err := run(cmd, socket, log); err != nil {
		log.Error("executor failed", "err", err)
		os.Exit(1)
	}
}

func run(cmd, socket string, log *slog.Logger) error {
	ctx := context.Background()
	stateDir := env("RULEWARDEN_STATE_DIR", "/var/lib/rulewarden-executor")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	if cmd == "serve" {
		// Held until run returns, so an offline restore cannot overlap a running executor.
		release, err := executor.LockStateDir(stateDir)
		if errors.Is(err, executor.ErrStateDirLocked) {
			return fmt.Errorf("state directory %s: another executor or a restore is using the state directory", stateDir)
		}
		if err != nil {
			return fmt.Errorf("state directory %s: %w", stateDir, err)
		}
		defer release()
	}
	set, settingsErr := settingsConfig(cmd, os.Getenv)
	minTimer, maxTimer, timerErr := timerConfig(cmd, os.Getenv)

	backend, warnings, err := executor.DetectBackend(ctx, env("RULEWARDEN_BACKEND", "auto"),
		env("RULEWARDEN_HOST_ALTERNATIVES", "/host/etc/alternatives"),
		executor.ExecRunner{Backend: executor.BackendNFT}, executor.ExecRunner{Backend: executor.BackendLegacy})
	if err != nil {
		return fmt.Errorf("iptables backend detection: %w", err)
	}
	for _, w := range warnings {
		log.Warn(w)
	}
	runner := executor.ExecRunner{Backend: backend}
	readOnly := ""
	if save, err := runner.Save(ctx, false); err != nil {
		return fmt.Errorf("cannot read the ruleset with the %s backend: %w", backend, err)
	} else if inc := executor.IncompatibleTables(save); len(inc) > 0 {
		readOnly = "iptables-save reports tables it cannot represent: " + strings.Join(inc, "; ")
		log.Error("starting in READ-ONLY mode", "reason", readOnly)
	}
	if set.noRestore != "" && readOnly == "" {
		// Serve refuses below and rollback-pending exits, so read-only only skips the
		// start-up restore; a pending apply is still rolled back.
		readOnly = set.noRestore
		log.Error("RULEWARDEN_EXTRA_TOOL_PREFIXES is invalid; recovery will not restore missing chains", "reason", readOnly)
	}
	ver, _ := runner.Version(ctx)
	log.Info("executor starting", "version", version, "backend", backend, "iptables", ver, "foreign_edits", set.foreign, "persist", set.persist, "state_dir", stateDir)

	eng := executor.NewEngine(executor.Config{
		StateDir:      stateDir,
		ForeignEdits:  set.foreign == "allow",
		MinTimer:      minTimer,
		MaxTimer:      maxTimer,
		ExtraPrefixes: set.extra,
		Backend:       backend,
		ReadOnly:      readOnly,
		PersistMode:   set.persist,
		PersistFile:   env("RULEWARDEN_PERSIST_FILE", executor.DefaultPersistFile),
		PersistPlugin: env("RULEWARDEN_PERSIST_PLUGIN", executor.DefaultPersistPlugin),
		Version:       version,
		Log:           log,
	}, runner)
	// Always first: roll back anything left unconfirmed by a previous run.
	if err := eng.Recover(ctx); err != nil {
		return fmt.Errorf("recovery: %w", err)
	}
	if cmd == "rollback-pending" {
		log.Info("rollback-pending complete")
		return nil
	}
	if err := errors.Join(settingsErr, timerErr); err != nil {
		return err
	}

	srv := &executor.Server{
		Engine:  eng,
		Path:    socket,
		PeerUID: envInt("RULEWARDEN_WEB_UID", 65532),
		SockGID: envInt("RULEWARDEN_SOCKET_GID", 65532),
		Log:     log,
	}
	l, err := srv.Listen()
	if err != nil {
		return fmt.Errorf("listen on %s: %w", socket, err)
	}
	sctx, stop := signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(sctx, l) }()
	log.Info("executor ready", "socket", socket)

	select {
	case <-sctx.Done():
	case err = <-errc:
	}
	// SIGTERM path: an unconfirmed apply must not outlive the executor.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	eng.Shutdown(shutdownCtx)
	_ = os.Remove(socket)
	log.Info("executor stopped")
	return err
}
