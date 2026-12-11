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
	foreign := strings.ToLower(env("RULEWARDEN_FOREIGN_EDITS", "allow"))
	if foreign != "allow" && foreign != "deny" {
		return fmt.Errorf("RULEWARDEN_FOREIGN_EDITS must be allow or deny, got %q", foreign)
	}
	persistMode := strings.ToLower(env("RULEWARDEN_PERSIST", executor.PersistNetfilter))
	if persistMode != executor.PersistNetfilter && persistMode != executor.PersistNone {
		return fmt.Errorf("RULEWARDEN_PERSIST must be %s or %s, got %q", executor.PersistNetfilter, executor.PersistNone, persistMode)
	}
	extra, err := parsePrefixes(os.Getenv("RULEWARDEN_EXTRA_TOOL_PREFIXES"))
	if err != nil {
		return err
	}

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
	ver, _ := runner.Version(ctx)
	log.Info("executor starting", "version", version, "backend", backend, "iptables", ver, "foreign_edits", foreign, "persist", persistMode, "state_dir", stateDir)

	eng := executor.NewEngine(executor.Config{
		StateDir:      stateDir,
		ForeignEdits:  foreign == "allow",
		MinTimer:      time.Duration(envInt("RULEWARDEN_MIN_TIMER", 15)) * time.Second,
		MaxTimer:      time.Duration(envInt("RULEWARDEN_MAX_TIMER", 600)) * time.Second,
		ExtraPrefixes: extra,
		Backend:       backend,
		ReadOnly:      readOnly,
		PersistMode:   persistMode,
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
