package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/backup"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/store"
	"github.com/sil3ntcor3/rulewarden/internal/web"
)

// isTerminal reports whether f is a character device (a terminal).
func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// backupCmd writes one backup archive to stdout. It refuses a terminal and writes nothing to
// stdout unless the whole archive succeeded. It returns the exit code.
func backupCmd(args []string, stdout, stderr io.Writer, stdoutIsTerminal bool) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "usage: rulewarden backup > rulewarden-backup.tar")
		return 2
	}
	if stdoutIsTerminal {
		fmt.Fprintln(stderr, "refusing to write the backup to a terminal: redirect it to a file, for example > rulewarden-backup.tar")
		return 1
	}
	cfg, err := web.LoadConfig(os.Getenv)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		fmt.Fprintln(stderr, "database:", err)
		return 1
	}
	defer st.Close()
	m, err := backup.Create(context.Background(), backup.Deps{
		Store: st, Exec: executor.Client{Path: cfg.Socket}, Version: version,
		TempDir: cfg.DataDir, Now: time.Now,
	}, stdout)
	if err != nil {
		fmt.Fprintln(stderr, "backup failed:", err)
		return 1
	}
	fmt.Fprintf(stderr, "backup written: %d members, schema %d\n", len(m.Members), m.SchemaVersion)
	return 0
}
