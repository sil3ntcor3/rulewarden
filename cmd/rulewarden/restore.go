package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/backup"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/web"
)

// restoreCmd puts the web database from a backup archive on stdin into the data directory.
// Run it with the stack stopped. It returns the exit code.
func restoreCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	replace := fs.Bool("replace", false, "overwrite an existing database")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: rulewarden restore [--replace] < rulewarden-backup.tar")
		return 2
	}
	cfg, err := web.LoadConfig(os.Getenv)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	m, err := backup.RestoreWeb(context.Background(), stdin, cfg.DataDir, *replace,
		executor.Client{Path: cfg.Socket, Timeout: 2 * time.Second})
	if err != nil {
		fmt.Fprintln(stderr, "restore failed:", err)
		return 1
	}
	fmt.Fprintf(stdout, "restored the web database from an archive made %s by rulewarden %s; next restore the executor state (docker compose run --rm --no-deps -T executor restore ... < the same archive), then start the stack with docker compose up -d\n",
		m.CreatedAt.Format(time.RFC3339), m.RulewardenVersion)
	return 0
}
