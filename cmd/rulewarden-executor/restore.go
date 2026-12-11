package main

import (
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/executor"
)

// restoreCmd implements `rulewarden-executor restore [--replace] < archive.tar`. It runs
// offline, writes only the executor's state files and never touches the kernel.
func restoreCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	replace := fs.Bool("replace", false, "overwrite existing executor state")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "restore takes no arguments; the archive is read from stdin")
		return 2
	}
	m, err := executor.RestoreState(env("RULEWARDEN_STATE_DIR", "/var/lib/rulewarden-executor"), stdin, *replace)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "restored the executor state from an archive made %s by rulewarden %s\n",
		m.CreatedAt.UTC().Format(time.RFC3339), m.RulewardenVersion)
	return 0
}
