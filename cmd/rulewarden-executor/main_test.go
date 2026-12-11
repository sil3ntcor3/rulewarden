package main

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/executor"
)

func TestVersionCommand(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go binary not found")
	}
	bin := filepath.Join(t.TempDir(), "rulewarden-executor")
	build := exec.Command(goBin, "build", "-ldflags", "-X main.version=v9.9.9-test", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	cmd := exec.Command(bin, "version")
	cmd.Env = []string{} // no socket, state dir or other environment
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("run: %v\nstderr: %s", err, stderr.String())
	}
	if got, want := stdout.String(), "v9.9.9-test\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
}

func TestTimerBounds(t *testing.T) {
	cases := []struct {
		name     string
		env      map[string]string
		min, max time.Duration
		err      bool
	}{
		{name: "defaults", min: 15 * time.Second, max: 600 * time.Second},
		{name: "narrower window", env: map[string]string{"RULEWARDEN_MIN_TIMER": "30", "RULEWARDEN_MAX_TIMER": "300"}, min: 30 * time.Second, max: 300 * time.Second},
		{name: "edges", env: map[string]string{"RULEWARDEN_MIN_TIMER": "15", "RULEWARDEN_MAX_TIMER": "600"}, min: 15 * time.Second, max: 600 * time.Second},
		{name: "min below 15", env: map[string]string{"RULEWARDEN_MIN_TIMER": "1"}, err: true},
		{name: "min zero", env: map[string]string{"RULEWARDEN_MIN_TIMER": "0"}, err: true},
		{name: "min negative", env: map[string]string{"RULEWARDEN_MIN_TIMER": "-5"}, err: true},
		{name: "max above 600", env: map[string]string{"RULEWARDEN_MAX_TIMER": "3600"}, err: true},
		{name: "max overflows a Duration", env: map[string]string{"RULEWARDEN_MAX_TIMER": "9223372036854775807"}, err: true},
		{name: "min above max", env: map[string]string{"RULEWARDEN_MIN_TIMER": "300", "RULEWARDEN_MAX_TIMER": "60"}, err: true},
		{name: "not a number", env: map[string]string{"RULEWARDEN_MAX_TIMER": "ten minutes"}, err: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lo, hi, err := timerBounds(func(k string) string { return c.env[k] })
			if c.err {
				if err == nil {
					t.Fatalf("got [%s, %s], want an error", lo, hi)
				}
				return
			}
			if err != nil || lo != c.min || hi != c.max {
				t.Fatalf("got [%s, %s] %v, want [%s, %s]", lo, hi, err, c.min, c.max)
			}
		})
	}
}

// A bad timer window never blocks recovery: rollback-pending ignores it, and serve gets the
// defaults for start-up recovery plus an error it returns only after recovery has run.
func TestTimerConfigNeverBlocksRecovery(t *testing.T) {
	bad := func(k string) string {
		return map[string]string{"RULEWARDEN_MIN_TIMER": "1", "RULEWARDEN_MAX_TIMER": "99999"}[k]
	}
	for _, cmd := range []string{"serve", "rollback-pending"} {
		lo, hi, refuse := timerConfig(cmd, bad)
		if lo != 15*time.Second || hi != 600*time.Second {
			t.Fatalf("%s: window [%s, %s], want the defaults", cmd, lo, hi)
		}
		if cmd == "rollback-pending" && refuse != nil {
			t.Fatalf("rollback-pending: %v, want no error", refuse)
		}
		if cmd == "serve" && (refuse == nil || !strings.Contains(refuse.Error(), "RULEWARDEN_MIN_TIMER")) {
			t.Fatalf("serve: %v, want an error naming the variable", refuse)
		}
	}
	good := func(k string) string { return map[string]string{"RULEWARDEN_MAX_TIMER": "300"}[k] }
	if lo, hi, refuse := timerConfig("serve", good); refuse != nil || lo != 15*time.Second || hi != 300*time.Second {
		t.Fatalf("serve, good window: [%s, %s] %v", lo, hi, refuse)
	}
}

// A bad host setting never blocks recovery, like a bad timer window: rollback-pending ignores
// RULEWARDEN_FOREIGN_EDITS and RULEWARDEN_PERSIST, and serve recovers with safe defaults
// (deny, none) before it refuses. Without valid extra tool prefixes the executor cannot tell
// which chains are tool-owned, so both commands skip the start-up restore of missing chains.
func TestSettingsConfigNeverBlocksRecovery(t *testing.T) {
	envOf := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	bad := envOf(map[string]string{
		"RULEWARDEN_FOREIGN_EDITS":       "sometimes",
		"RULEWARDEN_PERSIST":             "disk",
		"RULEWARDEN_EXTRA_TOOL_PREFIXES": "NOEQUALS",
	})
	for _, cmd := range []string{"serve", "rollback-pending"} {
		s, refuse := settingsConfig(cmd, bad)
		if s.foreign != "deny" || s.persist != executor.PersistNone || s.extra != nil {
			t.Fatalf("%s: settings %+v, want the safe defaults", cmd, s)
		}
		if s.noRestore == "" || !strings.Contains(s.noRestore, "RULEWARDEN_EXTRA_TOOL_PREFIXES") {
			t.Fatalf("%s: noRestore %q, want a reason naming the prefixes variable", cmd, s.noRestore)
		}
		if cmd == "rollback-pending" && refuse != nil {
			t.Fatalf("rollback-pending: %v, want no error", refuse)
		}
		if cmd == "serve" {
			if refuse == nil {
				t.Fatal("serve: no error, want a refusal")
			}
			for _, k := range []string{"start-up recovery has run", "RULEWARDEN_FOREIGN_EDITS", "RULEWARDEN_PERSIST", "RULEWARDEN_EXTRA_TOOL_PREFIXES"} {
				if !strings.Contains(refuse.Error(), k) {
					t.Fatalf("serve: %v, want it to name %s", refuse, k)
				}
			}
		}
	}

	// One bad setting leaves the valid ones in force for recovery.
	s, refuse := settingsConfig("serve", envOf(map[string]string{
		"RULEWARDEN_FOREIGN_EDITS":       "maybe",
		"RULEWARDEN_EXTRA_TOOL_PREFIXES": "ACME-=acme",
	}))
	if refuse == nil || len(s.extra) != 1 || s.extra[0].Prefix != "ACME-" || s.noRestore != "" {
		t.Fatalf("serve, one bad setting: %+v %v", s, refuse)
	}

	// rollback-pending keeps valid prefixes so the start-up restore classifies chains as serve does.
	s, refuse = settingsConfig("rollback-pending", envOf(map[string]string{"RULEWARDEN_EXTRA_TOOL_PREFIXES": "ACME-=acme"}))
	if refuse != nil || len(s.extra) != 1 || s.noRestore != "" || s.foreign != "deny" {
		t.Fatalf("rollback-pending, good prefixes: %+v %v", s, refuse)
	}

	// Unset and valid values behave as before.
	s, refuse = settingsConfig("serve", envOf(nil))
	if refuse != nil || s.foreign != "allow" || s.persist != executor.PersistNetfilter || s.extra != nil || s.noRestore != "" {
		t.Fatalf("serve, defaults: %+v %v", s, refuse)
	}
	s, refuse = settingsConfig("serve", envOf(map[string]string{"RULEWARDEN_FOREIGN_EDITS": "DENY", "RULEWARDEN_PERSIST": "none"}))
	if refuse != nil || s.foreign != "deny" || s.persist != executor.PersistNone {
		t.Fatalf("serve, valid values: %+v %v", s, refuse)
	}
}
