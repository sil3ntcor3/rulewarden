package main

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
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
