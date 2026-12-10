//go:build dockerhost

// Real-Docker tests for the weekly "docker-hooks" workflow. They restart the Docker daemon
// and edit the host firewall, so they run only on a throwaway CI runner:
//
//	sudo RW_DOCKERHOST=1 bin/dockerhost.test -test.v
//
// They are skipped unless RW_DOCKERHOST=1 and the effective uid is 0. Never run them on a
// machine you care about.
package executor

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	// The image pinned in the Dockerfile; a published port creates Docker's NAT and filter
	// rules without needing a listener.
	dhImage     = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
	dhContainer = "rw-dockerhost"
	dhHook      = "filter/DOCKER-USER→RW-FORWARD"
)

func requireDockerHost(t *testing.T) {
	t.Helper()
	if os.Getenv("RW_DOCKERHOST") != "1" {
		t.Skip("set RW_DOCKERHOST=1 on a throwaway CI runner with Docker installed")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
}

// dh runs a command with a fixed argv and returns its combined output.
func dh(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput() //nolint:gosec // test helper: fixed argv, never a shell
	return strings.TrimSpace(string(out)), err
}

func dhMust(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := dh(name, args...)
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
	return out
}

// dhWaitDocker waits for the daemon to answer after a start or restart.
func dhWaitDocker(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := dh("docker", "info"); err == nil {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatal("docker did not come back within 90s")
}

// dhHookPos returns whether DOCKER-USER exists and the 1-based position of the hook in it (0 when absent).
func dhHookPos() (exists bool, pos int) {
	out, err := dh("iptables", "-t", "filter", "-S", "DOCKER-USER")
	if err != nil {
		return false, 0
	}
	n := 0
	for _, l := range strings.Split(out, "\n") {
		if !strings.HasPrefix(l, "-A DOCKER-USER ") {
			continue
		}
		n++
		if pos == 0 && strings.HasSuffix(l, " -j RW-FORWARD") {
			pos = n
		}
	}
	return true, pos
}

// dhCleanup removes what the tests created; failures are ignored (best effort).
func dhCleanup() {
	_, _ = dh("docker", "rm", "-f", dhContainer)
	for {
		if _, err := dh("iptables", "-t", "filter", "-D", "DOCKER-USER", "-j", "RW-FORWARD"); err != nil {
			break
		}
	}
	_, _ = dh("iptables", "-t", "filter", "-F", "RW-FORWARD")
	_, _ = dh("iptables", "-t", "filter", "-X", "RW-FORWARD")
}

// dhSetup creates RW-FORWARD with a marker rule, starts a container that publishes a port
// (so Docker has created DOCKER-USER and its NAT/filter rules) and hooks RW-FORWARD first
// in DOCKER-USER.
func dhSetup(t *testing.T) {
	t.Helper()
	dhCleanup()
	t.Cleanup(dhCleanup)
	dhMust(t, "docker", "run", "-d", "--name", dhContainer, "-p", "8080:80", dhImage, "sleep", "infinity")
	dhMust(t, "iptables", "-t", "filter", "-N", "RW-FORWARD")
	dhMust(t, "iptables", "-t", "filter", "-A", "RW-FORWARD", "-m", "comment", "--comment", "rw-marker", "-j", "RETURN")
	dhMust(t, "iptables", "-t", "filter", "-I", "DOCKER-USER", "1", "-j", "RW-FORWARD")
}

// dhSummary appends markdown to $GITHUB_STEP_SUMMARY, or logs it when that is unset.
func dhSummary(t *testing.T, format string, a ...any) {
	t.Helper()
	text := fmt.Sprintf(format, a...)
	path := os.Getenv("GITHUB_STEP_SUMMARY")
	if path == "" {
		t.Log(text)
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600) //nolint:gosec // CI-provided summary path
	if err != nil {
		t.Logf("cannot open the step summary: %v\n%s", err, text)
		return
	}
	defer f.Close()
	if _, err := io.WriteString(f, text+"\n"); err != nil {
		t.Logf("cannot write the step summary: %v", err)
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// TestDockerRestartKeepsHook records whether Docker keeps DOCKER-USER and rulewarden's hook
// in it across a daemon restart. The findings never fail the test; setup errors do.
func TestDockerRestartKeepsHook(t *testing.T) {
	requireDockerHost(t)
	dhSetup(t)

	beforeExists, beforePos := dhHookPos()
	dhMust(t, "systemctl", "restart", "docker")
	dhWaitDocker(t)
	// A restarted daemon leaves the container stopped (no restart policy); start it again so
	// Docker re-creates its per-container rules.
	if out, err := dh("docker", "start", dhContainer); err != nil {
		t.Logf("docker start: %v: %s", err, out)
	}
	time.Sleep(2 * time.Second)

	exists, pos := dhHookPos()
	rwForward := "no"
	if _, err := dh("iptables", "-t", "filter", "-S", "RW-FORWARD"); err == nil {
		rwForward = "yes"
	}
	version := dhMust(t, "docker", "version", "--format", "{{.Server.Version}}")
	posText := "absent"
	if pos > 0 {
		posText = fmt.Sprintf("%d", pos)
	}
	dhSummary(t, "### Docker %s restart: DOCKER-USER and the rulewarden hook\n\n"+
		"| | Before restart | After restart |\n|---|---|---|\n"+
		"| DOCKER-USER exists | %s | %s |\n"+
		"| `-j RW-FORWARD` hook present | %s | %s |\n"+
		"| Hook position in DOCKER-USER | %d | %s |\n"+
		"| RW-FORWARD chain exists | yes | %s |\n",
		version, yesNo(beforeExists), yesNo(exists), yesNo(beforePos > 0), yesNo(pos > 0), beforePos, posText, rwForward)
}

// TestRepairAgainstDocker moves the hook down in the real DOCKER-USER and checks that the
// executor's repair-hooks puts it back first.
func TestRepairAgainstDocker(t *testing.T) {
	requireDockerHost(t)
	dhSetup(t)

	runner := ExecRunner{Backend: BackendNFT}
	confirmed, err := runner.Save(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "last-confirmed.rules"), []byte(confirmed), 0o600); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(Config{StateDir: dir, MinTimer: time.Second, MaxTimer: time.Minute, Backend: BackendNFT,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, runner)

	dhMust(t, "iptables", "-t", "filter", "-I", "DOCKER-USER", "1", "-s", "192.0.2.1/32", "-j", "RETURN")
	if _, pos := dhHookPos(); pos != 2 {
		t.Fatalf("setup: hook at position %d, want 2", pos)
	}

	o, err := e.RepairHooks(context.Background(), "dockerhost-test", []string{dhHook})
	if err != nil {
		t.Fatal(err)
	}
	if o.Result != "hooks-repaired" || len(o.Repairs) != 1 {
		t.Fatalf("outcome = %+v", o)
	}
	if _, pos := dhHookPos(); pos != 1 {
		t.Fatalf("hook at position %d after repair, want 1", pos)
	}
}
