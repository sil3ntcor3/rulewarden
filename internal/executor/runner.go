package executor

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Backend is the iptables backend in use on the host.
type Backend string

const (
	BackendNFT    Backend = "nft"
	BackendLegacy Backend = "legacy"
)

// Runner is the executor's only interface to the kernel. The real implementation runs the
// iptables binaries with fixed argument vectors (never a shell) and passes restore payloads
// on stdin. Tests substitute a fake.
type Runner interface {
	Save(ctx context.Context, counters bool) (string, error)
	SetMatchReady() bool
	SetNames(ctx context.Context) (string, error)
	SaveSet(ctx context.Context, name string) (string, error)
	RestoreSets(ctx context.Context, payload string) error
	Restore(ctx context.Context, payload string, test bool) error
	Version(ctx context.Context) (string, error)
	NftListTables(ctx context.Context) (string, error)
	NftListTable(ctx context.Context, family, name string) (string, error)
	NftListTableStateless(ctx context.Context, family, name string) (string, error)
}

// ExecRunner runs the real binaries for one backend.
type ExecRunner struct {
	Backend Backend
	Timeout time.Duration // per command; default 30s
}

func (r ExecRunner) bin(tool string) string {
	// Debian/Ubuntu ship iptables-nft-save, iptables-legacy-restore, ... as symlinks to the
	// xtables multi-binaries. Using explicit names avoids depending on update-alternatives
	// inside the container.
	return "iptables-" + string(r.Backend) + "-" + tool
}

func (r ExecRunner) run(ctx context.Context, stdin string, name string, args ...string) (string, error) {
	to := r.Timeout
	if to == 0 {
		to = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // name is one of the fixed iptables/ipset/nft binaries; argv is never shell-parsed
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// Save runs iptables-<backend>-save.
func (r ExecRunner) Save(ctx context.Context, counters bool) (string, error) {
	var args []string
	if counters {
		args = append(args, "-c")
	}
	return r.run(ctx, "", r.bin("save"), args...)
}

// Restore runs iptables-<backend>-restore --noflush [--test] with payload on stdin.
func (r ExecRunner) Restore(ctx context.Context, payload string, test bool) error {
	args := []string{"--noflush"}
	if test {
		args = append(args, "--test")
	}
	if r.Backend == BackendLegacy {
		// Wait for the xtables lock (shared with the host via a bind mount) so we serialise
		// with Docker's own iptables calls.
		args = append(args, "-w", "10")
	}
	_, err := r.run(ctx, payload, r.bin("restore"), args...)
	return err
}

// Version returns "iptables v1.8.11 (nf_tables)" style output.
func (r ExecRunner) Version(ctx context.Context) (string, error) {
	out, err := r.run(ctx, "", "iptables-"+string(r.Backend), "--version")
	return strings.TrimSpace(out), err
}

// NftListTables runs `nft list tables` (read-only). Only meaningful on the nft backend.
func (r ExecRunner) NftListTables(ctx context.Context) (string, error) {
	return r.run(ctx, "", "nft", "list", "tables")
}

// NftListTable runs `nft list table <family> <name>` (read-only).
func (r ExecRunner) NftListTable(ctx context.Context, family, name string) (string, error) {
	if !safeNftIdent(family) || !safeNftIdent(name) {
		return "", fmt.Errorf("invalid nft table identifier")
	}
	return r.run(ctx, "", "nft", "list", "table", family, name)
}

// NftListTableStateless runs `nft --stateless list table <family> <name>` (read-only): the
// listing without counters, quotas or other stateful values, so traffic never looks like a change.
func (r ExecRunner) NftListTableStateless(ctx context.Context, family, name string) (string, error) {
	if !safeNftIdent(family) || !safeNftIdent(name) {
		return "", fmt.Errorf("invalid nft table identifier")
	}
	return r.run(ctx, "", "nft", "--stateless", "list", "table", family, name)
}

func safeNftIdent(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
