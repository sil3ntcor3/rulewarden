package executor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DetectInput is the evidence used to choose the iptables backend (ADR-0003).
type DetectInput struct {
	Configured     string // RULEWARDEN_BACKEND: "auto", "nft" or "legacy"
	AlternativesTo string // target of the host's /etc/alternatives/iptables symlink, if readable
	NftRules       int    // rules visible to iptables-nft-save
	LegacyRules    int    // rules visible to iptables-legacy-save
}

// Decide chooses the backend or returns an error explaining a mismatch. It never guesses
// silently when the evidence conflicts: managing the wrong backend would mean the host's
// real rules are invisible to us.
func Decide(in DetectInput) (Backend, []string, error) {
	var warnings []string
	alt := Backend("")
	switch {
	case strings.Contains(in.AlternativesTo, "legacy"):
		alt = BackendLegacy
	case strings.Contains(in.AlternativesTo, "nft"):
		alt = BackendNFT
	}

	evidence := Backend("")
	switch {
	case in.NftRules > 0 && in.LegacyRules > 0:
		return "", nil, fmt.Errorf("rules exist in BOTH the nft (%d) and legacy (%d) iptables backends; "+
			"this host mixes backends, which rulewarden refuses to manage. Clean up one backend first", in.NftRules, in.LegacyRules)
	case in.NftRules > 0:
		evidence = BackendNFT
	case in.LegacyRules > 0:
		evidence = BackendLegacy
	}

	cfg := Backend(strings.ToLower(strings.TrimSpace(in.Configured)))
	if cfg == "" || cfg == "auto" {
		cfg = ""
	} else if cfg != BackendNFT && cfg != BackendLegacy {
		return "", nil, fmt.Errorf("RULEWARDEN_BACKEND=%q is invalid (want auto, nft or legacy)", in.Configured)
	}

	// The configured or alternatives choice must agree with where the rules actually are.
	pick := cfg
	if pick == "" {
		pick = alt
	}
	switch {
	case pick != "" && evidence != "" && pick != evidence:
		return "", nil, fmt.Errorf("backend mismatch: expected %s (from %s) but the host's rules are in the %s backend",
			pick, sourceOf(cfg, alt), evidence)
	case pick != "":
		return pick, warnings, nil
	case evidence != "":
		return evidence, warnings, nil
	default:
		warnings = append(warnings, "no rules in either backend and the host's iptables alternative is unreadable; defaulting to nft")
		return BackendNFT, warnings, nil
	}
}

func sourceOf(cfg, alt Backend) string {
	if cfg != "" {
		return "RULEWARDEN_BACKEND"
	}
	return "the host's /etc/alternatives/iptables"
}

// ReadAlternative returns the target of <hostAlternativesDir>/iptables, e.g.
// "/usr/sbin/iptables-nft", or "" if unavailable.
func ReadAlternative(hostAlternativesDir string) string {
	if hostAlternativesDir == "" {
		return ""
	}
	t, err := os.Readlink(filepath.Join(hostAlternativesDir, "iptables"))
	if err != nil {
		return ""
	}
	return t
}

// CountRules counts "-A" lines in iptables-save output.
func CountRules(save string) int {
	n := 0
	for _, l := range strings.Split(save, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "-A ") || (strings.HasPrefix(l, "[") && strings.Contains(l, "] -A ")) {
			n++
		}
	}
	return n
}

// IncompatibleTables returns warnings iptables-nft-save prints when newer userspace wrote
// rules it cannot represent ("# Table `x' is incompatible, use 'nft' tool.").
func IncompatibleTables(save string) []string {
	var out []string
	for _, l := range strings.Split(save, "\n") {
		if strings.Contains(l, "is incompatible") {
			out = append(out, strings.TrimSpace(strings.TrimPrefix(l, "#")))
		}
	}
	return out
}

// DetectBackend gathers evidence with both runners and decides.
func DetectBackend(ctx context.Context, configured, hostAlternativesDir string, nft, legacy Runner) (Backend, []string, error) {
	in := DetectInput{Configured: configured, AlternativesTo: ReadAlternative(hostAlternativesDir)}
	if s, err := nft.Save(ctx, false); err == nil {
		in.NftRules = CountRules(s)
	}
	if s, err := legacy.Save(ctx, false); err == nil {
		in.LegacyRules = CountRules(s)
	}
	return Decide(in)
}
