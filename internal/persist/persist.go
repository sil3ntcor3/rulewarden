// Package persist decides what part of the confirmed ruleset survives a reboot and renders
// it as the netfilter-persistent boot file (docs/adr/0004-persistence.md).
//
// The persistable part is everything not owned by a tool: rulewarden's RW-* chains and
// hooks, unowned user chains, unowned rules in built-in chains, and built-in policies.
// Tool-owned rules and chains (Docker, ufw, ...) are runtime-only, because the tool rebuilds
// them itself. A rulewarden hook that lives inside a tool's chain (the FORWARD hook in
// DOCKER-USER) is written at the top of the built-in chain that jumps to that tool chain,
// because the tool chain does not exist yet when the file is loaded early in boot.
//
// It also builds the change set that restores a confirmed state (history revert, drift
// discard, start-up restore) without touching tool-owned rules.
package persist

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// Persistable returns the part of the classified ruleset rs that is restored at boot, and a
// note for every rule it had to leave out. Tables with nothing but ACCEPT policies are left
// out, so restoring the file flushes as few tables as possible.
func Persistable(rs *rules.Ruleset) (*rules.Ruleset, []string) {
	out := &rules.Ruleset{Family: rules.FamilyIPv4}
	var notes []string
	if rs == nil {
		return out, nil
	}
	out.IPSets = rs.IPSets.Clone()
	for _, t := range rs.Tables {
		nt, n := persistTable(t)
		notes = append(notes, n...)
		if hasContent(nt) {
			out.Tables = append(out.Tables, nt)
		}
	}
	return out, notes
}

func persistTable(t *rules.Table) (*rules.Table, []string) {
	var notes []string
	kept := map[string]bool{}
	for _, c := range t.Chains {
		if !isToolChain(c) {
			kept[c.Name] = true
		}
	}
	hoisted := hoistHooks(t, func(c *rules.Chain) bool { return isToolChain(c) }, &notes)

	nt := &rules.Table{Name: t.Name}
	for _, c := range t.Chains {
		if !kept[c.Name] {
			continue
		}
		nc := c.Clone()
		nc.Rules = append([]*rules.Rule(nil), cloneRules(hoisted[c.Name])...)
		for i, r := range c.Rules {
			if r.Owner.Kind == rules.OwnerTool {
				continue
			}
			if tgt, ok := rules.JumpTarget(r); ok && !kept[tgt] {
				notes = append(notes, fmt.Sprintf("%s/%s rule %d jumps to %s, which is not persisted: left out", t.Name, c.Name, i+1, tgt))
				continue
			}
			nc.Rules = append(nc.Rules, r.Clone())
		}
		nt.Chains = append(nt.Chains, nc)
	}
	return nt, notes
}

// hoistHooks collects the rulewarden hooks inside the chains selected by moved, keyed by the
// built-in chain of the same table that jumps to the selected chain. Hooks with no such
// built-in chain get a note.
func hoistHooks(t *rules.Table, moved func(*rules.Chain) bool, notes *[]string) map[string][]*rules.Rule {
	out := map[string][]*rules.Rule{}
	for _, c := range t.Chains {
		if !moved(c) {
			continue
		}
		var hooks []*rules.Rule
		for _, r := range c.Rules {
			if isHookRule(c.Name, r) {
				hooks = append(hooks, r)
			}
		}
		if len(hooks) == 0 {
			continue
		}
		parent := builtinParent(t, c.Name)
		if parent == "" {
			*notes = append(*notes, fmt.Sprintf("%s/%s holds a rulewarden hook but no built-in chain jumps to it: hook left out", t.Name, c.Name))
			continue
		}
		out[parent] = append(out[parent], hooks...)
	}
	return out
}

// builtinParent returns the first built-in chain of t with a rule jumping to name.
func builtinParent(t *rules.Table, name string) string {
	for _, c := range t.Chains {
		if !c.Builtin {
			continue
		}
		for _, r := range c.Rules {
			if tgt, ok := rules.JumpTarget(r); ok && tgt == name {
				return c.Name
			}
		}
	}
	return ""
}

func hasContent(t *rules.Table) bool {
	for _, c := range t.Chains {
		if !c.Builtin || len(c.Rules) > 0 || (c.Policy != "" && c.Policy != "ACCEPT") {
			return true
		}
	}
	return false
}

func cloneRules(in []*rules.Rule) []*rules.Rule {
	out := make([]*rules.Rule, 0, len(in))
	for _, r := range in {
		out = append(out, r.Clone())
	}
	return out
}

// HasManaged reports whether rs has at least one rulewarden-owned (RW-*) chain.
func HasManaged(rs *rules.Ruleset) bool {
	if rs == nil {
		return false
	}
	for _, t := range rs.Tables {
		for _, c := range t.Chains {
			if strings.HasPrefix(c.Name, rules.ManagedPrefix) {
				return true
			}
		}
	}
	return false
}

// StateHash identifies a ruleset's behaviour: the SHA-256 of its canonical text (no
// counters). Web and executor compute it from their own snapshots to agree on what was
// reviewed.
func StateHash(rs *rules.Ruleset) string {
	sum := sha256.Sum256([]byte(rules.Render(rs)))
	return hex.EncodeToString(sum[:])
}

// Header lines of the boot file.
const (
	headerMarker    = "# Managed by rulewarden."
	headerConfirmed = "# rulewarden-confirmed: "
	headerHash      = "# rulewarden-sha256: "
)

// File renders the boot file for the classified confirmed ruleset rs: a header with the
// confirmation time and the SHA-256 of the body, then the persistable part. It returns the
// notes from Persistable.
func File(rs *rules.Ruleset, confirmed time.Time) (string, []string) {
	p, notes := Persistable(rs)
	body := rules.Render(p)
	sum := sha256.Sum256([]byte(body))
	var b strings.Builder
	b.WriteString(headerMarker + " Edit rules in its web UI. Do not run \"netfilter-persistent save\":\n")
	b.WriteString("# it would write Docker's runtime rules into this file.\n")
	b.WriteString(headerConfirmed + confirmed.UTC().Format(time.RFC3339) + "\n")
	b.WriteString(headerHash + hex.EncodeToString(sum[:]) + "\n")
	b.WriteString(body)
	return b.String(), notes
}

// FileState is the result of checking a boot file.
type FileState string

// File states.
const (
	FileMissing  FileState = "missing"  // no file
	FileIntact   FileState = "intact"   // written by rulewarden and unchanged since
	FileModified FileState = "modified" // written by rulewarden, then edited
	FileForeign  FileState = "foreign"  // not written by rulewarden (for example "netfilter-persistent save")
)

// Check reports the state of a boot file's text and, if rulewarden wrote it, when the
// state it holds was confirmed.
func Check(text string) (FileState, time.Time) {
	var hash string
	var confirmed time.Time
	marked := false
	rest := text
	for strings.HasPrefix(rest, "#") && !strings.HasPrefix(rest, "# rulewarden-ipset ") {
		line, after, _ := strings.Cut(rest, "\n")
		rest = after
		switch {
		case strings.HasPrefix(line, headerMarker):
			marked = true
		case strings.HasPrefix(line, headerConfirmed):
			confirmed, _ = time.Parse(time.RFC3339, strings.TrimPrefix(line, headerConfirmed))
		case strings.HasPrefix(line, headerHash):
			hash = strings.TrimPrefix(line, headerHash)
		}
	}
	if !marked || hash == "" {
		return FileForeign, time.Time{}
	}
	sum := sha256.Sum256([]byte(rest))
	if hex.EncodeToString(sum[:]) != hash {
		return FileModified, confirmed
	}
	return FileIntact, confirmed
}
