package web

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/owners"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// liveState is the live ruleset as seen by this request.
type liveState struct {
	Snapshot *executor.Snapshot
	Status   *executor.Status
	RS       *rules.Ruleset
	Tools    []string // tool owners present
	Unlocked map[string]bool
	// ToolConflicts are the firewall managers active alongside rulewarden (owners.Conflicts).
	ToolConflicts []string
}

const settingUnlocked = "protection.unlocked_owners"

func (s *Server) unlockedOwners(ctx context.Context) map[string]bool {
	var list []string
	if err := s.Store.GetSetting(ctx, settingUnlocked, &list); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.Log.Warn("cannot read protection settings", "err", err)
	}
	m := map[string]bool{}
	for _, o := range list {
		m[o] = true
	}
	return m
}

func (s *Server) classifier(st *executor.Status) owners.Classifier {
	if st == nil {
		return owners.Classifier{}
	}
	return owners.Classifier{Extra: st.ExtraPrefixes}
}

// live fetches, parses and classifies the live ruleset.
func (s *Server) live(ctx context.Context, counters bool) (*liveState, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	st, err := s.Exec.Status(ctx)
	if err != nil {
		return nil, fmt.Errorf("executor unreachable: %w", err)
	}
	snap, err := s.Exec.Snapshot(ctx, counters)
	if err != nil {
		return nil, err
	}
	rs, err := rules.ParseLive(snap.SaveText)
	if err != nil {
		return nil, fmt.Errorf("cannot parse the live ruleset: %w", err)
	}
	tools := s.classifier(st).Classify(rs)
	conflicts := owners.Conflicts(rs, snap.NativeTables)
	s.conflicts.set(conflicts) // the layout's banners follow the newest live state
	return &liveState{Snapshot: snap, Status: st, RS: rs, Tools: tools, Unlocked: s.unlockedOwners(ctx),
		ToolConflicts: conflicts}, nil
}

// editable reports whether a chain or rule with this owner may be edited now.
func (ls *liveState) editable(o rules.Owner) bool {
	return o.Kind != rules.OwnerTool || ls.Unlocked[o.Name]
}

// classifyDraft returns the draft ruleset (classified) and its issues.
func (s *Server) classifyDraft(ls *liveState, cs rules.ChangeSet) (*rules.Ruleset, []rules.Issue) {
	d, issues := rules.ApplyChangeSet(ls.RS, cs)
	if d != nil {
		s.classifier(ls.Status).Classify(d)
	}
	return d, issues
}

// chainGroup groups a table's chains for the chain list (spec §3.2).
type chainGroup struct {
	Title  string
	Owner  string
	Locked bool
	Chains []*rules.Chain
}

func groupChains(t *rules.Table, unlocked map[string]bool) []chainGroup {
	if t == nil {
		return nil
	}
	var builtin, rw, other []*rules.Chain
	tool := map[string][]*rules.Chain{}
	for _, c := range t.Chains {
		switch {
		case c.Builtin:
			builtin = append(builtin, c)
		case strings.HasPrefix(c.Name, rules.ManagedPrefix):
			rw = append(rw, c)
		case c.Owner.Kind == rules.OwnerTool:
			tool[c.Owner.Name] = append(tool[c.Owner.Name], c)
		default:
			other = append(other, c)
		}
	}
	out := []chainGroup{{Title: "Built-in", Chains: builtin}}
	if len(rw) > 0 {
		out = append(out, chainGroup{Title: "rulewarden", Chains: rw})
	}
	if len(other) > 0 {
		out = append(out, chainGroup{Title: "Other user chains", Chains: other})
	}
	var names []string
	for n := range tool {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		out = append(out, chainGroup{Title: n, Owner: n, Locked: !unlocked[n], Chains: tool[n]})
	}
	return out
}

// exposure lists INPUT ACCEPT rules that open ports (dashboard summary).
func exposure(rs *rules.Ruleset) (policy string, open []string) {
	in := rs.Lookup("filter", "INPUT")
	if in == nil {
		return "ACCEPT", nil
	}
	var walk func(c *rules.Chain, depth int)
	walk = func(c *rules.Chain, depth int) {
		if depth > 4 || c == nil {
			return
		}
		for _, r := range c.Rules {
			if r.Target == nil {
				continue
			}
			if r.Target.Name == "ACCEPT" {
				if desc := describeOpen(r); desc != "" {
					open = append(open, desc)
				}
			} else if sub := rs.Lookup("filter", r.Target.Name); sub != nil && !sub.Builtin {
				walk(sub, depth+1)
			}
		}
	}
	walk(in, 0)
	return in.Policy, open
}

func describeOpen(r *rules.Rule) string {
	var port string
	for _, m := range r.Matches {
		for _, o := range m.Options {
			if (o.Name == "--dport" || o.Name == "--dports") && len(o.Args) == 1 && !o.Negated {
				port = o.Args[0]
			}
		}
	}
	if port == "" || r.Protocol == nil {
		return ""
	}
	s := port + "/" + r.Protocol.Value
	if r.Source != nil {
		neg := ""
		if r.Source.Negated {
			neg = "not "
		}
		s += " from " + neg + r.Source.Value
	} else {
		if src := summarize(r).Src; src != "any" {
			s += " from " + src
		} else {
			s += " from anywhere"
		}
	}
	if r.InIface != nil {
		s += " on " + r.InIface.Value
	}
	return s
}
