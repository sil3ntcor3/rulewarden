package web

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/owners"
	"github.com/sil3ntcor3/rulewarden/internal/persist"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// Import (scope doc §2, threat model T2). An iptables-save file is turned into draft changes:
//
//   - Every chain in the file becomes the draft's version of that chain. In built-in and
//     user chains, other tools' rules stay as they are now (they are runtime-only and the tool
//     rebuilds them); the file's own tool rules are ignored.
//   - Chains owned by a tool (DOCKER, ufw-*, ...) are skipped unless that owner is unlocked,
//     in which case the file's version is taken as it is and the apply needs the owner
//     acknowledgement like any other edit.
//   - With "replace", user chains of the file's tables that the file does not contain are
//     deleted, as iptables-restore would. Built-in and tool-owned chains are never deleted.
//     Without it, chains the file does not mention are left alone.
//
// The result only lands in the draft: diff, validation, lockout analysis and the rollback
// timer still apply.

// Import actions shown in the preview.
const (
	ImportCreate    = "create"
	ImportReplace   = "replace"
	ImportDelete    = "delete"
	ImportUnchanged = "unchanged"
	ImportSkipped   = "skipped"
)

// importItem is one chain of the import preview.
type importItem struct {
	Table, Chain string
	Owner        rules.Owner
	Action       string
	Reason       string // why it was skipped, or what was left out
	Rules        int    // rules the draft will have in this chain
}

// importPlan is the result of planning an import.
type importPlan struct {
	Items   []importItem
	Changes rules.ChangeSet // the draft after the import
	Tables  []string        // tables in the file
	Ignored []string        // tables in the file that rulewarden does not manage
}

// Count returns how many items have the given action.
func (p importPlan) Count(action string) int {
	n := 0
	for _, it := range p.Items {
		if it.Action == action {
			n++
		}
	}
	return n
}

// Changed reports whether the import changes the draft.
func (p importPlan) Changed() bool {
	return p.Count(ImportCreate)+p.Count(ImportReplace)+p.Count(ImportDelete) > 0
}

// parseImport parses an uploaded file (size, line and UTF-8 limits are the parser's).
func parseImport(text string, cl owners.Classifier) (*rules.Ruleset, error) {
	if len(text) == 0 {
		return nil, fmt.Errorf("the file is empty")
	}
	rs, err := rules.Parse(text)
	if err != nil {
		return nil, err
	}
	n := 0
	for _, t := range rs.Tables {
		n += len(t.Chains)
	}
	if n == 0 && len(rs.IPSets) == 0 {
		return nil, fmt.Errorf("the file has no tables; expected iptables-save output (*filter … COMMIT)")
	}
	cl.Classify(rs)
	return rs, nil
}

// planImport computes the draft changes for importing file on top of the user's draft cs.
// base is the classified live ruleset, cl the owner classifier, unlocked the unlocked owners.
func planImport(base *rules.Ruleset, cs rules.ChangeSet, file *rules.Ruleset, cl owners.Classifier, unlocked map[string]bool, replace bool) (importPlan, error) {
	if _, conflicts := RebaseDraft(base, cs); len(conflicts) > 0 {
		return importPlan{}, fmt.Errorf("your draft is out of date: %s changed on the host since you edited it", strings.Join(conflicts, ", "))
	}
	view, _ := rules.ApplyChangeSet(base, cs)
	cl.Classify(view)
	out := importPlan{Changes: rules.ChangeSet{Family: cs.Family, OwnerAcks: cs.OwnerAcks}}
	out.Changes.Changes = append(out.Changes.Changes, cs.Changes...)
	if out.Changes.Family == "" {
		out.Changes.Family = rules.FamilyIPv4
	}
	sets := view.IPSets.Clone()
	for _, name := range file.IPSets.Names() {
		action := ImportReplace
		if _, ok := sets[name]; !ok {
			action = ImportCreate
		} else if sets.Hash(name) == file.IPSets.Hash(name) {
			action = ImportUnchanged
		}
		sets[name] = file.IPSets[name]
		out.Items = append(out.Items, importItem{Table: "ipset", Chain: name, Owner: rules.Owner{Kind: rules.OwnerRulewarden}, Action: action, Rules: len(sets[name].Members), Reason: sets[name].Type})
	}
	out.Changes.IPSets = base.IPSets.ChangesTo(sets)
	inFile := map[[2]string]bool{}
	for _, ft := range file.Tables {
		if !slices.Contains(rules.LiveTables, ft.Name) {
			out.Ignored = append(out.Ignored, ft.Name)
			continue
		}
		out.Tables = append(out.Tables, ft.Name)
		for _, fc := range ft.Chains {
			inFile[[2]string{ft.Name, fc.Name}] = true
			it := importChain(base, &out.Changes, view, ft.Name, fc, unlocked)
			out.Items = append(out.Items, it)
		}
	}
	if replace {
		for _, tn := range out.Tables {
			for _, c := range view.Table(tn).Chains {
				if c.Builtin || inFile[[2]string{tn, c.Name}] {
					continue
				}
				it := importItem{Table: tn, Chain: c.Name, Owner: c.Owner, Action: ImportDelete}
				if c.Owner.Kind == rules.OwnerTool {
					it.Action, it.Reason = ImportSkipped, "owned by "+c.Owner.Name+"; never deleted by an import"
				} else if err := DeleteChain(base, &out.Changes, tn, c.Name); err != nil {
					it.Action, it.Reason = ImportSkipped, err.Error()
				}
				out.Items = append(out.Items, it)
			}
		}
	}
	return out, nil
}

// importChain records the file's version of one chain in cs and describes it.
func importChain(base *rules.Ruleset, cs *rules.ChangeSet, view *rules.Ruleset, table string, fc *rules.Chain, unlocked map[string]bool) importItem {
	cur := view.Lookup(table, fc.Name)
	owner := fc.Owner
	if cur != nil && cur.Owner.Kind == rules.OwnerTool {
		owner = cur.Owner
	}
	it := importItem{Table: table, Chain: fc.Name, Owner: owner}
	if fc.Builtin != rules.IsBuiltin(table, fc.Name) {
		it.Action, it.Reason = ImportSkipped, "not a valid chain in this table"
		return it
	}
	var want *rules.Chain
	switch {
	case owner.Kind == rules.OwnerTool && !unlocked[owner.Name]:
		it.Action, it.Reason = ImportSkipped, "owned by "+owner.Name+" (locked)"
		return it
	case owner.Kind == rules.OwnerTool, cur == nil:
		want = fc.Clone() // a new chain's rules all belong to it; an unlocked tool chain is taken as it is
	default:
		want = persist.MergeChain(fc.Name, cur, fc, false)
		var notes []string
		if n := toolRules(cur); n > 0 {
			notes = append(notes, fmt.Sprintf("%d tool-owned rule(s) kept as they are now", n))
		}
		if n := toolRules(fc); n > 0 {
			notes = append(notes, fmt.Sprintf("%d tool-owned rule(s) in the file ignored", n))
		}
		it.Reason = strings.Join(notes, "; ")
	}
	want.Counters = rules.Counters{}
	for _, r := range want.Rules {
		r.Counters = rules.Counters{}
	}
	it.Rules = len(want.Rules)
	if cur != nil && rules.ChainText(table, cur) == rules.ChainText(table, want) {
		it.Action, it.Reason = ImportUnchanged, ""
		return it
	}
	it.Action = ImportReplace
	if cur == nil {
		it.Action = ImportCreate
	}
	setChain(base, cs, table, want)
	return it
}

func toolRules(c *rules.Chain) int {
	n := 0
	for _, r := range c.Rules {
		if r.Owner.Kind == rules.OwnerTool {
			n++
		}
	}
	return n
}
