package executor

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/hooks"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// RepairHooks puts rulewarden's hooks (jumps into RW-* chains) back at position 1 of their
// parent chain (docs/superpowers/specs/2026-12-10-coexistence-design.md, "Hook repair").
//
// The request only selects: the executor repairs a requested hook only when its own check
// (hooks.Check of its last confirmed state against its own live snapshot) finds it broken,
// and the payload is built from that check alone. Requested hooks that are not repaired get
// a note. The transaction holds only -D and -I lines for the hook rules, is syntax-checked
// with --test first, is journalled before the kernel is touched and is verified afterwards.
// Once the kernel took the payload the outcome lists the moves in Repairs, each Verified
// only when the read-back passed; a failed verification makes the outcome "failed".
// There is no rollback timer: the repair only re-establishes confirmed placement (the same
// grounds as the start-up restore), so last-confirmed.rules and the boot file are left as
// they are. RULEWARDEN_FOREIGN_EDITS does not apply: the hook is rulewarden's own rule,
// even inside DOCKER-USER.
func (e *Engine) RepairHooks(ctx context.Context, actor string, refs []string) (*Outcome, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg.ReadOnly != "" {
		return nil, errf(CodeReadOnly, "executor is read-only: %s", e.cfg.ReadOnly)
	}
	if e.pending != nil {
		return nil, errf(CodePending, "apply %s by %s is awaiting confirmation", e.pending.ApplyID, e.pending.Actor)
	}
	want, err := parseRefs(refs)
	if err != nil {
		return nil, err
	}
	o := &Outcome{ApplyID: newID(), Actor: actor, Result: "hooks-repaired", At: e.cfg.Now().UTC()}

	confirmed, _, err := e.readLastConfirmed()
	if err != nil {
		return nil, errf(CodeInternal, "%v", err)
	}
	if confirmed == nil {
		o.Notes = []string{"nothing has been confirmed yet, so there are no hooks to repair"}
		return o, nil
	}
	live, _, err := e.snapshot(ctx)
	if err != nil {
		return nil, err
	}

	// Keep the problems that were requested; note why every other requested hook is left.
	ps, ds := hooks.Check(confirmed, live)
	problems := map[string]hooks.Problem{}
	for _, p := range ps {
		problems[p.String()] = p
	}
	declined := map[string]string{}
	for _, d := range ds {
		declined[d.String()] = d.Reason
	}
	var todo []hooks.Problem
	for _, ref := range want {
		key := ref.String()
		if p, ok := problems[key]; ok {
			todo = append(todo, p)
		} else if reason, ok := declined[key]; ok {
			o.Notes = append(o.Notes, key+": "+reason)
		} else {
			o.Notes = append(o.Notes, key+": "+notBroken(confirmed, live, ref))
		}
	}
	if len(todo) == 0 {
		return o, nil
	}

	fail := func(reason string) (*Outcome, error) {
		o.Result, o.Reason, o.At = "failed", reason, e.cfg.Now().UTC()
		e.record(*o)
		e.cfg.Log.Warn("hook repair failed", "actor", actor, "reason", reason)
		return o, nil
	}
	moves := make([]rules.HookMove, len(todo))
	for i, p := range todo {
		moves[i] = rules.HookMove{Table: p.Table, DeleteFrom: p.Copies, InsertInto: p.Effective, Rule: p.Rule}
	}
	payload, err := rules.BuildHookRepair(moves)
	if err != nil {
		return fail("cannot render the repair: " + err.Error())
	}
	if err := e.run.Restore(ctx, payload, true); err != nil {
		return fail("iptables-restore --test rejected the repair: " + err.Error())
	}

	// Journal first.
	rec := &RepairRecord{Started: o.At, Actor: actor, BeforeText: touchedText(live, todo)}
	for _, p := range todo {
		rec.Hooks = append(rec.Hooks, p.String())
	}
	if err := e.journal.WriteRepair(rec); err != nil {
		return nil, errf(CodeInternal, "cannot write journal: %v", err)
	}
	defer func() {
		if err := e.journal.DeleteRepair(); err != nil {
			e.cfg.Log.Error("cannot delete the repair journal", "err", err)
		}
	}()

	if err := e.run.Restore(ctx, payload, false); err != nil {
		return fail("the kernel rejected the repair; nothing was modified: " + err.Error())
	}
	// The kernel took the repair: from here on the outcome names every move it sent, so web
	// can audit them even when they cannot be verified.
	for _, p := range todo {
		o.Repairs = append(o.Repairs, Repair{Hook: p.String(), Parent: p.Effective, Wrong: repairWrong(p), Front: p.Front})
	}
	after, _, err := e.snapshot(ctx)
	if err != nil {
		return fail("cannot read the ruleset back after the repair: " + err.Error())
	}
	if err := hooks.Verify(after, live, todo); err != nil {
		return fail(err.Error())
	}
	for i := range o.Repairs {
		o.Repairs[i].Verified = true
	}
	o.At = e.cfg.Now().UTC()
	e.record(*o)
	e.cfg.Log.Info("hooks repaired", "actor", actor, "hooks", rec.Hooks)
	return o, nil
}

// parseRefs parses and de-duplicates the requested hooks, sorted by their string form.
func parseRefs(refs []string) ([]hooks.Ref, error) {
	if len(refs) == 0 {
		return nil, errf(CodeBadRequest, "no hooks to repair")
	}
	seen := map[string]hooks.Ref{}
	for _, s := range refs {
		r, ok := hooks.ParseRef(s)
		if !ok {
			return nil, errf(CodeBadRequest, "invalid hook %q", truncate(s, 80))
		}
		seen[r.String()] = r
	}
	out := make([]hooks.Ref, 0, len(seen))
	for _, r := range seen {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// notBroken says why a requested hook that hooks.Check neither reported nor declined is left.
func notBroken(confirmed, live *rules.Ruleset, ref hooks.Ref) string {
	if c := confirmed.Lookup(ref.Table, ref.Parent); c != nil && len(c.Rules) > 0 &&
		c.Rules[0].Target != nil && c.Rules[0].Target.Name == ref.Target {
		return "already first in " + hooks.EffectiveParent(ref, live)
	}
	return "not first in its parent in the last confirmed state"
}

// repairWrong describes what was wrong with p's hook: "missing", "in FORWARD instead of
// DOCKER-USER" (a stray copy in the other FORWARD parent only), "moved below N rules", or,
// for a hook that was first but not alone, "duplicated (N copies)" and/or "also in CHAIN".
func repairWrong(p hooks.Problem) string {
	inEff, stray := 0, ""
	for _, c := range p.Copies {
		if c == p.Effective {
			inEff++
		} else {
			stray = c
		}
	}
	switch {
	case p.Missing && stray == "":
		return "missing"
	case p.Missing:
		return "in " + stray + " instead of " + p.Effective
	case p.Below == 1:
		return "moved below 1 rule"
	case p.Below > 1:
		return fmt.Sprintf("moved below %d rules", p.Below)
	}
	var parts []string
	if inEff > 1 {
		parts = append(parts, fmt.Sprintf("duplicated (%d copies)", inEff))
	}
	if stray != "" {
		parts = append(parts, "also in "+stray)
	}
	if len(parts) == 0 {
		return "not first"
	}
	return strings.Join(parts, "; ")
}

// touchedText renders the chains the repair of ps touches, as they are in live, for the
// journal.
func touchedText(live *rules.Ruleset, ps []hooks.Problem) string {
	type key struct{ table, chain string }
	seen := map[key]bool{}
	byTable := map[string][]string{}
	for _, p := range ps {
		for _, c := range append([]string{p.Effective}, p.Copies...) {
			k := key{p.Table, c}
			if seen[k] {
				continue
			}
			seen[k] = true
			if ch := live.Lookup(p.Table, c); ch != nil {
				byTable[p.Table] = append(byTable[p.Table], rules.ChainText(p.Table, ch))
			}
		}
	}
	var b strings.Builder
	for _, t := range rules.LiveTables {
		if len(byTable[t]) == 0 {
			continue
		}
		b.WriteString("*" + t + "\n" + strings.Join(byTable[t], "") + "COMMIT\n")
	}
	return b.String()
}

// RepairInterrupted starts the reason of the failed outcome recoverRepair records. Web audits
// failed outcomes whose reason starts with it as unverified hook repairs.
const RepairInterrupted = "hook repair interrupted by an executor restart"

// recoverRepair runs at start-up: a repair record left over means the executor stopped
// mid-repair. Nothing is rolled back (the repair only re-establishes confirmed placement and
// the kernel commit is atomic); the drift scan finds whatever is still broken. The outcome
// is recorded as failed so the interruption is visible.
func (e *Engine) recoverRepair() {
	r, err := e.journal.ReadRepair()
	if r == nil && err == nil {
		return
	}
	// Web audits failed outcomes by the actor "executor" as failed start-up restores, so an
	// interrupted repair keeps the actor that started it.
	o := Outcome{ApplyID: newID(), Actor: "hook-repair", Result: "failed", At: e.cfg.Now().UTC()}
	if err != nil {
		o.Reason = RepairInterrupted + " (unreadable record: " + err.Error() + ")"
	} else {
		if r.Actor != "" && r.Actor != "executor" {
			o.Actor = r.Actor
		}
		o.Reason = RepairInterrupted + ": " + strings.Join(r.Hooks, ", ")
	}
	e.cfg.Log.Warn("leftover hook repair found at start-up; the drift scan will check the hooks again", "reason", o.Reason)
	if err := e.journal.DeleteRepair(); err != nil {
		e.cfg.Log.Error("cannot delete the repair journal", "err", err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.record(o)
}
