package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/drift"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/hooks"
)

// Hook repair (docs/superpowers/specs/2026-12-10-coexistence-design.md, "Hook repair (web)"):
// each drift scan asks the executor to put rulewarden's hooks back first in their parent
// chains. A hook repaired too often is paused until someone looks at it.
const (
	settingHookRepair = "drift.hook_repair"
	repairWindow      = 10 * time.Minute
	repairLimit       = 3
	repairTimeout     = 30 * time.Second
	// hookPausedText is shown on a paused hook's drift item.
	hookPausedText = "rulewarden repaired this hook 3 times in 10 minutes; something keeps moving it (often Docker restarting containers). Repair is paused for this hook."
	notePrefix     = "# note: "
)

// hookRepairOn reports whether drift scans repair hooks (default on).
func (s *Server) hookRepairOn(ctx context.Context) bool {
	on := true
	if err := s.Store.GetSetting(ctx, settingHookRepair, &on); err != nil {
		return true
	}
	return on
}

// hookRepairSet turns automatic hook repair on or off (admin, step-up).
func (s *Server) hookRepairSet(w http.ResponseWriter, r *http.Request) {
	if !s.steppedUp(w, r, "/admin/settings") {
		return
	}
	on := r.PostFormValue("enabled") != ""
	old := s.hookRepairOn(r.Context())
	if err := s.Store.SetSetting(r.Context(), settingHookRepair, on, sess(r).User.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	s.backoff.ClearAll()
	s.audit(r, audit.SettingsChanged, settingHookRepair, map[string]any{"old": old, "new": on})
	msg := "Drift scans no longer repair rulewarden's hooks. Moved or missing hooks are shown as drift."
	if on {
		msg = "Drift scans put rulewarden's hooks back first when they find them moved or missing."
	}
	redirectFlash(w, r, "/admin/settings", msg)
}

// repairBackoff counts automatic repairs per hook (hooks.Ref string). A hook repaired
// repairLimit times within repairWindow is paused. State is in memory: a restart clears it.
type repairBackoff struct {
	mu    sync.Mutex
	times map[string][]time.Time
	now   func() time.Time
}

// recent returns ref's repairs within the window, dropping older ones. The caller holds b.mu.
func (b *repairBackoff) recent(ref string) []time.Time {
	now := b.now()
	var keep []time.Time
	for _, t := range b.times[ref] {
		if now.Sub(t) < repairWindow {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(b.times, ref)
	} else {
		b.times[ref] = keep
	}
	return keep
}

// Paused reports whether ref was repaired repairLimit times within the window.
func (b *repairBackoff) Paused(ref string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.recent(ref)) >= repairLimit
}

// Record counts one repair (or failed repair) of ref now.
func (b *repairBackoff) Record(ref string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.times == nil {
		b.times = map[string][]time.Time{}
	}
	b.times[ref] = append(b.recent(ref), b.now())
}

// Clear forgets ref's repairs.
func (b *repairBackoff) Clear(ref string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.times, ref)
}

// ClearAll forgets every hook's repairs.
func (b *repairBackoff) ClearAll() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.times = nil
}

// ClearScope forgets the repairs of every hook whose drift shows in scope's chain
// ("hook:filter/INPUT"): a person adopted or discarded that drift.
func (b *repairBackoff) ClearScope(scope string) {
	table, chain, ok := strings.Cut(scopeTarget(scope), "/")
	if !ok {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for key := range b.times {
		if ref, ok := hooks.ParseRef(key); ok && ref.Table == table && hookChains(ref)[chain] {
			delete(b.times, key)
		}
	}
}

// hookChains are the chains whose drift item can show ref's hook: its confirmed parent and,
// for the FORWARD hook of a Docker host, both DOCKER-USER and FORWARD (hooks.EffectiveParent).
func hookChains(ref hooks.Ref) map[string]bool {
	m := map[string]bool{ref.Parent: true}
	if ref.Table == "filter" && ref.Parent == "DOCKER-USER" {
		m["FORWARD"] = true
	}
	return m
}

// hookItem returns the index of the first actionable item that shows ref's hook, or -1.
func hookItem(items []drift.Item, ref hooks.Ref) int {
	chains := hookChains(ref)
	for i, it := range items {
		if it.Actionable() && it.Table == ref.Table && chains[it.Chain] {
			return i
		}
	}
	return -1
}

// repairRun is what one repair-hooks request came to.
type repairRun struct {
	Repaired []executor.Repair
	Notes    map[string][]string // hook → note lines ("# note: …") for its drift item
	Failed   string              // the executor's reason when the repair failed
	Err      error               // the executor could not be asked or refused the request
}

// repairHooks asks the executor to repair refs. Each repaired hook is audited as
// hook.repaired with base's actor and counted toward its backoff; a failed repair counts
// toward the backoff of every requested hook and is noted on its drift item; a hook the
// executor declined gets its note. Executor errors are only logged. The caller holds
// s.reconcile. Actors must not be "executor": auditRestores reads failed outcomes with that
// actor as start-up restores.
//
// Only the executor call has the timeout. Once it answers the kernel may have changed, so
// the audit writes must not be cut short by the caller's context ending.
func (s *Server) repairHooks(ctx context.Context, base audit.Event, refs []string) repairRun {
	run := repairRun{Notes: map[string][]string{}}
	execCtx, cancel := context.WithTimeout(ctx, repairTimeout)
	o, err := s.Exec.RepairHooks(execCtx, base.ActorName, refs)
	cancel()
	ctx = context.WithoutCancel(ctx)
	if err != nil {
		if isExecCode(err, executor.CodePending) {
			// An apply started between the scan's check and the request; the next scan retries.
			s.Log.Info("hook repair not done", "hooks", refs, "err", err)
		} else {
			s.Log.Warn("hook repair not done", "hooks", refs, "err", err)
		}
		run.Err = err
		return run
	}
	if o.Result == "failed" {
		s.Log.Warn("hook repair failed", "hooks", refs, "reason", o.Reason)
		run.Failed = o.Reason
		for _, ref := range refs {
			s.backoff.Record(ref)
			run.Notes[ref] = append(run.Notes[ref], notePrefix+"repair failed: "+o.Reason)
		}
		return run
	}
	for _, rep := range o.Repairs {
		target := rep.Parent
		if ref, ok := hooks.ParseRef(rep.Hook); ok {
			target = ref.Table + "/" + rep.Parent
		}
		details := map[string]any{"hook": rep.Hook, "parent": rep.Parent, "wrong": rep.Wrong}
		if rep.Front != "" {
			details["front"] = rep.Front
		}
		ev := base
		ev.Type, ev.Target, ev.Details = audit.HookRepaired, target, details
		s.auditEvent(ctx, ev)
		s.backoff.Record(rep.Hook)
		run.Repaired = append(run.Repaired, rep)
	}
	for _, n := range o.Notes {
		key, _, _ := strings.Cut(n, ": ")
		if _, ok := hooks.ParseRef(key); !ok {
			s.Log.Info("hook repair", "note", n)
			continue
		}
		run.Notes[key] = append(run.Notes[key], notePrefix+n)
	}
	return run
}

// attachNotes adds note lines (by hook) to the drift items that show those hooks.
func (d *driftResult) attachNotes(notes map[string][]string) {
	for key, lines := range notes {
		ref, ok := hooks.ParseRef(key)
		if !ok || len(lines) == 0 {
			continue
		}
		i := hookItem(d.Items, ref)
		if i < 0 {
			continue
		}
		if d.Notes == nil {
			d.Notes = map[string][]string{}
		}
		scope := d.Items[i].Scope()
		d.Notes[scope] = addNotes(d.Notes[scope], lines)
	}
}

// addNotes appends the lines to notes that are not in it yet.
func addNotes(notes, lines []string) []string {
	for _, l := range lines {
		if !slices.Contains(notes, l) {
			notes = append(notes, l)
		}
	}
	return notes
}

// scanRepair runs between computeDrift and syncDrift in a drift scan: when the setting is on
// it asks the executor to repair the broken hooks that are not paused and, if any was
// repaired, reads the live ruleset again. Hooks web's own check declines get its reason as a
// note. It returns the drift to record, and false when drift must not be recorded in this
// scan: a hook was repaired but the ruleset could not be read again, so d would show it as
// drift. The caller holds s.reconcile and has checked that no apply is pending.
func (s *Server) scanRepair(ctx context.Context, ls *liveState, d driftResult) (driftResult, bool) {
	if d.ConfirmedRS == nil || !s.hookRepairOn(ctx) {
		return d, true
	}
	ps, ds := hooks.Check(d.ConfirmedRS, ls.RS)
	notes := declinedNotes(ds)
	var refs []string
	for _, p := range ps {
		if key := p.String(); !s.backoff.Paused(key) {
			refs = append(refs, key)
		}
	}
	if len(refs) > 0 {
		run := s.repairHooks(ctx, audit.Event{ActorName: "drift-scan"}, refs)
		if len(run.Repaired) > 0 {
			nd, err := s.redrift(context.WithoutCancel(ctx))
			if err != nil {
				s.Log.Warn("drift after hook repair; drift is recorded at the next scan", "err", err)
				return d, false
			}
			d = nd
		}
		for k, v := range run.Notes {
			notes[k] = append(notes[k], v...)
		}
	}
	d.attachNotes(notes)
	return d, true
}

// declinedNotes turns hooks.Check's declined hooks into note lines, by hook. They read like
// the executor's notes for the same hooks.
func declinedNotes(ds []hooks.Declined) map[string][]string {
	notes := map[string][]string{}
	for _, dc := range ds {
		key := dc.String()
		notes[key] = append(notes[key], notePrefix+key+": "+dc.Reason)
	}
	return notes
}

// redrift reads the live ruleset again after a repair and returns the new drift.
func (s *Server) redrift(ctx context.Context) (driftResult, error) {
	ls, err := s.live(ctx, false)
	if err != nil {
		return driftResult{}, err
	}
	return s.computeDrift(ctx, ls)
}

// isExecCode reports whether err is an executor error with code.
func isExecCode(err error, code string) bool {
	var ee *executor.Error
	return errors.As(err, &ee) && ee.Code == code
}

// hookRepairNow clears a hook's backoff and repairs it once (operator, "Repair now").
func (s *Server) hookRepairNow(w http.ResponseWriter, r *http.Request) {
	ref, ok := hooks.ParseRef(strings.TrimSpace(r.PostFormValue("hook")))
	if !ok {
		redirectFlash(w, r, "/drift", "Unknown hook.")
		return
	}
	key := ref.String()
	s.reconcile.Lock()
	defer s.reconcile.Unlock()
	if _, err := s.Store.PendingApply(r.Context()); err == nil {
		redirectFlash(w, r, "/drift", "An apply is pending. Repair hooks after it is confirmed or rolled back.")
		return
	}
	s.backoff.Clear(key)
	run := s.repairHooks(r.Context(), requestEvent(r, audit.HookRepaired, "", nil), []string{key})
	if run.Err == nil {
		// The kernel may have changed: finish the bookkeeping even if the client went away.
		ctx := context.WithoutCancel(r.Context())
		if ls, err := s.live(ctx, false); err == nil && ls.Status.Pending == nil {
			if d, err := s.computeDrift(ctx, ls); err == nil {
				_, ds := hooks.Check(d.ConfirmedRS, ls.RS)
				d.attachNotes(declinedNotes(ds))
				d.attachNotes(run.Notes)
				s.syncDrift(ctx, d)
			}
		}
	}
	var msg string
	switch {
	case run.Err != nil:
		msg = "Not repaired: " + errMessage(run.Err) + "."
	case run.Failed != "":
		msg = "Repair failed: " + run.Failed + "."
	case len(run.Repaired) > 0:
		msg = key + " was put back first in " + run.Repaired[0].Parent + "."
	case len(run.Notes[key]) > 0:
		msg = "Not repaired: " + strings.TrimPrefix(run.Notes[key][0], notePrefix) + "."
	default:
		msg = "Nothing to repair."
	}
	redirectFlash(w, r, "/drift", msg)
}

// ---- drift page ----

// hookAction is a broken hook shown on its drift item, with a Repair now form.
type hookAction struct {
	Ref    string
	Paused string // hookPausedText while automatic repair is paused, else ""
}

// driftItemView is a drift item on the drift page with its notes and broken hooks.
type driftItemView struct {
	drift.Item
	Notes []string // "# note: …" lines from the item's open drift event
	Hooks []hookAction
}

// Text is the item's diff followed by its notes.
func (v driftItemView) Text() string {
	t := v.Item.Text()
	for _, n := range v.Notes {
		t += n + "\n"
	}
	return t
}

// recentRepair is the drift page's "Recent hook repairs" line.
type recentRepair struct {
	At   time.Time
	Hook string
}

// lastHookRepair returns the newest hook.repaired event, or nil.
func (s *Server) lastHookRepair(ctx context.Context) *recentRepair {
	p, err := s.Audit.List(ctx, audit.Filter{Types: []string{string(audit.HookRepaired)}, Limit: 1, Newest: true})
	if err != nil || len(p.Records) == 0 {
		return nil
	}
	rec := p.Records[0]
	var d struct {
		Hook string `json:"hook"`
	}
	_ = json.Unmarshal(rec.Details, &d)
	return &recentRepair{At: rec.TS, Hook: d.Hook}
}

// noteLines returns the "# note: " lines of a drift event's text.
func noteLines(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, notePrefix) {
			out = append(out, l)
		}
	}
	return out
}

// itemViews pairs items with the notes of their open events and the broken hooks they show.
// Hooks web's own check declines get their reason as a note too, so it shows before a scan
// has recorded it.
func (s *Server) itemViews(items []drift.Item, notes map[string][]string, ps []hooks.Problem, ds []hooks.Declined) []driftItemView {
	out := make([]driftItemView, len(items))
	for i, it := range items {
		out[i] = driftItemView{Item: it, Notes: notes[it.Scope()]}
	}
	for key, lines := range declinedNotes(ds) {
		ref, _ := hooks.ParseRef(key)
		if i := hookItem(items, ref); i >= 0 {
			out[i].Notes = addNotes(out[i].Notes, lines)
		}
	}
	for _, p := range ps {
		i := hookItem(items, p.Ref)
		if i < 0 {
			continue
		}
		a := hookAction{Ref: p.String()}
		if s.backoff.Paused(a.Ref) {
			a.Paused = hookPausedText
		}
		out[i].Hooks = append(out[i].Hooks, a)
	}
	return out
}
