package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/diff"
	"github.com/sil3ntcor3/rulewarden/internal/drift"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// Tool overwrote your edit (spec §6.1). An apply that changes a tool's rules (in a
// tool-owned chain, or a tool's rules in a built-in chain, such as Docker's jumps in FORWARD)
// records the edit; once the version is confirmed every drift scan checks that the user's
// added and removed rules are still as they were, and opens an overwrite drift event when
// the tool undid them. A newer confirmed version takes away from an older edit only the
// rules its own tool edits touch. Overwrite events are informational: they never take part
// in managed drift (syncDrift, Adopt, Discard, the apply gate).

// overwriteScope is the drift event scope of an overwritten edit.
func overwriteScope(table, chain string) string { return "overwrite:" + table + "/" + chain }

// recordToolEdits stores the tool-owned edits of a version that was just applied, as pending
// until the apply is confirmed. ls is the live state that passed the apply's freshness check:
// its ruleset is the "before" of each touched chain, and the observed text is the "after".
// Failures are logged: they never fail the apply.
func (s *Server) recordToolEdits(ctx context.Context, versionID int64, ls *liveState, observedText string, cs rules.ChangeSet) {
	after, err := rules.ParseLive(observedText)
	if err != nil {
		s.Log.Warn("tool edits: parse the applied ruleset", "version", versionID, "err", err)
		return
	}
	s.classifier(ls.Status).Classify(after)
	var rows []store.NewToolEdit
	for _, e := range drift.ExtractToolEdits(ls.RS, after, cs.Changes) {
		rows = append(rows, store.NewToolEdit{Owner: e.Owner, Table: e.Table, Chain: e.Chain,
			Before: e.Before, After: e.After, Added: e.Added, Removed: e.Removed, Deleted: e.Deleted})
	}
	if len(rows) == 0 {
		return
	}
	if err := s.Store.InsertToolEdits(ctx, versionID, rows); err != nil {
		s.Log.Warn("tool edits: record", "version", versionID, "err", err)
	}
}

// settleToolEdits finishes a version's pending tool edits when its apply ends: a confirmed
// version's edits are watched from now on, any other outcome drops them. A confirmed version
// also reduces the older watched edits to the chains it changed (see toolEditReductions);
// an older edit left with nothing to watch is superseded and its notice resolved. The
// caller holds s.reconcile.
func (s *Server) settleToolEdits(ctx context.Context, versionID int64, confirmed bool) {
	if !confirmed {
		if err := s.Store.DropPendingToolEdits(ctx, versionID); err != nil {
			s.Log.Warn("tool edits: drop", "version", versionID, "err", err)
		}
		return
	}
	reductions, err := s.toolEditReductions(ctx, versionID)
	if err != nil {
		s.Log.Warn("tool edits: work out reductions", "version", versionID, "err", err)
		reductions = nil // still activate the version's own edits
	}
	superseded, err := s.Store.ActivateToolEdits(ctx, versionID, reductions)
	if err != nil {
		s.Log.Warn("tool edits: activate", "version", versionID, "err", err)
		return
	}
	s.clearSuperseded(ctx, superseded, versionID)
}

// toolEditReductions works out what the confirmed version versionID leaves of the older
// watching or overwritten edits to the chains it changed. Only the version's own tool edits
// (its pending rows) take anything away, rule by rule (drift.ReduceToolEdit): a version
// that changes only unowned rules, or a hook, in a chain leaves the older edits there as
// they are. A version that deletes a chain supersedes every older edit to it, and one that
// creates a chain supersedes the older edits that deleted it.
func (s *Server) toolEditReductions(ctx context.Context, versionID int64) ([]store.ToolEditReduction, error) {
	edits, err := s.Store.ListToolEdits(ctx, store.ToolEditPending, store.ToolEditWatching, store.ToolEditOverwritten)
	if err != nil {
		return nil, err
	}
	v, err := s.Store.GetVersion(ctx, versionID)
	if err != nil {
		return nil, err
	}
	type key struct{ table, chain string }
	created, deleted := map[key]bool{}, map[key]bool{}
	for _, ch := range v.ChangeSet.Changes {
		switch ch.Op {
		case rules.OpCreate:
			created[key{ch.Table, ch.Chain}] = true
		case rules.OpDelete:
			deleted[key{ch.Table, ch.Chain}] = true
		}
	}
	type delta struct{ added, removed []string }
	newer := map[key]*delta{}
	for _, e := range edits {
		if e.VersionID == versionID && e.Status == store.ToolEditPending {
			k := key{e.Table, e.Chain}
			if newer[k] == nil {
				newer[k] = &delta{}
			}
			newer[k].added = append(newer[k].added, e.Added...)
			newer[k].removed = append(newer[k].removed, e.Removed...)
		}
	}
	var out []store.ToolEditReduction
	for _, e := range edits {
		if e.VersionID >= versionID || e.Status == store.ToolEditPending {
			continue
		}
		k := key{e.Table, e.Chain}
		if deleted[k] || (e.Deleted && created[k]) {
			out = append(out, store.ToolEditReduction{ID: e.ID, Supersede: true})
			continue
		}
		n := newer[k]
		if n == nil {
			continue
		}
		r, changed := drift.ReduceToolEdit(driftEdit(e), n.added, n.removed)
		if changed {
			out = append(out, store.ToolEditReduction{ID: e.ID, After: r.After, Added: r.Added, Removed: r.Removed, Supersede: r.Empty()})
		}
	}
	return out, nil
}

// driftEdit is e as internal/drift sees it.
func driftEdit(e store.ToolEdit) drift.ToolEdit {
	return drift.ToolEdit{Owner: e.Owner, Table: e.Table, Chain: e.Chain,
		Before: e.Before, After: e.After, Added: e.Added, Removed: e.Removed, Deleted: e.Deleted}
}

// clearSuperseded resolves the open notices of edits that the confirmed version versionID
// superseded as cleared into that version, audited with "superseded_by". An edit with no
// notice has nothing to resolve.
func (s *Server) clearSuperseded(ctx context.Context, superseded []store.ToolEdit, versionID int64) {
	for _, e := range superseded {
		if e.DriftEventID == 0 {
			continue
		}
		if err := s.Store.ResolveDriftEvent(ctx, e.DriftEventID, store.DriftCleared, 0, versionID); err != nil {
			if !errors.Is(err, store.ErrConflict) && !isNotFound(err) {
				s.Log.Warn("overwrite: resolve superseded", "err", err)
			}
			continue
		}
		s.auditEvent(ctx, audit.Event{ActorName: "drift-scan", Type: audit.DriftCleared, Target: e.Table + "/" + e.Chain,
			Details: map[string]any{"event": e.DriftEventID, "scope": overwriteScope(e.Table, e.Chain), "owner": e.Owner,
				"since": "v" + strconv.FormatInt(e.VersionID, 10), "superseded_by": "v" + strconv.FormatInt(versionID, 10)}})
	}
}

// syncOverwrites checks every watched or overwritten tool edit against the live ruleset and
// opens, updates or clears its overwrite drift event. The caller holds s.reconcile and has
// checked that no apply is pending.
func (s *Server) syncOverwrites(ctx context.Context, ls *liveState) {
	edits, err := s.Store.ListToolEdits(ctx, store.ToolEditWatching, store.ToolEditOverwritten)
	if err != nil {
		s.Log.Warn("overwrite: list tool edits", "err", err)
		return
	}
	if len(edits) == 0 {
		return
	}
	open, err := s.Store.ListDriftEvents(ctx, store.DriftFilter{OpenOnly: true, Limit: 500})
	if err != nil {
		s.Log.Warn("overwrite: list open events", "err", err)
		return
	}
	openByID := map[int64]store.DriftEvent{}
	for _, ev := range open {
		openByID[ev.ID] = ev
	}
	for _, e := range edits {
		c := drift.CheckOverwrite(driftEdit(e), ls.RS)
		ev, isOpen := openByID[e.DriftEventID]
		switch {
		case c.Overwritten() && isOpen:
			if text := overwriteText(c); text != ev.DiffText {
				if err := s.Store.UpdateDriftDiff(ctx, ev.ID, text); err != nil {
					s.Log.Warn("overwrite: update", "err", err)
				}
			}
		case c.Overwritten():
			s.openOverwrite(ctx, e, c)
		case e.Status == store.ToolEditOverwritten:
			// Fully live again (someone redid the edit by hand): watch it again.
			if err := s.Store.SetToolEditStatus(ctx, e.ID, store.ToolEditWatching, 0); err != nil {
				s.Log.Warn("overwrite: watch again", "err", err)
				continue
			}
			if isOpen {
				s.resolveDrift(ctx, ev, store.DriftCleared, audit.DriftCleared, 0, 0)
			}
		}
	}
}

// openOverwrite records that the tool undid e: a new drift event, the edit marked
// overwritten, and drift.detected in the audit log.
func (s *Server) openOverwrite(ctx context.Context, e store.ToolEdit, c drift.OverwriteCheck) {
	text := overwriteText(c)
	ev, err := s.Store.InsertDriftEvent(ctx, overwriteScope(e.Table, e.Chain), text)
	if err != nil {
		s.Log.Warn("overwrite: record", "err", err)
		return
	}
	if err := s.Store.SetToolEditStatus(ctx, e.ID, store.ToolEditOverwritten, ev.ID); err != nil {
		s.Log.Warn("overwrite: mark overwritten", "err", err)
		// Without the link the event could never be resolved: withdraw it.
		if err := s.Store.ResolveDriftEvent(ctx, ev.ID, store.DriftCleared, 0, 0); err != nil {
			s.Log.Warn("overwrite: withdraw event", "err", err)
		}
		return
	}
	s.auditEvent(ctx, audit.Event{ActorName: "drift-scan", Type: audit.DriftDetected, Target: e.Table + "/" + e.Chain,
		Details: map[string]any{"event": ev.ID, "class": string(drift.ClassOverwrite), "owner": e.Owner,
			"since": "v" + strconv.FormatInt(e.VersionID, 10), "diff": text}})
}

// overwriteText is an overwrite event's diff: the user's rules missing live ("- ") and the
// rules the user removed that are back ("+ ").
func overwriteText(c drift.OverwriteCheck) string {
	var b strings.Builder
	if c.ChainGone {
		b.WriteString("# chain no longer exists\n")
	}
	for _, l := range c.Missing {
		b.WriteString("- " + l + "\n")
	}
	for _, l := range c.Back {
		b.WriteString("+ " + l + "\n")
	}
	return b.String()
}

// ReapplyChain replays a tool edit onto the chain as it is live now, with
// diff.MergeReapply(ours, base, theirs=live): everything that changed between base and the
// live chain is kept, and a rule of ours that is still live is kept once and keeps its place
// relative to the tool's rules. ours is the chain right after the edit and base the same
// chain with only the edit's own (remaining) delta undone (drift.ReapplyBase), so nothing but
// that delta is replayed. The result has the live chain's name and policy. A
// "remove-missing" conflict is a rule both the edit and the tool removed: that is agreement,
// and the rule stays absent. Any other conflict is returned with a nil chain (the merge
// reports no other kind today).
func ReapplyChain(live *rules.Chain, base, ours []string) (*rules.Chain, []diff.Conflict, error) {
	theirs := rulesText(live)
	byText := make(map[string]*rules.Rule, len(theirs))
	for i, t := range theirs {
		byText[t] = live.Rules[i]
	}
	merged, all := diff.MergeReapply(ours, base, theirs)
	var conflicts []diff.Conflict
	for _, c := range all {
		if c.Kind != "remove-missing" {
			conflicts = append(conflicts, c)
		}
	}
	if len(conflicts) > 0 {
		return nil, conflicts, nil
	}
	out := live.Clone()
	out.Rules = make([]*rules.Rule, 0, len(merged))
	for _, t := range merged {
		r, ok := byText[t]
		if !ok { // one of the user's rules that is not live
			p, err := rules.ParseRule(t)
			if err != nil {
				return nil, nil, fmt.Errorf("rule %q: %w", t, err)
			}
			r = p
		}
		out.Rules = append(out.Rules, r.Clone())
	}
	return out, nil, nil
}

// ---- drift page: Tool overwrote your edit ----

// overwriteView is one overwritten tool edit on the Drift page. Notices are keyed by the
// tool_edits row: two owners' edits to one chain share a drift scope but are two notices.
type overwriteView struct {
	ID                              int64
	Owner, OwnerLabel, Table, Chain string
	Version                         int64
	Diff                            string
	FirstSeen                       time.Time
	ChainGone, Locked               bool
}

// Text is the notice's diff, for the "driftitem" template.
func (v overwriteView) Text() string { return v.Diff }

// ownerLabel is how the UI names a tool owner in sentences ("Docker" for "docker").
func ownerLabel(owner string) string {
	switch owner {
	case "docker":
		return "Docker"
	case "kubernetes":
		return "Kubernetes"
	case "crowdsec":
		return "CrowdSec"
	case "tailscale":
		return "Tailscale"
	}
	return owner
}

// overwriteViews lists the open overwrite notices, oldest edit first.
func (s *Server) overwriteViews(ctx context.Context, ls *liveState) ([]overwriteView, error) {
	edits, err := s.Store.ListToolEdits(ctx, store.ToolEditOverwritten)
	if err != nil {
		return nil, err
	}
	var out []overwriteView
	for _, e := range edits {
		ev, err := s.Store.GetDriftEvent(ctx, e.DriftEventID)
		if isNotFound(err) || (err == nil && ev.Resolution != store.DriftOpen) {
			continue // resolved meanwhile; the next scan brings the row in line
		}
		if err != nil {
			return nil, err
		}
		out = append(out, overwriteView{ID: e.ID, Owner: e.Owner, OwnerLabel: ownerLabel(e.Owner), Table: e.Table,
			Chain: e.Chain, Version: e.VersionID, Diff: ev.DiffText, FirstSeen: ev.DetectedAt,
			ChainGone: ls.RS.Lookup(e.Table, e.Chain) == nil, Locked: !ls.Unlocked[e.Owner]})
	}
	return out, nil
}

// openOverwriteEdit returns the overwritten tool edit named by the {id} path value. If there
// is none it answers with a flash and returns false.
func (s *Server) openOverwriteEdit(w http.ResponseWriter, r *http.Request) (store.ToolEdit, bool) {
	if id, err := strconv.ParseInt(r.PathValue("id"), 10, 64); err == nil {
		e, err := s.Store.GetToolEdit(r.Context(), id)
		switch {
		case err == nil && e.Status == store.ToolEditOverwritten:
			return e, true
		case err != nil && !isNotFound(err):
			s.internal(w, r, err)
			return store.ToolEdit{}, false
		}
	}
	redirectFlash(w, r, "/drift", "This notice is no longer open.")
	return store.ToolEdit{}, false
}

// overwriteReapply adds what is left of the user's overwritten edit, replayed onto the chain
// as it is now, to their draft. Nothing is applied: the draft goes through the normal
// review, owner acknowledgement, lockout analysis and rollback timer. The notice stays open
// until the re-apply is confirmed: its newer edit then takes the replayed rules over, which
// supersedes the old edit (or, if part of it was still live, reduces it, and the next scan
// clears the notice).
func (s *Server) overwriteReapply(w http.ResponseWriter, r *http.Request) {
	s.reconcile.Lock() // no scan or confirm changes the row meanwhile
	defer s.reconcile.Unlock()
	e, ok := s.openOverwriteEdit(w, r)
	if !ok {
		return
	}
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return
	}
	key, label := e.Table+"/"+e.Chain, ownerLabel(e.Owner)
	lc := ls.RS.Lookup(e.Table, e.Chain)
	switch {
	case lc == nil:
		redirectFlash(w, r, "/drift", "Can't re-apply: "+key+" no longer exists. Re-apply is offered again once "+label+" creates it.")
		return
	case !ls.Unlocked[e.Owner]:
		redirectFlash(w, r, "/drift", "Unlock "+label+" to re-apply.")
		return
	}
	d, err := s.loadDraft(r.Context(), sess(r).User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if findChange(&d.ChangeSet, e.Table, e.Chain) >= 0 {
		redirectFlash(w, r, "/drift", "Can't re-apply: finish or discard your draft's changes to "+key+" first.")
		return
	}
	if e.Deleted { // the edit deleted the chain: delete it again
		if err := DeleteChain(ls.RS, &d.ChangeSet, e.Table, e.Chain); err != nil {
			redirectFlash(w, r, "/drift", "Can't re-apply: "+err.Error()+".")
			return
		}
		s.commit(w, r, d, "/draft", "Deleting "+key+" again is in your draft. Remove any rules that jump to it in the same draft, then review and apply as usual.")
		return
	}
	c, conflicts, err := ReapplyChain(lc, drift.ReapplyBase(driftEdit(e)), e.After)
	if err != nil {
		redirectFlash(w, r, "/drift", flashFit("Can't re-apply: ", err.Error(), "."))
		return
	}
	if len(conflicts) > 0 {
		texts := make([]string, len(conflicts))
		for i, c := range conflicts {
			texts[i] = c.Text
		}
		redirectFlash(w, r, "/drift", flashFit("Can't re-apply: merging your change with "+key+" as it is now conflicts on ",
			strings.Join(texts, "; "), ". Nothing was drafted."))
		return
	}
	setChain(ls.RS, &d.ChangeSet, e.Table, c)
	if findChange(&d.ChangeSet, e.Table, e.Chain) < 0 {
		redirectFlash(w, r, "/drift", "Your change to "+key+" is already live: there is nothing to re-apply.")
		return
	}
	s.commit(w, r, d, "/draft", "Your change to "+key+" is in your draft, merged with what changed there since. Review it and apply as usual.")
}

// overwriteDismiss closes an overwrite notice for good: the edit is no longer watched, even
// if it later becomes live again.
func (s *Server) overwriteDismiss(w http.ResponseWriter, r *http.Request) {
	s.reconcile.Lock() // no scan changes the row meanwhile
	defer s.reconcile.Unlock()
	e, ok := s.openOverwriteEdit(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	// The event first: a row left overwritten with a resolved event is reopened by the next
	// scan, an open event whose row is dismissed would never be resolved.
	if e.DriftEventID != 0 {
		if err := s.Store.ResolveDriftEvent(ctx, e.DriftEventID, store.DriftIgnored, sess(r).User.ID, 0); err != nil && !errors.Is(err, store.ErrConflict) {
			s.internal(w, r, err)
			return
		}
	}
	if err := s.Store.SetToolEditStatus(ctx, e.ID, store.ToolEditDismissed, e.DriftEventID); err != nil {
		s.internal(w, r, err)
		return
	}
	version := "v" + strconv.FormatInt(e.VersionID, 10)
	s.audit(r, audit.DriftDismissed, e.Table+"/"+e.Chain, map[string]any{"event": e.DriftEventID, "version": version, "owner": e.Owner})
	redirectFlash(w, r, "/drift", "Notice dismissed. Your change from "+version+" to "+e.Table+"/"+e.Chain+" is no longer watched.")
}
