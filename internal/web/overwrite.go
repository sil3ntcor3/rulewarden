package web

import (
	"context"
	"strconv"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/drift"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// Tool overwrote your edit (spec §6.1). An apply that changes a tool's rules in a tool-owned
// chain records the edit; once the version is confirmed every drift scan checks that the
// user's added and removed rules are still as they were, and opens an overwrite drift event
// when the tool undid them. Overwrite events are informational: they never take part in
// managed drift (syncDrift, Adopt, Discard, the apply gate).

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
		// A deleted chain can't be checked against the live one: it would read as overwritten
		// at once.
		if after.Lookup(e.Table, e.Chain) == nil {
			continue
		}
		rows = append(rows, store.NewToolEdit{Owner: e.Owner, Table: e.Table, Chain: e.Chain,
			Before: e.Before, After: e.After, Added: e.Added, Removed: e.Removed})
	}
	if len(rows) == 0 {
		return
	}
	if err := s.Store.InsertToolEdits(ctx, versionID, rows); err != nil {
		s.Log.Warn("tool edits: record", "version", versionID, "err", err)
	}
}

// settleToolEdits finishes a version's pending tool edits when its apply ends: a confirmed
// version's edits are watched from now on (superseding older edits to the same chains, whose
// notices are resolved as cleared), any other outcome drops them. The caller holds s.reconcile.
func (s *Server) settleToolEdits(ctx context.Context, versionID int64, confirmed bool) {
	if !confirmed {
		if err := s.Store.DropPendingToolEdits(ctx, versionID); err != nil {
			s.Log.Warn("tool edits: drop", "version", versionID, "err", err)
		}
		return
	}
	superseded, err := s.Store.ActivateToolEdits(ctx, versionID)
	if err != nil {
		s.Log.Warn("tool edits: activate", "version", versionID, "err", err)
		return
	}
	for _, e := range superseded {
		if e.DriftEventID != 0 {
			ev := store.DriftEvent{ID: e.DriftEventID, Scope: overwriteScope(e.Table, e.Chain)}
			s.resolveDrift(ctx, ev, store.DriftCleared, audit.DriftCleared, 0, 0)
		}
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
		c := drift.CheckOverwrite(drift.ToolEdit{Owner: e.Owner, Table: e.Table, Chain: e.Chain,
			Before: e.Before, After: e.After, Added: e.Added, Removed: e.Removed}, ls.RS)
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
