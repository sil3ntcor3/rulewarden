package web

import (
	"context"
	"errors"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/drift"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// settingNativeBaseline is set once a valid native table listing has been recorded; until
// then a scan records the tables without reporting any change.
const settingNativeBaseline = "native.baseline_recorded"

// nativeRecent is how long after its newest change the dashboard mentions native tables.
const nativeRecent = 24 * time.Hour

// syncNative compares the native nftables tables of snap with the recorded baseline and
// records tables added, removed or changed (the stateless text differs). Added and removed
// tables are audited. It does nothing when the snapshot has no listing (legacy backend, older
// executor, or the listing failed). A table that is listed but whose own text could not be
// read keeps its previous state. The caller holds s.reconcile.
func (s *Server) syncNative(ctx context.Context, snap *executor.Snapshot) {
	if snap == nil || snap.NativeStateless == nil {
		return
	}
	prev, err := s.Store.NativeTables(ctx)
	if err != nil {
		s.Log.Warn("native: list recorded tables", "err", err)
		return
	}
	known := map[string]store.NativeTable{}
	var prevStates []drift.NativeState
	for _, t := range prev {
		known[t.Family+" "+t.Name] = t
		prevStates = append(prevStates, drift.NativeState{Family: t.Family, Name: t.Name, Fingerprint: t.Fingerprint, Text: t.Text})
	}
	// Only tables that can be judged are compared: a listed table without text keeps its state.
	stateless := make(map[string]string, len(snap.NativeStateless)+len(snap.NativeTables))
	for k, v := range snap.NativeStateless {
		stateless[k] = v
	}
	for _, t := range snap.NativeTables {
		key := t.Family + " " + t.Name
		if _, ok := stateless[key]; ok {
			continue
		}
		if p, ok := known[key]; ok {
			stateless[key] = p.Text
		}
	}
	var baselined bool
	switch err := s.Store.GetSetting(ctx, settingNativeBaseline, &baselined); {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		s.Log.Warn("native: read baseline setting", "err", err)
		return
	}
	next, changes := drift.CompareNative(prevStates, stateless)
	if !baselined {
		changes = nil
	}
	now := s.Store.Now()
	tables := make([]store.NativeTable, 0, len(next))
	changed := map[string]bool{}
	for _, c := range changes {
		changed[c.Family+" "+c.Name] = true
	}
	for _, n := range next {
		key := n.Family + " " + n.Name
		t := store.NativeTable{Family: n.Family, Name: n.Name, Fingerprint: n.Fingerprint, Text: n.Text, FirstSeen: now, LastChanged: now}
		if p, ok := known[key]; ok {
			t.FirstSeen, t.LastChanged = p.FirstSeen, p.LastChanged
			if p.Fingerprint != n.Fingerprint {
				t.LastChanged = now
			}
		}
		tables = append(tables, t)
	}
	if len(changes) > 0 {
		rows := make([]store.NativeChangeRow, 0, len(changes))
		for _, c := range changes {
			rows = append(rows, store.NativeChangeRow{DetectedAt: now, Family: c.Family, Name: c.Name, Kind: c.Kind, Diff: c.Diff})
		}
		if err := s.Store.InsertNativeChanges(ctx, rows); err != nil {
			s.Log.Warn("native: record changes", "err", err)
			return // the baseline stays as it was, so the next scan reports them again
		}
	}
	if err := s.Store.ReplaceNativeTables(ctx, tables); err != nil {
		s.Log.Warn("native: record tables", "err", err)
		return
	}
	if !baselined {
		if err := s.Store.SetSetting(ctx, settingNativeBaseline, true, 0); err != nil {
			s.Log.Warn("native: record baseline setting", "err", err)
		}
		return
	}
	for _, c := range changes {
		var typ audit.Type
		switch c.Kind {
		case "added":
			typ = audit.NftTableAdded
		case "removed":
			typ = audit.NftTableRemoved
		default:
			continue // content changes are shown on the Drift page, not audited
		}
		s.auditEvent(ctx, audit.Event{ActorName: "drift-scan", Type: typ, Target: c.Family + " " + c.Name,
			Details: map[string]any{"family": c.Family, "table": c.Name}})
	}
}

// nativeChangedAt returns the time of the newest native table change, if it is recent.
func (s *Server) nativeChangedAt(ctx context.Context) time.Time {
	c, err := s.Store.ListNativeChanges(ctx, 1)
	if err != nil || len(c) == 0 || time.Since(c[0].DetectedAt) >= nativeRecent {
		return time.Time{}
	}
	return c[0].DetectedAt
}
