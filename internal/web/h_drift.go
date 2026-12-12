package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/drift"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/hooks"
	"github.com/sil3ntcor3/rulewarden/internal/persist"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// Drift scan interval (architecture §5.3, spec §3.13): an admin setting, 10–600 s. Every
// apply also checks for drift first.
const (
	settingDriftInterval = "drift.scan_interval_seconds"
	defaultDriftInterval = 30
	minDriftInterval     = 10
	maxDriftInterval     = 600
)

// driftIntervalSeconds returns the configured scan interval.
func (s *Server) driftIntervalSeconds(ctx context.Context) int {
	var n int
	if err := s.Store.GetSetting(ctx, settingDriftInterval, &n); err != nil || n < minDriftInterval || n > maxDriftInterval {
		return defaultDriftInterval
	}
	return n
}

func (s *Server) driftInterval(ctx context.Context) time.Duration {
	return time.Duration(s.driftIntervalSeconds(ctx)) * time.Second
}

// driftSettingSet changes the scan interval (admin).
func (s *Server) driftSettingSet(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("interval")))
	if err != nil || n < minDriftInterval || n > maxDriftInterval {
		redirectFlash(w, r, "/admin/settings", "The drift scan interval must be 10 to 600 seconds.")
		return
	}
	old := s.driftIntervalSeconds(r.Context())
	if err := s.Store.SetSetting(r.Context(), settingDriftInterval, n, sess(r).User.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, audit.SettingsChanged, settingDriftInterval, map[string]any{"old": old, "new": n})
	redirectFlash(w, r, "/admin/settings", "Drift is now checked every "+strconv.Itoa(n)+" seconds (from the next scan).")
}

// driftResult is the drift of the live ruleset from the last confirmed version.
type driftResult struct {
	Confirmed   store.Version  // zero ID if no confirmed version with a snapshot exists
	ConfirmedRS *rules.Ruleset // nil in that case
	Items       []drift.Item
	Notes       map[string][]string // scope → "# note: …" lines (hook repair) appended to the item's text
}

// text is the recorded text of an item: its diff and any notes.
func (d driftResult) text(it drift.Item) string {
	t := it.Text()
	for _, n := range d.Notes[it.Scope()] {
		t += n + "\n"
	}
	return t
}

// Actionable returns the items that need a decision.
func (d driftResult) Actionable() []drift.Item { return drift.Actionable(d.Items) }

// computeDrift compares ls with the last confirmed version.
func (s *Server) computeDrift(ctx context.Context, ls *liveState) (driftResult, error) {
	v, err := s.Store.LatestVersion(ctx, store.StatusConfirmed)
	if errors.Is(err, store.ErrNotFound) {
		return driftResult{}, nil
	}
	if err != nil {
		return driftResult{}, err
	}
	if v.SnapshotText == "" {
		return driftResult{}, nil
	}
	rs, err := rules.ParseLive(v.SnapshotText)
	if err != nil {
		return driftResult{}, err
	}
	s.classifier(ls.Status).Classify(rs)
	return driftResult{Confirmed: v, ConfirmedRS: rs, Items: drift.Compare(rs, ls.RS)}, nil
}

// syncDrift brings the open drift events in line with the actionable items: new drift is
// recorded and audited, changed drift gets its new diff, and drift that went away is
// resolved. Drift that a confirmed version created after it was detected made go away was
// discarded through an apply; otherwise it cleared on its own (for example undone by hand).
// The caller holds s.reconcile.
func (s *Server) syncDrift(ctx context.Context, d driftResult) {
	if d.ConfirmedRS == nil {
		return
	}
	open, err := s.Store.ListDriftEvents(ctx, store.DriftFilter{OpenOnly: true, Limit: 500})
	if err != nil {
		s.Log.Warn("drift: list open events", "err", err)
		return
	}
	current := map[string]string{}
	for _, it := range d.Actionable() {
		current[it.Scope()] = d.text(it)
	}
	seen := map[string]bool{}
	for _, ev := range open {
		if !managedScope(ev.Scope) {
			continue // overwrite events are opened and resolved by syncOverwrites only
		}
		text, still := current[ev.Scope]
		switch {
		case still && !seen[ev.Scope]:
			seen[ev.Scope] = true
			if text != ev.DiffText {
				if err := s.Store.UpdateDriftDiff(ctx, ev.ID, text); err != nil {
					s.Log.Warn("drift: update", "err", err)
				}
			}
		case d.Confirmed.CreatedAt.After(ev.DetectedAt):
			s.resolveDrift(ctx, ev, store.DriftDiscarded, audit.DriftDiscarded, d.Confirmed.AuthorID, d.Confirmed.ID)
		default:
			s.resolveDrift(ctx, ev, store.DriftCleared, audit.DriftCleared, 0, 0)
		}
	}
	for _, it := range d.Actionable() {
		if seen[it.Scope()] {
			continue
		}
		text := d.text(it)
		ev, err := s.Store.InsertDriftEvent(ctx, it.Scope(), text)
		if err != nil {
			s.Log.Warn("drift: record", "err", err)
			continue
		}
		s.auditEvent(ctx, audit.Event{ActorName: "drift-scan", Type: audit.DriftDetected, Target: it.Table + "/" + it.Chain,
			Details: map[string]any{"event": ev.ID, "class": string(it.Class), "since": "v" + strconv.FormatInt(d.Confirmed.ID, 10), "diff": text}})
	}
}

func (s *Server) resolveDrift(ctx context.Context, ev store.DriftEvent, res store.DriftResolution, typ audit.Type, by, version int64) {
	if err := s.Store.ResolveDriftEvent(ctx, ev.ID, res, by, version); err != nil {
		if !errors.Is(err, store.ErrConflict) {
			s.Log.Warn("drift: resolve", "err", err)
		}
		return
	}
	if res == store.DriftDiscarded {
		s.backoff.ClearScope(ev.Scope)
	}
	details := map[string]any{"event": ev.ID, "scope": ev.Scope}
	if version > 0 {
		details["version"] = "v" + strconv.FormatInt(version, 10)
	}
	s.auditEvent(ctx, audit.Event{ActorName: "drift-scan", Type: typ, Target: scopeTarget(ev.Scope), Details: details})
}

// managedScope reports whether a drift event belongs to managed drift (rulewarden-owned
// and unowned chains, hooks), the drift that Adopt, Discard and the apply gate act on.
func managedScope(scope string) bool {
	return strings.HasPrefix(scope, "managed:") || strings.HasPrefix(scope, "hook:")
}

// scopeTarget turns "managed:filter/INPUT" into "filter/INPUT".
func scopeTarget(scope string) string {
	if _, t, ok := strings.Cut(scope, ":"); ok {
		return t
	}
	return scope
}

// ScanDrift runs one drift scan. It does nothing while an apply is pending: the live ruleset
// is then expected to differ from the last confirmed version.
func (s *Server) ScanDrift(ctx context.Context) {
	s.reconcile.Lock()
	defer s.reconcile.Unlock()
	if _, err := s.Store.PendingApply(ctx); err == nil {
		return
	}
	ls, err := s.live(ctx, false)
	if err != nil {
		s.Log.Debug("drift scan skipped", "err", err)
		return
	}
	s.trackAcks(ctx, ls.ToolConflicts)
	if ls.Status.Pending != nil {
		return
	}
	d, err := s.computeDrift(ctx, ls)
	if err != nil {
		s.Log.Warn("drift scan", "err", err)
		return
	}
	d, ok := s.scanRepair(ctx, ls, d)
	if !ok {
		return
	}
	// A repair may have changed the kernel: record the result even if ctx ends meanwhile.
	ctx = context.WithoutCancel(ctx)
	s.syncDrift(ctx, d)
	s.syncOverwrites(ctx, ls)
	s.syncNative(ctx, ls.Snapshot)
}

// driftBanner is the layout's drift banner (spec §3.8).
type driftBanner struct {
	Count int
	Since time.Time
}

func (s *Server) openDriftBanner(ctx context.Context) *driftBanner {
	open, err := s.Store.ListDriftEvents(ctx, store.DriftFilter{OpenOnly: true, Limit: 500})
	if err != nil || len(open) == 0 {
		return nil
	}
	b := &driftBanner{Count: len(open), Since: open[0].DetectedAt}
	for _, ev := range open {
		if ev.DetectedAt.Before(b.Since) {
			b.Since = ev.DetectedAt
		}
	}
	return b
}

// ---- drift page ----

// itemsSeen pairs drift items with first-seen times for the "driftitems" template.
// CanRepair shows the Repair now forms.
type itemsSeen struct {
	Items     []driftItemView
	Seen      map[string]time.Time
	CanRepair bool
}

type driftPage struct {
	Confirmed   store.Version
	Managed     []driftItemView // rulewarden-owned and unowned
	Hooks       []driftItemView
	Overwrites  []overwriteView // Tool overwrote your edit
	Tool        []drift.Item
	NativeLog   []store.NativeChangeRow // native nftables table changes, newest first
	LastRepair  *recentRepair           // the newest hook.repaired event
	FirstSeen   map[string]time.Time
	Resolved    []store.DriftEvent
	Fingerprint string
	Pending     bool
	HasDraft    bool
}

func (s *Server) driftView(w http.ResponseWriter, r *http.Request) {
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return
	}
	d, err := s.computeDrift(r.Context(), ls)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p := driftPage{Confirmed: d.Confirmed, Pending: ls.Status.Pending != nil, FirstSeen: map[string]time.Time{},
		Fingerprint: drift.Fingerprint(d.Actionable()), LastRepair: s.lastHookRepair(r.Context())}
	all, err := s.Store.ListDriftEvents(r.Context(), store.DriftFilter{Limit: 50})
	if err != nil {
		s.internal(w, r, err)
		return
	}
	notes := map[string][]string{}
	for _, ev := range all {
		if ev.Resolution == store.DriftOpen {
			p.FirstSeen[ev.Scope] = ev.DetectedAt
			notes[ev.Scope] = noteLines(ev.DiffText)
		} else if len(p.Resolved) < 20 {
			p.Resolved = append(p.Resolved, ev)
		}
	}
	ps, ds := hooks.Check(d.ConfirmedRS, ls.RS)
	for _, v := range s.itemViews(d.Items, notes, ps, ds) {
		switch v.Class {
		case drift.ClassManaged:
			p.Managed = append(p.Managed, v)
		case drift.ClassHook:
			p.Hooks = append(p.Hooks, v)
		default:
			p.Tool = append(p.Tool, v.Item)
		}
	}
	if p.Overwrites, err = s.overwriteViews(r.Context(), ls); err != nil {
		s.internal(w, r, err)
		return
	}
	if p.NativeLog, err = s.Store.ListNativeChanges(r.Context(), 50); err != nil {
		s.internal(w, r, err)
		return
	}
	if sc := sess(r); sc != nil {
		if dr, err := s.loadDraft(r.Context(), sc.User.ID); err == nil {
			p.HasDraft = len(dr.ChangeSet.Changes) > 0
		}
	}
	s.render(w, r, http.StatusOK, "drift", "Drift", p)
}

// driftAdopt records the live ruleset as a new confirmed version. Nothing is applied.
func (s *Server) driftAdopt(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	s.reconcile.Lock()
	defer s.reconcile.Unlock()
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return
	}
	if _, perr := s.Store.PendingApply(r.Context()); perr == nil || ls.Status.Pending != nil {
		redirectFlash(w, r, "/drift", "An apply is pending. Adopt drift after it is confirmed or rolled back.")
		return
	}
	d, err := s.computeDrift(r.Context(), ls)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	act := d.Actionable()
	switch {
	case len(act) == 0:
		redirectFlash(w, r, "/drift", "There is no drift to adopt.")
		return
	case r.PostFormValue("fp") != drift.Fingerprint(act):
		redirectFlash(w, r, "/drift", "The drift changed while you were reviewing it. Review it again before adopting.")
		return
	}
	comment := strings.TrimSpace(r.PostFormValue("comment"))
	if comment == "" || len(comment) > 500 {
		redirectFlash(w, r, "/drift", "Adopting needs a comment (500 characters at most) saying why the change is wanted.")
		return
	}
	// The executor records the live state as confirmed (and writes the boot file) only if it
	// is still the state reviewed here.
	o, err := s.Exec.Persist(r.Context(), sc.User.Username, persist.StateHash(ls.RS))
	if err != nil {
		var ee *executor.Error
		if errors.As(err, &ee) && ee.Code == executor.CodeConflict {
			redirectFlash(w, r, "/drift", "The live ruleset changed while you were reviewing it. Review the drift again before adopting.")
			return
		}
		redirectFlash(w, r, "/drift", "Not adopted: "+errMessage(err)+".")
		return
	}
	s.syncDrift(r.Context(), d) // make sure every adopted item has an event
	var text strings.Builder
	var scopes []string
	var chains [][2]string
	for _, it := range act {
		text.WriteString(it.Text())
		scopes = append(scopes, it.Scope())
		chains = append(chains, [2]string{it.Table, it.Chain})
	}
	v, err := s.Store.InsertVersion(r.Context(), store.NewVersion{
		ParentID: d.Confirmed.ID, Kind: store.KindDriftAdopt, Status: store.StatusConfirmed,
		ChangeSet: persist.RestoreChangeSet(d.ConfirmedRS, ls.RS), SnapshotText: ls.Snapshot.SaveText,
		DiffText: text.String(), Comment: comment, AuthorID: sc.User.ID,
	})
	if err != nil {
		s.internal(w, r, err)
		return
	}
	open, err := s.Store.ListDriftEvents(r.Context(), store.DriftFilter{OpenOnly: true, Limit: 500})
	if err != nil {
		s.internal(w, r, err)
		return
	}
	for _, ev := range open {
		if !managedScope(ev.Scope) {
			continue // an overwrite notice is not adopted: the tool's chain is not in the version
		}
		if err := s.Store.ResolveDriftEvent(r.Context(), ev.ID, store.DriftAdopted, sc.User.ID, v.ID); err != nil && !errors.Is(err, store.ErrConflict) {
			s.Log.Warn("drift: resolve adopted", "err", err)
		}
		s.backoff.ClearScope(ev.Scope)
	}
	s.supersedeInChains(r.Context(), v.ID, chains) // the adopted version changed these chains
	s.audit(r, audit.DriftAdopted, "v"+strconv.FormatInt(v.ID, 10), map[string]any{
		"scopes": scopes, "comment": comment, "since": "v" + strconv.FormatInt(d.Confirmed.ID, 10), "diff": text.String()})
	redirectFlash(w, r, "/history/"+strconv.FormatInt(v.ID, 10), "Drift adopted as v"+strconv.FormatInt(v.ID, 10)+". Nothing was applied to the kernel."+persistedNote(o))
}

// driftDiscard prepares a draft that restores the last confirmed version. It is applied
// through the normal flow (review, lockout analysis, rollback timer).
func (s *Server) driftDiscard(w http.ResponseWriter, r *http.Request) {
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return
	}
	d, err := s.computeDrift(r.Context(), ls)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if d.ConfirmedRS == nil || len(d.Actionable()) == 0 {
		redirectFlash(w, r, "/drift", "There is no drift to discard.")
		return
	}
	s.prepareRevert(w, r, ls, d.Confirmed, d.ConfirmedRS, "/drift",
		"Draft prepared to discard the drift (restores v"+strconv.FormatInt(d.Confirmed.ID, 10)+"). Review it and apply as usual.")
}

// driftBlocking returns the chains with actionable drift that the draft would leave
// different from the last confirmed version. Applying such a draft would silently record
// changes made outside rulewarden as part of the new version, so they must be adopted or
// discarded first.
func driftBlocking(d driftResult, draft *rules.Ruleset) []string {
	act := d.Actionable()
	if len(act) == 0 || draft == nil {
		return nil
	}
	after := map[string]bool{}
	for _, it := range drift.Actionable(drift.Compare(d.ConfirmedRS, draft)) {
		after[it.Table+"/"+it.Chain] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, it := range act {
		k := it.Table + "/" + it.Chain
		if after[k] && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}
