package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/auth"
	"github.com/sil3ntcor3/rulewarden/internal/diff"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/lockout"
	"github.com/sil3ntcor3/rulewarden/internal/persist"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// RiskPhrase must be typed to apply a risky change (spec §5.2).
const RiskPhrase = "apply and risk lockout"

// Escalation levels (spec §5.2).
const (
	LevelNormal  = "normal"
	LevelCaution = "caution"
	LevelTool    = "tool-owned"
	LevelRisky   = "risky"
)

type draftReview struct {
	Draft       store.Draft
	Chains      []diff.Chain
	Issues      []rules.Issue
	Conflicts   []string
	Report      lockout.Report
	Acks        []string // tool owners that must be acknowledged
	LockedAcks  []string // ... of which locked: apply impossible
	Level       string
	Cautions    []string
	Timer       int
	Native      int
	RevertOf    int64
	Error       string
	ErrDetails  []string
	Phrase      string
	ForeignDeny bool
	Pending     bool
	Drift       []string      // chains with unresolved drift the draft would absorb
	Leftover    *leftoverView // changes from the user's last apply, which was rolled back
	// ToolConflicts are the active ufw/firewalld nobody has acknowledged: no apply until then.
	ToolConflicts []conflictBanner
	drift         driftResult // for draftApply, which records it before applying
}

// leftoverView tells the user that their draft still holds an apply that was rolled back.
type leftoverView struct {
	VersionID int64
	Reason    string
	At        time.Time
	Chains    []string
}

func (dr draftReview) CanApply() bool {
	return dr.Draft.ChangeSet.Count() > 0 && len(dr.Issues) == 0 && len(dr.Conflicts) == 0 &&
		len(dr.LockedAcks) == 0 && !dr.ForeignDeny && !dr.Pending && len(dr.Drift) == 0 &&
		len(dr.ToolConflicts) == 0
}

func revertKey(uid int64) string { return "draft.revert_of." + strconv.FormatInt(uid, 10) }

// review computes everything the draft page and the apply handler need.
func (s *Server) review(r *http.Request, ls *liveState, d store.Draft) draftReview {
	dr := draftReview{Draft: d, Timer: 60, Native: len(ls.Snapshot.NativeTables), Phrase: RiskPhrase}
	dr.Pending = ls.Status.Pending != nil
	var rev int64
	if err := s.Store.GetSetting(r.Context(), revertKey(d.UserID), &rev); err == nil {
		dr.RevertOf = rev
	}
	if d.ChangeSet.Count() == 0 {
		return dr
	}
	dr.Leftover = s.leftover(r.Context(), d)
	dr.ToolConflicts = s.unackedConflicts(r.Context(), ls.ToolConflicts)
	drs, issues := s.classifyDraft(ls, d.ChangeSet)
	for _, is := range issues {
		if strings.HasPrefix(is.Path, "conflict:") {
			dr.Conflicts = append(dr.Conflicts, strings.TrimPrefix(is.Path, "conflict:"))
		} else {
			dr.Issues = append(dr.Issues, is)
		}
	}
	if drs == nil || len(issues) > 0 {
		return dr
	}
	dr.Chains = diff.Rulesets(ls.RS, drs)
	if err := executor.CheckIPSetApply(ls.RS, d.ChangeSet); err != nil {
		dr.Issues = append(dr.Issues, rules.Issue{Path: "ipset", Msg: err.Error()})
	}
	if len(drs.IPSets) > 0 && ls.Snapshot.IPSetError != "" {
		dr.Issues = append(dr.Issues, rules.Issue{Path: "ipset", Msg: ls.Snapshot.IPSetError})
	}
	if dft, err := s.computeDrift(r.Context(), ls); err != nil {
		s.Log.Warn("drift check before apply", "err", err)
	} else {
		dr.drift = dft
		dr.Drift = driftBlocking(dft, drs)
	}
	dr.Acks = executor.RequiredAcks(ls.RS, drs, d.ChangeSet)
	for _, o := range dr.Acks {
		if !ls.Unlocked[o] {
			dr.LockedAcks = append(dr.LockedAcks, o)
		}
	}
	dr.ForeignDeny = len(dr.Acks) > 0 && !ls.Status.ForeignEdits
	dr.Report = lockout.Analyze(ls.RS, drs, s.lockoutEnv(r), TouchedKeys(d.ChangeSet))
	docker := ls.RS.Lookup("nat", "DOCKER") != nil
	for _, ch := range d.ChangeSet.Changes {
		lc := ls.RS.Lookup(ch.Table, ch.Chain)
		dc := drs.Lookup(ch.Table, ch.Chain)
		if lc != nil && dc != nil && lc.Builtin && lc.Policy != dc.Policy && dc.Policy == "DROP" {
			dr.Cautions = append(dr.Cautions, fmt.Sprintf("Changes %s policy %s → DROP. Traffic not accepted by a rule will be dropped.", ch.Chain, lc.Policy))
		}
		if docker && (ch.Chain == "FORWARD" || ch.Table == "nat") {
			dr.Cautions = append(dr.Cautions, fmt.Sprintf("Changes %s/%s on a Docker host: check the Docker impact table.", ch.Table, ch.Chain))
		}
	}
	switch {
	case dr.Report.Risky:
		dr.Level, dr.Timer = LevelRisky, 30
	case len(dr.Acks) > 0:
		dr.Level = LevelTool
	case len(dr.Cautions) > 0:
		dr.Level = LevelCaution
	default:
		dr.Level = LevelNormal
	}
	return dr
}

// leftover reports the chains of the user's draft that still hold exactly what their most
// recent apply tried to do, when that apply was rolled back. Without it the next apply would
// silently retry them.
func (s *Server) leftover(ctx context.Context, d store.Draft) *leftoverView {
	page, err := s.Store.ListVersions(ctx, store.VersionFilter{AuthorID: d.UserID, Limit: 1})
	if err != nil || len(page.Items) == 0 || page.Items[0].Status != store.StatusRolledBack {
		return nil
	}
	v, err := s.Store.GetVersion(ctx, page.Items[0].ID)
	if err != nil {
		return nil
	}
	same := func(a, b rules.ChainChange) bool {
		if a.Op != b.Op || a.Policy != b.Policy || (a.Desired == nil) != (b.Desired == nil) {
			return false
		}
		return a.Desired == nil || rules.ChainText(a.Table, a.Desired) == rules.ChainText(b.Table, b.Desired)
	}
	lv := &leftoverView{VersionID: v.ID}
	for _, old := range v.ChangeSet.Changes {
		if i := findChange(&d.ChangeSet, old.Table, old.Chain); i >= 0 && same(old, d.ChangeSet.Changes[i]) {
			lv.Chains = append(lv.Chains, old.Table+"/"+old.Chain)
		}
	}
	for _, old := range v.ChangeSet.IPSets {
		for _, ch := range d.ChangeSet.IPSets {
			if old.Name == ch.Name && (old.Desired == nil && ch.Desired == nil || old.Desired != nil && ch.Desired != nil && old.Desired.Type == ch.Desired.Type && slices.Equal(old.Desired.Members, ch.Desired.Members)) {
				lv.Chains = append(lv.Chains, "ipset/"+ch.Name)
			}
		}
	}
	if len(lv.Chains) == 0 {
		return nil
	}
	if a, err := s.Store.ApplyForVersion(ctx, v.ID); err == nil {
		lv.Reason, lv.At = a.Reason, a.RolledBackAt
	}
	return lv
}

func (s *Server) draftView(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return
	}
	d, err := s.loadDraft(r.Context(), sc.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "draft", "Draft and apply", s.review(r, ls, d))
}

func (s *Server) draftDiscard(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	if err := s.Store.DeleteDraft(r.Context(), sc.User.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internal(w, r, err)
		return
	}
	_ = s.Store.DeleteSetting(r.Context(), revertKey(sc.User.ID))
	_ = s.Store.DeleteSetting(r.Context(), importKey(sc.User.ID))
	redirectFlash(w, r, "/draft", "Draft discarded.")
}

func (s *Server) draftRebase(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return
	}
	d, err := s.loadDraft(r.Context(), sc.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	cs, conflicts := RebaseDraft(ls.RS, d.ChangeSet)
	d.ChangeSet = cs
	if err := s.saveDraft(r.Context(), d); err != nil {
		s.internal(w, r, err)
		return
	}
	msg := "Draft rebased on the current live ruleset."
	if len(conflicts) > 0 {
		msg += " Your version replaces live changes in: " + strings.Join(conflicts, ", ") + ". Review the diff carefully."
	}
	redirectFlash(w, r, "/draft", msg)
}

func newApplyID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "a-" + hex.EncodeToString(b)
}

// diffText renders chain diffs as plain text for history.
func diffText(chains []diff.Chain) string {
	var b strings.Builder
	for _, c := range chains {
		fmt.Fprintf(&b, "== %s/%s (%s)", c.Table, c.Chain, c.Status)
		if c.OldPolicy != c.NewPolicy && c.OldPolicy != "" && c.NewPolicy != "" {
			fmt.Fprintf(&b, " policy %s -> %s", c.OldPolicy, c.NewPolicy)
		}
		b.WriteString("\n")
		for _, l := range c.Lines {
			switch l.Kind {
			case diff.Added:
				b.WriteString("+ " + l.New + "\n")
			case diff.Removed:
				b.WriteString("- " + l.Old + "\n")
			case diff.Modified:
				b.WriteString("- " + l.Old + "\n+ " + l.New + "\n")
			case diff.Moved:
				fmt.Fprintf(&b, "~ %s (moved %d -> %d)\n", l.New, l.OldIndex, l.NewIndex)
			}
		}
	}
	return b.String()
}

func (s *Server) draftApply(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	s.reconcile.Lock()
	defer s.reconcile.Unlock()
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return
	}
	d, err := s.loadDraft(r.Context(), sc.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	dr := s.review(r, ls, d)
	s.syncDrift(r.Context(), dr.drift) // record drift before the kernel changes (architecture §5.3)
	fail := func(msg string, details ...string) {
		dr.Error, dr.ErrDetails = msg, details
		s.render(w, r, http.StatusUnprocessableEntity, "draft", "Draft and apply", dr)
	}
	if !dr.CanApply() {
		fail("This draft can't be applied yet. Resolve the problems shown below.")
		return
	}
	comment := strings.TrimSpace(r.PostFormValue("comment"))
	if len(comment) > 500 {
		fail("The comment is too long (500 characters at most).")
		return
	}
	if comment == "" && dr.Level != LevelNormal {
		fail("A comment is required for this change.")
		return
	}
	var acks []string
	for _, o := range dr.Acks {
		if r.PostFormValue("ack_"+o) != "1" {
			fail("Acknowledge each tool owner whose rules this draft changes.")
			return
		}
		acks = append(acks, o)
	}
	if dr.Level == LevelRisky && !strings.EqualFold(strings.TrimSpace(r.PostFormValue("phrase")), RiskPhrase) {
		fail(`Type "` + RiskPhrase + `" to apply a change that may lock you out.`)
		return
	}
	timer := formInt(r, "timer", 60)
	if timer < ls.Status.MinTimer || timer > ls.Status.MaxTimer {
		fail(fmt.Sprintf("The rollback timer must be between %d and %d seconds.", ls.Status.MinTimer, ls.Status.MaxTimer))
		return
	}
	cs := d.ChangeSet
	cs.Family, cs.OwnerAcks = rules.FamilyIPv4, acks

	kind := s.draftKind(r, dr)
	var parent int64
	if lv, err := s.Store.LatestVersion(r.Context(), store.StatusConfirmed); err == nil {
		parent = lv.ID
	}
	v, err := s.Store.InsertVersion(r.Context(), store.NewVersion{
		ParentID: parent, Kind: kind, Status: store.StatusPending, ChangeSet: cs,
		DiffText: diffText(dr.Chains), OwnersTouched: acks, Comment: comment, AuthorID: sc.User.ID,
	})
	if err != nil {
		s.internal(w, r, err)
		return
	}
	applyID := newApplyID()
	now := time.Now().UTC()
	if err := s.Store.InsertApply(r.Context(), store.Apply{ApplyID: applyID, VersionID: v.ID, RequestedBy: sc.User.ID,
		RollbackSeconds: timer, RequestedAt: now, Deadline: now.Add(time.Duration(timer) * time.Second)}); err != nil {
		s.internal(w, r, err)
		return
	}
	details := map[string]any{"apply_id": applyID, "version": v.ID, "timer": timer, "level": dr.Level,
		"chains": TouchedKeys(cs), "owner_acks": acks, "comment": comment}
	if dr.Level == LevelRisky {
		var reg []string
		for _, p := range append(dr.Report.Lockout, dr.Report.Docker...) {
			if p.Regressed {
				reg = append(reg, p.Label+": "+p.After.String())
			}
		}
		details["risks"] = reg
	}
	if kind == store.KindRevert {
		details["revert_of"] = dr.RevertOf
		s.audit(r, audit.RevertRequested, "v"+strconv.FormatInt(dr.RevertOf, 10), details)
	}
	s.audit(r, audit.ApplyRequested, "v"+strconv.FormatInt(v.ID, 10), details)

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	res, err := s.Exec.Apply(ctx, applyID, sc.User.Username, cs, timer)
	if err != nil {
		var ee *executor.Error
		msg, det := "The executor could not apply the change.", []string(nil)
		if errors.As(err, &ee) {
			msg, det = ee.Message, ee.Details
		}
		if ferr := s.Store.FinishApply(r.Context(), store.ApplyResult{ApplyID: applyID, Outcome: store.OutcomeFailed, Reason: msg}); ferr != nil {
			s.Log.Error("finish apply", "err", ferr)
		}
		s.audit(r, audit.ApplyFailed, "v"+strconv.FormatInt(v.ID, 10), map[string]any{"apply_id": applyID, "error": msg, "details": det})
		fail("Apply failed: "+msg, det...)
		return
	}
	// The executor reads the ruleset back after phase 1, which only flushes deleted chains;
	// phase 2 removes them at confirm. The version records the state it confirms, so it
	// leaves them out (otherwise drift would report them forever).
	observed := rules.AfterPhase2(res.ObservedText, cs)
	// The change is live: record it even if the client has gone, or a confirmed version
	// could lack its snapshot and its tool edits would never be watched.
	keep := context.WithoutCancel(r.Context())
	if err := s.Store.SetVersionSnapshot(keep, v.ID, observed); err != nil {
		s.Log.Error("set version snapshot", "err", err)
	}
	s.recordToolEdits(keep, v.ID, ls, observed, cs)
	s.audit(r, audit.ApplyApplied, "v"+strconv.FormatInt(v.ID, 10), map[string]any{"apply_id": applyID, "deadline": res.Deadline})
	redirectFlash(w, r, "/apply", "")
}

// ---- pending apply ----

type pendingView struct {
	RollbackOnly bool
	ApplyID      string
	Actor        string
	Deadline     time.Time
	Remaining    int
	VersionID    int64
	CanConfirm   bool
}

func (s *Server) pendingFromStatus(ctx context.Context, st *executor.Status) *pendingView {
	if st == nil || st.Pending == nil {
		return nil
	}
	p := &pendingView{RollbackOnly: st.Pending.RollbackOnly, ApplyID: st.Pending.ApplyID, Actor: st.Pending.Actor, Deadline: st.Pending.Deadline}
	p.Remaining = int(time.Until(p.Deadline).Round(time.Second) / time.Second)
	if p.Remaining < 0 {
		p.Remaining = 0
	}
	if a, err := s.Store.GetApply(ctx, p.ApplyID); err == nil {
		p.VersionID = a.VersionID
	}
	return p
}

type applyPageView struct {
	Pending *pendingView
	Last    *store.Apply
	Version *store.Version
}

func (s *Server) applyView(r *http.Request) (applyPageView, error) {
	s.Reconcile(r.Context())
	var v applyPageView
	st, err := s.Exec.Status(r.Context())
	if err != nil {
		return v, err
	}
	v.Pending = s.pendingFromStatus(r.Context(), st)
	if v.Pending != nil {
		sc := sess(r)
		if a, err := s.Store.GetApply(r.Context(), v.Pending.ApplyID); err == nil && !v.Pending.RollbackOnly {
			v.Pending.CanConfirm = sc.Role.AtLeast(auth.RoleAdmin) || (a.RequestedBy == sc.User.ID && sc.Role.AtLeast(auth.RoleOperator))
		}
		return v, nil
	}
	// Show the outcome of the latest apply.
	if page, err := s.Store.ListVersions(r.Context(), store.VersionFilter{Limit: 1, Kinds: []store.VersionKind{store.KindApply, store.KindRevert, store.KindImport}}); err == nil && len(page.Items) > 0 {
		if ver, err := s.Store.GetVersion(r.Context(), page.Items[0].ID); err == nil {
			v.Version = &ver
		}
	}
	return v, nil
}

func (s *Server) applyPage(w http.ResponseWriter, r *http.Request) {
	v, err := s.applyView(r)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't reach the executor. If an apply is pending, it will still be rolled back at its deadline.")
		return
	}
	s.render(w, r, http.StatusOK, "apply", "Apply", v)
}

// applyStatus is polled by the pending page every 2 s (htmx).
func (s *Server) applyStatus(w http.ResponseWriter, r *http.Request) {
	v, err := s.applyView(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`<p class="notice danger" role="alert">⚠ Lost contact with the executor. If this is because of the new rules, they will be rolled back automatically at the deadline.</p>`))
		return
	}
	if err := s.pages["apply"].ExecuteTemplate(w, "apply-status", pageData{S: sess(r), Data: v}); err != nil {
		s.Log.Error("apply-status", "err", err)
	}
}

func (s *Server) applyConfirm(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	s.reconcile.Lock()
	defer s.reconcile.Unlock()
	id := r.PostFormValue("apply_id")
	a, err := s.Store.GetApply(r.Context(), id)
	if err != nil {
		redirectFlash(w, r, "/apply", "That apply is no longer pending.")
		return
	}
	if a.RequestedBy != sc.User.ID && !sc.Role.AtLeast(auth.RoleAdmin) {
		s.fail(w, r, http.StatusForbidden, "Only the person who applied the change, or an admin, can confirm it.")
		return
	}
	o, err := s.Exec.Confirm(r.Context(), id, sc.User.Username)
	if err != nil {
		redirectFlash(w, r, "/apply", "Confirm failed: "+errMessage(err)+". If the deadline passed, the change was rolled back.")
		return
	}
	// The kernel change is confirmed now: finish recording it even if the client goes away.
	keep := context.WithoutCancel(r.Context())
	if err := s.Store.FinishApply(keep, store.ApplyResult{ApplyID: id, Outcome: store.OutcomeConfirmed, By: sc.User.ID, At: o.At}); err != nil {
		s.Log.Error("finish apply", "err", err)
	} else {
		s.settleToolEdits(keep, a.VersionID, true)
	}
	s.audit(r, audit.ApplyConfirmed, "v"+strconv.FormatInt(a.VersionID, 10), map[string]any{"apply_id": id})
	// The applied changes are live now: drop them from the requester's draft.
	if ls, err := s.live(r.Context(), false); err == nil {
		if d, err := s.loadDraft(r.Context(), a.RequestedBy); err == nil {
			d.ChangeSet = PruneDraft(ls.RS, d.ChangeSet)
			if err := s.saveDraft(r.Context(), d); err != nil {
				s.Log.Error("prune draft", "err", err)
			}
		}
	}
	_ = s.Store.DeleteSetting(r.Context(), revertKey(a.RequestedBy))
	_ = s.Store.DeleteSetting(r.Context(), importKey(a.RequestedBy))
	redirectFlash(w, r, "/apply", "Confirmed. The change is now live and recorded as version v"+strconv.FormatInt(a.VersionID, 10)+"."+persistedNote(o))
}

func (s *Server) applyRollback(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	s.reconcile.Lock()
	defer s.reconcile.Unlock()
	id := r.PostFormValue("apply_id")
	o, err := s.Exec.Rollback(r.Context(), id, sc.User.Username, "manual")
	if err != nil {
		redirectFlash(w, r, "/apply", "Roll back failed: "+errMessage(err))
		return
	}
	s.finishFromOutcome(r.Context(), *o, requestEvent(r, "", "", nil))
	if o.Result == "failed" {
		redirectFlash(w, r, "/apply", "Rollback failed. Check the executor log and retry any pending rollback.")
		return
	}
	redirectFlash(w, r, "/apply", "Rolled back. Your draft is unchanged, so you can fix it and try again.")
}

func errMessage(err error) string {
	var ee *executor.Error
	if errors.As(err, &ee) {
		return ee.Message
	}
	return "the executor is unreachable"
}

// finishFromOutcome records an executor outcome for an apply still pending in the store. by
// carries the actor fields (user, address and session) of the audit event.
func (s *Server) finishFromOutcome(ctx context.Context, o executor.Outcome, by audit.Event) {
	a, err := s.Store.GetApply(ctx, o.ApplyID)
	if err != nil || a.Outcome != store.OutcomePending {
		return
	}
	res := store.ApplyResult{ApplyID: o.ApplyID, Reason: o.Reason, At: o.At}
	typ := audit.ApplyRolledBack
	switch o.Result {
	case "confirmed":
		res.Outcome, res.By, typ = store.OutcomeConfirmed, by.ActorID, audit.ApplyConfirmed
	case "failed":
		res.Outcome, typ = store.OutcomeFailed, audit.ApplyFailed
	default:
		res.Outcome = store.OutcomeRolledBack
	}
	if err := s.Store.FinishApply(ctx, res); err != nil {
		s.Log.Error("finish apply", "err", err)
		return
	}
	s.settleToolEdits(ctx, a.VersionID, res.Outcome == store.OutcomeConfirmed)
	by.Type, by.Target = typ, "v"+strconv.FormatInt(a.VersionID, 10)
	by.Details = map[string]any{"apply_id": o.ApplyID, "reason": o.Reason, "fallback": o.Fallback, "conflicts": o.Conflicts}
	s.auditEvent(ctx, by)
}

// Reconcile records outcomes the executor decided on its own (timer, restart, shutdown).
func (s *Server) Reconcile(ctx context.Context) {
	s.reconcile.Lock()
	defer s.reconcile.Unlock()
	st, err := s.Exec.Status(ctx)
	if err != nil {
		return
	}
	s.auditRestores(ctx, st)
	a, err := s.Store.PendingApply(ctx)
	if err != nil {
		return
	}
	if st.Pending != nil && st.Pending.ApplyID == a.ApplyID {
		return
	}
	for _, o := range st.Recent {
		if o.ApplyID == a.ApplyID {
			s.finishFromOutcome(ctx, o, audit.Event{ActorName: "executor"})
			return
		}
	}
	// The executor has no record (state volume lost): treat as rolled back, it never got confirmed.
	if time.Since(a.Deadline) > time.Minute {
		s.finishFromOutcome(ctx, executor.Outcome{ApplyID: a.ApplyID, Result: "rolled_back", Reason: "executor has no record of this apply", At: time.Now().UTC()}, audit.Event{ActorName: "executor"})
	}
}

// PruneDraft drops changes that are already live.
func PruneDraft(live *rules.Ruleset, cs rules.ChangeSet) rules.ChangeSet {
	out := rules.ChangeSet{Family: cs.Family}
	for _, ch := range cs.IPSets {
		if !setMatches(live.IPSets, ch) {
			out.IPSets = append(out.IPSets, ch)
		}
	}
	for _, ch := range cs.Changes {
		l := live.Lookup(ch.Table, ch.Chain)
		want := DraftChain(live, &rules.ChangeSet{Changes: []rules.ChainChange{ch}}, ch.Table, ch.Chain)
		switch {
		case ch.Op == rules.OpDelete && l == nil:
			continue
		case want != nil && l != nil && rules.ChainText(ch.Table, want) == rules.ChainText(ch.Table, l):
			continue
		}
		out.Changes = append(out.Changes, ch)
	}
	return out
}

// Start runs background work: a bootstrap version on first start, outcome reconciliation,
// drift scans and the syslog sender.
func (s *Server) Start(ctx context.Context) {
	if s.fwd != nil {
		go s.fwd.run(ctx)
	}
	go func() {
		s.bootstrapVersion(ctx)
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		sweep := time.NewTicker(10 * time.Minute)
		defer sweep.Stop()
		scan := time.NewTimer(s.driftInterval(ctx))
		defer scan.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.Reconcile(ctx)
			case <-scan.C:
				s.ScanDrift(ctx)
				scan.Reset(s.driftInterval(ctx))
			case <-sweep.C:
				if _, err := s.Auth.SweepSessions(ctx); err != nil {
					s.Log.Warn("session sweep", "err", err)
				}
			}
		}
	}()
}

func (s *Server) bootstrapVersion(ctx context.Context) {
	for i := 0; i < 30; i++ {
		if _, err := s.Store.LatestVersion(ctx); err == nil {
			return
		} else if !errors.Is(err, store.ErrNotFound) {
			s.Log.Error("bootstrap version", "err", err)
			return
		}
		snap, err := s.Exec.Snapshot(ctx, false)
		if err == nil {
			if _, err := s.Store.InsertVersion(ctx, store.NewVersion{Kind: store.KindBootstrap, Status: store.StatusConfirmed,
				SnapshotText: snap.SaveText, Comment: "Ruleset when rulewarden was installed"}); err != nil {
				s.Log.Error("bootstrap version", "err", err)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// ---- history ----

type historyPage struct {
	Page store.VersionPage
}

func (s *Server) historyList(w http.ResponseWriter, r *http.Request) {
	page, err := s.Store.ListVersions(r.Context(), store.VersionFilter{Limit: 100, Offset: formInt(r, "offset", 0)})
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "history", "History", historyPage{Page: page})
}

type versionPage struct {
	V     store.Version
	Apply *store.Apply
	Diff  []string
}

func (s *Server) historyView(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, "No such version.")
		return
	}
	v, err := s.Store.GetVersion(r.Context(), id)
	if err != nil {
		if isNotFound(err) {
			s.fail(w, r, http.StatusNotFound, "No such version.")
			return
		}
		s.internal(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "version", "Version v"+strconv.FormatInt(id, 10), versionPage{V: v, Diff: strings.Split(strings.TrimRight(v.DiffText, "\n"), "\n")})
}

// historyRevert prepares a draft that returns every rulewarden-owned and unowned chain to the
// version's recorded state. Tool-owned chains are left alone: they are runtime-only.
func (s *Server) historyRevert(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, "No such version.")
		return
	}
	v, err := s.Store.GetVersion(r.Context(), id)
	if err != nil || v.SnapshotText == "" || v.Status != store.StatusConfirmed {
		redirectFlash(w, r, "/history", "Only confirmed versions with a recorded snapshot can be restored.")
		return
	}
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return
	}
	target, err := rules.ParseLive(v.SnapshotText)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.classifier(ls.Status).Classify(target)
	s.prepareRevert(w, r, ls, v, target, "/history/"+strconv.FormatInt(id, 10),
		"Draft prepared to restore v"+strconv.FormatInt(id, 10)+". Review it and apply as usual.")
}

// prepareRevert replaces the user's draft (if empty, or if the form says replace=1) with the
// changes that return live's rulewarden-owned and unowned rules to target, and marks the
// draft as a revert of v. back is where to send the user if nothing is done.
func (s *Server) prepareRevert(w http.ResponseWriter, r *http.Request, ls *liveState, v store.Version, target *rules.Ruleset, back, done string) {
	sc := sess(r)
	d, err := s.loadDraft(r.Context(), sc.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if d.ChangeSet.Count() > 0 && r.PostFormValue("replace") != "1" {
		redirectFlash(w, r, back, "You already have a draft. Discard it first, or confirm replacing it.")
		return
	}
	cs := persist.RestoreChangeSet(ls.RS, target)
	if cs.Count() == 0 {
		redirectFlash(w, r, back, "The live ruleset already matches v"+strconv.FormatInt(v.ID, 10)+" (ignoring tool-owned rules).")
		return
	}
	d.ChangeSet = cs
	if err := s.saveDraft(r.Context(), d); err != nil {
		s.internal(w, r, err)
		return
	}
	if err := s.Store.SetSetting(r.Context(), revertKey(sc.User.ID), v.ID, sc.User.ID); err != nil {
		s.Log.Warn("revert marker", "err", err)
	}
	_ = s.Store.DeleteSetting(r.Context(), importKey(sc.User.ID))
	redirectFlash(w, r, "/draft", done)
}
