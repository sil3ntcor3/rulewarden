package executor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/diff"
	"github.com/sil3ntcor3/rulewarden/internal/owners"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// Config configures the engine.
type Config struct {
	StateDir      string        // journal, last-confirmed.rules, outcomes
	ForeignEdits  bool          // RULEWARDEN_FOREIGN_EDITS=allow
	MinTimer      time.Duration // default 15s
	MaxTimer      time.Duration // default 600s
	ExtraPrefixes []owners.Prefix
	Backend       Backend
	ReadOnly      string // non-empty: refuse writes, with this reason
	PersistMode   string // PersistNetfilter (default) or PersistNone
	PersistFile   string // the netfilter-persistent boot file (rules.v4)
	PersistPlugin string // present when netfilter-persistent's iptables plugin is installed
	Version       string
	Now           func() time.Time
	Log           *slog.Logger
}

// Engine implements apply / confirm / rollback with a journalled, executor-owned timer.
// All state-changing methods are serialised by mu.
type Engine struct {
	cfg     Config
	run     Runner
	journal Journal

	mu      sync.Mutex
	pending *Pending
	timer   *time.Timer
	recent  []Outcome
}

// NewEngine creates an engine. Call Recover before serving requests.
func NewEngine(cfg Config, run Runner) *Engine {
	if cfg.MinTimer == 0 {
		cfg.MinTimer = 15 * time.Second
	}
	if cfg.MaxTimer == 0 {
		cfg.MaxTimer = 600 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.PersistMode == "" {
		cfg.PersistMode = PersistNetfilter
	}
	if cfg.PersistFile == "" {
		cfg.PersistFile = DefaultPersistFile
	}
	if cfg.PersistPlugin == "" {
		cfg.PersistPlugin = DefaultPersistPlugin
	}
	return &Engine{cfg: cfg, run: run, journal: Journal{Dir: cfg.StateDir}}
}

func (e *Engine) classifier() owners.Classifier { return owners.Classifier{Extra: e.cfg.ExtraPrefixes} }

func errf(code, format string, a ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// snapshot returns the live ruleset (classified) and its canonical text.
func (e *Engine) snapshot(ctx context.Context) (*rules.Ruleset, string, error) {
	return e.applySnapshot(ctx, false)
}

func (e *Engine) applySnapshot(ctx context.Context, requireSets bool) (*rules.Ruleset, string, error) {
	s, err := e.readSnapshot(ctx, false)
	if err != nil {
		return nil, "", err
	}
	if requireSets && s.IPSetError != "" {
		return nil, "", errf(CodeInternal, "%s", s.IPSetError)
	}
	text := s.SaveText
	rs, err := rules.ParseLive(text)
	if err != nil {
		return nil, "", errf(CodeInternal, "cannot parse live ruleset: %v", err)
	}
	e.classifier().Classify(rs)
	return rs, text, nil
}

// Recover must run at start-up: a leftover hook repair record is recorded as an interrupted
// repair (recoverRepair). A pending apply that survived a restart was never confirmed,
// so it is rolled back unconditionally. Then, if rulewarden's chains are missing entirely, the
// last confirmed state is restored (see restoreIfMissing).
func (e *Engine) Recover(ctx context.Context) error {
	p, err := e.journal.Read()
	if err != nil {
		return err
	}
	e.loadOutcomes()
	e.recoverRepair()
	if p == nil {
		e.restoreIfMissing(ctx)
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pending = p
	e.cfg.Log.Warn("pending apply found at start-up; rolling back", "apply_id", p.ApplyID, "actor", p.Actor)
	if p.AfterText == "" {
		// Crashed between journal write and (or during) the apply. The kernel commit is atomic,
		// so either nothing changed or P1 is fully live. Using the live state as B makes the
		// merge restore S0 for the touched chains in both cases.
		if _, live, err := e.snapshot(ctx); err == nil {
			p.AfterText = live
		}
	}
	e.rollbackLocked(ctx, "executor-restart")
	if e.pending == nil {
		e.restoreIfMissing(ctx)
	}
	return nil
}

// Status reports executor state.
func (e *Engine) Status(ctx context.Context) *Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := &Status{
		Version:        e.cfg.Version,
		Backend:        string(e.cfg.Backend),
		ReadOnly:       e.cfg.ReadOnly != "",
		ReadOnlyReason: e.cfg.ReadOnly,
		ForeignEdits:   e.cfg.ForeignEdits,
		MinTimer:       int(e.cfg.MinTimer / time.Second),
		MaxTimer:       int(e.cfg.MaxTimer / time.Second),
		ExtraPrefixes:  e.cfg.ExtraPrefixes,
		Recent:         append([]Outcome(nil), e.recent...),
	}
	if v, err := e.run.Version(ctx); err == nil {
		st.IptablesVersion = v
	}
	e.persistStatus(st)
	if e.pending != nil {
		st.Pending = &PendingInfo{RollbackOnly: e.pending.rollbackOnly, ApplyID: e.pending.ApplyID, Actor: e.pending.Actor, Started: e.pending.Started, Deadline: e.pending.Deadline}
	}
	return st
}

// Caller holds mu or is running startup recovery.
func (e *Engine) readSnapshot(ctx context.Context, counters bool) (*Snapshot, error) {
	text, err := e.run.Save(ctx, counters)
	if err != nil {
		return nil, errf(CodeInternal, "iptables-save failed: %v", err)
	}
	s := &Snapshot{Taken: e.cfg.Now().UTC(), SaveText: text}
	if err := e.withSets(ctx, s); err != nil {
		return nil, errf(CodeInternal, "cannot read managed IP sets: %v", err)
	}
	return s, nil
}

// Snapshot returns the live ruleset text plus native nft tables (read-only).
func (e *Engine) Snapshot(ctx context.Context, counters bool) (*Snapshot, error) {
	e.mu.Lock()
	s, err := e.readSnapshot(ctx, counters)
	e.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if s.IPSetError == "" {
		s.IPSetError = e.setRequirements()
	}
	if e.cfg.Backend == BackendNFT {
		if out, err := e.run.NftListTables(ctx); err == nil {
			s.NativeTables = owners.ParseNftTables(out)
			s.NativeText = map[string]string{}
			s.NativeStateless = map[string]string{}
			for _, t := range s.NativeTables {
				if body, err := e.run.NftListTable(ctx, t.Family, t.Name); err == nil {
					s.NativeText[t.Family+" "+t.Name] = body
				}
				if body, err := e.run.NftListTableStateless(ctx, t.Family, t.Name); err == nil {
					s.NativeStateless[t.Family+" "+t.Name] = body
				}
			}
		}
	}
	return s, nil
}

// Apply validates and atomically applies a change set, then arms the rollback timer.
func (e *Engine) Apply(ctx context.Context, applyID, actor string, cs rules.ChangeSet, timer time.Duration) (*ApplyResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.cfg.ReadOnly != "" {
		return nil, errf(CodeReadOnly, "executor is read-only: %s", e.cfg.ReadOnly)
	}
	if e.pending != nil {
		return nil, errf(CodePending, "apply %s by %s is awaiting confirmation", e.pending.ApplyID, e.pending.Actor)
	}
	if timer < e.cfg.MinTimer || timer > e.cfg.MaxTimer {
		return nil, errf(CodeBadRequest, "rollback timer must be between %s and %s", e.cfg.MinTimer, e.cfg.MaxTimer)
	}
	if applyID == "" {
		applyID = newID()
	}
	if !validID(applyID) {
		return nil, errf(CodeBadRequest, "invalid apply_id")
	}
	if cs.Family != "" && cs.Family != rules.FamilyIPv4 {
		return nil, errf(CodeBadRequest, "unsupported family %q", cs.Family)
	}
	if cs.Count() == 0 {
		return nil, errf(CodeBadRequest, "change set is empty")
	}

	// 1-2. Snapshot S0 (taken immediately before apply: this is also the freshness check base).
	base, baseText, err := e.applySnapshot(ctx, len(cs.IPSets) > 0)
	if err != nil {
		return nil, err
	}

	// 3-4. Freshness check + full validation (ApplyChangeSet reports base-hash conflicts).
	desired, issues := rules.ApplyChangeSet(base, cs)
	if len(issues) > 0 {
		code := CodeValidation
		var details []string
		for _, is := range issues {
			if strings.HasPrefix(is.Path, "conflict:") {
				code = CodeConflict
			}
			details = append(details, is.Path+": "+is.Msg)
		}
		msg := "change set is invalid"
		if code == CodeConflict {
			msg = "chains or IP sets changed since the draft was based; rebase the draft"
		}
		return nil, &Error{Code: code, Message: msg, Details: details}
	}
	e.classifier().Classify(desired)
	if err := CheckIPSetApply(base, cs); err != nil {
		return nil, errf(CodeValidation, "%v", err)
	}
	if len(desired.IPSets) > 0 {
		if missing := e.setRequirements(); missing != "" {
			return nil, errf(CodeValidation, "%s", missing)
		}
		if _, err := rules.Parse(rules.Render(desired)); err != nil {
			return nil, errf(CodeValidation, "snapshot too large: %v", err)
		}
	}

	// Protection policy: the executor re-derives owners from its own snapshot.
	if req := RequiredAcks(base, desired, cs); len(req) > 0 {
		if !e.cfg.ForeignEdits {
			return nil, &Error{Code: CodeForbiddenOwner, Message: "editing tool-owned chains is disabled on this host (RULEWARDEN_FOREIGN_EDITS=deny)", Details: req}
		}
		if miss := missingAcks(req, cs.OwnerAcks); len(miss) > 0 {
			return nil, &Error{Code: CodeForbiddenOwner, Message: "change touches tool-owned rules without acknowledgement", Details: miss}
		}
	}

	// 5. Render apply and rollback payloads and syntax-check both before touching anything.
	p1, p2, err := rules.BuildRestore(base, cs)
	if err != nil {
		return nil, errf(CodeValidation, "cannot render payload: %v", err)
	}
	r0, err := rules.BuildRollback(base, cs)
	if err != nil {
		return nil, errf(CodeValidation, "cannot render rollback: %v", err)
	}
	r0b, err := rules.BuildRollbackPhase2(base, cs)
	if err != nil {
		return nil, errf(CodeValidation, "cannot render rollback: %v", err)
	}
	if len(cs.IPSets) == 0 {
		if err := e.restoreRules(ctx, p1, true); err != nil {
			return nil, &Error{Code: CodeValidation, Message: "iptables-restore --test rejected the change", Details: []string{err.Error()}}
		}
	}
	if err := e.restoreRules(ctx, r0, true); err != nil {
		return nil, &Error{Code: CodeInternal, Message: "the rollback payload failed --test; refusing to apply", Details: []string{err.Error()}}
	}

	// 6. Journal first.
	now := e.cfg.Now().UTC()
	p := &Pending{
		ApplyID: applyID, Actor: actor, Started: now, Deadline: now.Add(timer),
		ChangeSet: cs, BaseText: baseText, Phase1: p1, Phase2: p2, Rollback: r0, Rollback2: r0b,
	}
	setPayload := planSets(p, desired.IPSets)
	if err := e.journal.Write(p); err != nil {
		return nil, errf(CodeInternal, "cannot write journal: %v", err)
	}
	e.pending = p

	// 7. New sets must exist before iptables-restore --test can resolve them.
	if setPayload != "" {
		if err := e.run.RestoreSets(ctx, setPayload); err != nil {
			return nil, e.abortSets(ctx, p, errf(CodeKernelRejected, "ipset rejected the change: %v", err))
		}
	}
	if len(cs.IPSets) > 0 {
		if err := e.restoreRules(ctx, p1, true); err != nil {
			return nil, e.abortSets(ctx, p, errf(CodeValidation, "iptables-restore --test rejected the change: %v", err))
		}
	}
	if err := e.restoreRules(ctx, p1, false); err != nil {
		if len(cs.IPSets) > 0 {
			return nil, e.abortSets(ctx, p, errf(CodeKernelRejected, "iptables-restore rejected the change: %v", err))
		}
		e.pending = nil
		if jerr := e.journal.Delete(); jerr != nil {
			e.cfg.Log.Error("cannot delete journal after failed apply", "err", jerr)
		}
		e.record(Outcome{ApplyID: applyID, Actor: actor, Result: "failed", Reason: "kernel rejected the change", At: now})
		return nil, &Error{Code: CodeKernelRejected, Message: "the kernel rejected the change; nothing was modified", Details: []string{err.Error()}}
	}

	// 8. Read back and verify the touched chains.
	after, afterText, err := e.applySnapshot(ctx, len(cs.IPSets) > 0)
	if err == nil {
		err = verifyTouched(desired, after, cs)
	}
	if err != nil {
		p.AfterText = afterText
		e.cfg.Log.Error("post-apply verification failed; rolling back", "apply_id", applyID, "err", err)
		if o := e.rollbackLocked(context.WithoutCancel(ctx), "verify-failed"); o.Result == "failed" {
			return nil, errf(CodeVerifyFailed, "post-apply verification and rollback failed: %s", o.Reason)
		}
		return nil, &Error{Code: CodeVerifyFailed, Message: "live state did not match the change after apply; rolled back", Details: []string{err.Error()}}
	}
	if len(cs.IPSets) > 0 {
		// The old sets stay available for rollback until confirm. The version
		// snapshot only includes the sets that will survive confirmation.
		after.IPSets = desired.IPSets
		afterText = rules.Render(after)
	}
	p.AfterText = afterText
	if err := e.journal.Write(p); err != nil {
		e.cfg.Log.Error("cannot update journal after apply", "err", err)
	}

	// 9. Arm the timer.
	e.armTimer(p)
	e.cfg.Log.Info("applied; awaiting confirmation", "apply_id", applyID, "actor", actor, "deadline", p.Deadline)
	return &ApplyResult{ApplyID: applyID, Deadline: p.Deadline, ObservedText: afterText}, nil
}

func (e *Engine) armTimer(p *Pending) {
	if e.timer != nil {
		e.timer.Stop()
	}
	id := p.ApplyID
	d := p.Deadline.Sub(e.cfg.Now())
	if d < 0 {
		d = 0
	}
	e.timer = time.AfterFunc(d, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.pending != nil && e.pending.ApplyID == id {
			e.rollbackLocked(ctx, "timeout")
		}
	})
}

// verifyTouched checks each touched chain's canonical text in the live state.
func verifyTouched(desired, live *rules.Ruleset, cs rules.ChangeSet) error {
	for _, ch := range cs.IPSets {
		if ch.Desired != nil && desired.IPSets.Hash(ch.Name) != live.IPSets.Hash(ch.Name) {
			return fmt.Errorf("IP set %s differs from the requested membership", ch.Name)
		}
	}
	for _, ch := range cs.Changes {
		want := desired.Lookup(ch.Table, ch.Chain)
		got := live.Lookup(ch.Table, ch.Chain)
		if ch.Op == rules.OpDelete {
			if got != nil && len(got.Rules) > 0 {
				return fmt.Errorf("%s/%s should be empty before deletion", ch.Table, ch.Chain)
			}
			continue
		}
		if want == nil || got == nil {
			return fmt.Errorf("%s/%s missing after apply", ch.Table, ch.Chain)
		}
		if rules.ChainText(ch.Table, want) != rules.ChainText(ch.Table, got) {
			return fmt.Errorf("%s/%s differs from the requested contents", ch.Table, ch.Chain)
		}
	}
	return nil
}

// Confirm marks the pending apply as confirmed, persists last-confirmed state and runs phase 2.
func (e *Engine) Confirm(ctx context.Context, applyID, actor string) (*Outcome, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending == nil || e.pending.ApplyID != applyID {
		return nil, errf(CodeNotPending, "no pending apply with id %q", applyID)
	}
	p := e.pending
	if p.rollbackOnly {
		return nil, errf(CodeValidation, "rollback is incomplete. Retry rollback before applying further changes")
	}
	if e.timer != nil {
		e.timer.Stop()
	}
	if p.Phase2 != "" {
		if err := e.run.Restore(ctx, p.Phase2, false); err != nil {
			// Only leaves an empty, unreferenced chain behind; behaviour is unchanged.
			e.cfg.Log.Warn("phase 2 chain deletion failed", "apply_id", applyID, "err", err)
		}
	}
	o := Outcome{ApplyID: applyID, Actor: actor, Result: "confirmed", At: e.cfg.Now().UTC()}
	if live, text, err := e.applySnapshot(ctx, len(p.ChangeSet.IPSets) > 0); err == nil {
		// Deletions wait until the journal is cleared. Exclude those sets
		// from the confirmed snapshot while rollback is still possible.
		for _, ch := range p.ChangeSet.IPSets {
			if ch.Desired == nil {
				delete(live.IPSets, ch.Name)
			}
		}
		if len(p.ChangeSet.IPSets) > 0 {
			text = rules.Render(live)
		}
		// Only confirmed state is ever persisted (ADR-0004).
		var notes []string
		o.Persisted, notes, err = e.writeConfirmedLocked(live, text)
		o.Notes = append(o.Notes, notes...)
		if err != nil {
			e.cfg.Log.Error("confirmed, but not persisted", "apply_id", applyID, "err", err)
			o.Notes = append(o.Notes, err.Error())
		}
	} else {
		o.Notes = append(o.Notes, "not persisted: "+err.Error())
	}
	if err := e.journal.Delete(); err != nil {
		e.cfg.Log.Error("cannot delete journal", "err", err)
		o.Notes = append(o.Notes, "could not clear pending journal: "+err.Error())
	} else if err := e.finishSets(context.WithoutCancel(ctx), p, true); err != nil {
		e.cfg.Log.Warn("IP set cleanup failed", "err", err)
		o.Notes = append(o.Notes, err.Error())
	}
	e.pending = nil
	e.record(o)
	e.cfg.Log.Info("apply confirmed", "apply_id", applyID, "actor", actor)
	return &o, nil
}

// Rollback rolls the pending apply back now.
func (e *Engine) Rollback(ctx context.Context, applyID, actor, reason string) (*Outcome, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending == nil || e.pending.ApplyID != applyID {
		return nil, errf(CodeNotPending, "no pending apply with id %q", applyID)
	}
	if reason == "" {
		reason = "manual"
	}
	o := e.rollbackLocked(ctx, reason+" by "+actor)
	return &o, nil
}

// Shutdown rolls back any pending apply (SIGTERM path).
func (e *Engine) Shutdown(ctx context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending != nil {
		e.rollbackLocked(ctx, "executor-shutdown")
	}
}

// rollbackLocked restores the touched chains: a three-way merge keeps concurrent changes made
// by other tools since our apply; on failure it falls back to the pre-validated plain
// rollback, then to the minimal safe state. Caller holds mu.
func (e *Engine) rollbackLocked(ctx context.Context, reason string) Outcome {
	p := e.pending
	if e.timer != nil {
		e.timer.Stop()
	}
	o := Outcome{ApplyID: p.ApplyID, Actor: p.Actor, Result: "rolled_back", Reason: reason}

	payload, phase2, conflicts, err := e.mergedRollback(ctx, p)
	o.Conflicts = conflicts
	applied := false
	if err == nil {
		if err = e.restoreRules(ctx, payload, true); err == nil {
			err = e.restoreRules(ctx, payload, false)
			if err != nil { // one retry
				err = e.run.Restore(ctx, payload, false)
			}
		}
		applied = err == nil
		if applied && phase2 != "" {
			if perr := e.run.Restore(ctx, phase2, false); perr != nil {
				e.cfg.Log.Warn("rollback phase 2 failed", "err", perr)
			}
		}
	}
	if !applied {
		e.cfg.Log.Error("merged rollback failed; using plain rollback", "apply_id", p.ApplyID, "err", err)
		o.Fallback = "plain"
		if err = e.restoreRules(ctx, p.Rollback, false); err == nil {
			applied = true
			if p.Rollback2 != "" {
				if perr := e.run.Restore(ctx, p.Rollback2, false); perr != nil {
					e.cfg.Log.Warn("rollback phase 2 failed; an empty created chain remains", "err", perr)
				}
			}
		}
	}
	if !applied {
		e.cfg.Log.Error("CRITICAL: plain rollback failed; applying minimal safe state", "apply_id", p.ApplyID, "err", err)
		o.Fallback = "minimal-safe"
		if ms, merr := e.minimalSafe(ctx, p); merr == nil {
			if err := e.run.Restore(ctx, ms, false); err != nil {
				o.Result = "failed"
				o.Reason += "; CRITICAL: rollback and minimal safe state both failed: " + err.Error()
			}
		} else {
			o.Result = "failed"
			o.Reason += "; CRITICAL: " + merr.Error()
		}
	}
	if err := e.finishSets(context.WithoutCancel(ctx), p, false); err != nil {
		o.Result = "failed"
		o.Reason += "; CRITICAL: ipset rollback failed: " + err.Error()
		p.rollbackOnly = true
		e.cfg.Log.Error("keeping journal for IP set rollback retry", "err", err)
		o.At = e.cfg.Now().UTC()
		e.record(o)
		return o
	}
	if err := e.journal.Delete(); err != nil {
		e.cfg.Log.Error("cannot delete journal", "err", err)
	}
	e.pending = nil
	o.At = e.cfg.Now().UTC()
	e.record(o)
	e.cfg.Log.Warn("apply rolled back", "apply_id", o.ApplyID, "reason", reason, "fallback", o.Fallback, "conflicts", len(conflicts))
	return o
}

// mergedRollback builds the rollback change set against the live state: each touched chain
// is restored to S0, with other tools' changes since B replayed on top (diff.MergeRollback).
func (e *Engine) mergedRollback(ctx context.Context, p *Pending) (string, string, []string, error) {
	s0, err := rules.ParseLive(p.BaseText)
	if err != nil {
		return "", "", nil, err
	}
	live, _, serr := e.snapshot(ctx)
	if serr != nil {
		return "", "", nil, serr
	}
	b := live
	if p.AfterText != "" {
		if b, err = rules.ParseLive(p.AfterText); err != nil {
			return "", "", nil, err
		}
	}
	var conflicts []string
	rb := rules.ChangeSet{Family: rules.FamilyIPv4}
	for _, ch := range p.ChangeSet.Changes {
		orig := s0.Lookup(ch.Table, ch.Chain)
		cur := live.Lookup(ch.Table, ch.Chain)
		switch {
		case orig == nil && cur == nil:
			continue
		case orig == nil: // created by our apply: delete it
			rb.Changes = append(rb.Changes, rules.ChainChange{Table: ch.Table, Chain: ch.Chain, Op: rules.OpDelete, BaseHash: rules.ChainHash(ch.Table, cur)})
			continue
		case cur == nil: // deleted by our apply: recreate as in S0
			rb.Changes = append(rb.Changes, rules.ChainChange{Table: ch.Table, Chain: ch.Chain, Op: rules.OpCreate, Desired: orig.Clone()})
			continue
		}
		merged, cf := diff.MergeRollback(texts(orig), texts(b.Lookup(ch.Table, ch.Chain)), texts(cur))
		for _, c := range cf {
			conflicts = append(conflicts, ch.Table+"/"+ch.Chain+": "+c.Kind+": "+c.Text)
		}
		want := orig.Clone()
		want.Rules = nil
		for _, t := range merged {
			r, perr := parseRuleText(ch.Table, t)
			if perr != nil {
				return "", "", conflicts, perr
			}
			want.Rules = append(want.Rules, r)
		}
		rb.Changes = append(rb.Changes, rules.ChainChange{Table: ch.Table, Chain: ch.Chain, Op: rules.OpReplace, BaseHash: rules.ChainHash(ch.Table, cur), Desired: want})
	}
	if len(rb.Changes) == 0 {
		if len(p.ChangeSet.IPSets) > 0 {
			return "", "", conflicts, nil
		}
		return "", "", conflicts, errors.New("nothing to roll back")
	}
	p1, p2, err := rules.BuildRestore(live, rb)
	return p1, p2, conflicts, err
}

// minimalSafe removes every rulewarden hook and restores S0 policies of touched built-ins:
// it disables rulewarden's rules rather than leaving a half-known state.
func (e *Engine) minimalSafe(ctx context.Context, p *Pending) (string, error) {
	s0, err := rules.ParseLive(p.BaseText)
	if err != nil {
		return "", err
	}
	live, _, err := e.snapshot(ctx)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, t := range live.Tables {
		var lines []string
		for _, c := range t.Chains {
			for _, r := range c.Rules {
				if r.Target != nil && strings.HasPrefix(r.Target.Name, rules.ManagedPrefix) && !strings.HasPrefix(c.Name, rules.ManagedPrefix) {
					lines = append(lines, "-D "+c.Name+" "+rules.RenderRule(r))
				}
			}
			if c.Builtin {
				if oc := s0.Lookup(t.Name, c.Name); oc != nil && oc.Policy != c.Policy && touched(p.ChangeSet, t.Name, c.Name) {
					lines = append([]string{":" + c.Name + " " + oc.Policy + " [0:0]"}, lines...)
				}
			}
		}
		if len(lines) > 0 {
			b.WriteString("*" + t.Name + "\n" + strings.Join(lines, "\n") + "\nCOMMIT\n")
		}
	}
	if b.Len() == 0 {
		return "", errors.New("no hooks or policies to restore")
	}
	return b.String(), nil
}

func touched(cs rules.ChangeSet, table, chain string) bool {
	for _, c := range cs.Changes {
		if c.Table == table && c.Chain == chain {
			return true
		}
	}
	return false
}

func texts(c *rules.Chain) []string {
	if c == nil {
		return nil
	}
	out := make([]string, len(c.Rules))
	for i, r := range c.Rules {
		out[i] = rules.RenderRule(r)
	}
	return out
}

// parseRuleText parses one canonical rule spec (as produced by RenderRule) back into a Rule.
func parseRuleText(_ string, spec string) (*rules.Rule, error) { return rules.ParseRule(spec) }

func (e *Engine) record(o Outcome) {
	e.recent = append([]Outcome{o}, e.recent...)
	if len(e.recent) > 50 {
		e.recent = e.recent[:50]
	}
	e.saveOutcomes()
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func validID(s string) bool {
	if len(s) < 8 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
