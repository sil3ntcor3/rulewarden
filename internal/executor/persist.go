package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/persist"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// Persistence modes (RULEWARDEN_PERSIST).
const (
	PersistNetfilter = "netfilter-persistent"
	PersistNone      = "none"
)

// Default paths inside the executor container (docker-compose.yml bind mounts).
const (
	DefaultPersistFile   = "/host/etc/iptables/rules.v4"
	DefaultPersistPlugin = "/host/usr/share/netfilter-persistent/plugins.d/15-ip4tables"
)

func (e *Engine) lastConfirmedPath() string {
	return filepath.Join(e.cfg.StateDir, "last-confirmed.rules")
}

// persistDetected reports whether the boot file is written: the mode is
// netfilter-persistent and the package's iptables plugin is installed on the host.
func (e *Engine) persistDetected() bool {
	if e.cfg.PersistMode != PersistNetfilter {
		return false
	}
	_, err := os.Stat(e.cfg.PersistPlugin)
	return err == nil
}

// persistStatus fills the persistence fields of st.
func (e *Engine) persistStatus(st *Status) {
	st.PersistMode = e.cfg.PersistMode
	st.PersistDetected = e.persistDetected()
	if _, err := os.Stat(e.lastConfirmedPath()); err == nil {
		st.HasConfirmed = true
	}
	if !st.PersistDetected {
		return
	}
	b, err := os.ReadFile(e.cfg.PersistFile)
	switch {
	case errors.Is(err, os.ErrNotExist):
		st.PersistFile = string(persist.FileMissing)
	case err != nil:
		st.PersistFile = "unreadable"
	default:
		state, at := persist.Check(string(b))
		st.PersistFile = string(state)
		if !at.IsZero() {
			st.PersistConfirmed = &at
		}
	}
}

// writeConfirmedLocked records live as the last confirmed state and, when netfilter-persistent
// is in use, writes its persistable part to the boot file. Caller holds mu.
func (e *Engine) writeConfirmedLocked(live *rules.Ruleset, liveText string) (bool, []string, error) {
	if err := writeFileAtomic(e.lastConfirmedPath(), []byte(liveText), 0o600); err != nil {
		return false, nil, fmt.Errorf("cannot write last-confirmed.rules: %w", err)
	}
	return e.writeBootFile(live, e.cfg.Now())
}

func (e *Engine) writeBootFile(confirmed *rules.Ruleset, at time.Time) (bool, []string, error) {
	if !e.persistDetected() {
		return false, nil, nil
	}
	if len(confirmed.IPSets) > 0 && !e.setBootReady() {
		return false, nil, errors.New(needSetLoader)
	}
	text, notes := persist.File(confirmed, at)
	for _, n := range notes {
		e.cfg.Log.Warn("boot file: "+n, "file", e.cfg.PersistFile)
	}
	if err := os.MkdirAll(filepath.Dir(e.cfg.PersistFile), 0o755); err != nil { //nolint:gosec // /etc/iptables is world-readable on Debian
		return false, notes, fmt.Errorf("cannot create %s: %w", filepath.Dir(e.cfg.PersistFile), err)
	}
	if err := writeFileAtomic(e.cfg.PersistFile, []byte(text), 0o640); err != nil {
		return false, notes, fmt.Errorf("cannot write the boot file: %w", err)
	}
	return true, notes, nil
}

// Persist records the current live state as confirmed (drift adopt). expectHash is the
// persist.StateHash of the state the user reviewed; if the live state differs, nothing is
// written and a conflict is returned.
func (e *Engine) Persist(ctx context.Context, actor, expectHash string) (*Outcome, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg.ReadOnly != "" {
		return nil, errf(CodeReadOnly, "executor is read-only: %s", e.cfg.ReadOnly)
	}
	if e.pending != nil {
		return nil, errf(CodePending, "apply %s by %s is awaiting confirmation", e.pending.ApplyID, e.pending.Actor)
	}
	live, text, err := e.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if len(live.IPSets) > 0 {
		if missing := e.setRequirements(); missing != "" {
			return nil, errf(CodeValidation, "%s", missing)
		}
	}
	if expectHash == "" || persist.StateHash(live) != expectHash {
		return nil, errf(CodeConflict, "the live ruleset changed since it was reviewed")
	}
	o := Outcome{ApplyID: newID(), Actor: actor, Result: "persisted", At: e.cfg.Now().UTC()}
	o.Persisted, o.Notes, err = e.writeConfirmedLocked(live, text)
	if err != nil {
		return nil, errf(CodeInternal, "%v", err)
	}
	e.cfg.Log.Info("live state recorded as confirmed", "actor", actor, "boot_file", o.Persisted)
	return &o, nil
}

// RewriteBootFile writes the boot file again from the last confirmed state, for example
// after someone ran "netfilter-persistent save".
func (e *Engine) RewriteBootFile(_ context.Context, actor string) (*Outcome, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.persistDetected() {
		return nil, errf(CodeBadRequest, "netfilter-persistent is not in use on this host")
	}
	confirmed, at, err := e.readLastConfirmed()
	if err != nil {
		return nil, errf(CodeInternal, "%v", err)
	}
	if confirmed == nil {
		return nil, errf(CodeBadRequest, "nothing has been confirmed yet")
	}
	o := Outcome{ApplyID: newID(), Actor: actor, Result: "boot-file-rewritten", At: e.cfg.Now().UTC()}
	o.Persisted, o.Notes, err = e.writeBootFile(confirmed, at)
	if err != nil {
		return nil, errf(CodeInternal, "%v", err)
	}
	e.cfg.Log.Info("boot file rewritten", "actor", actor)
	return &o, nil
}

// readLastConfirmed returns the classified last confirmed state and when it was written, or
// nil if there is none.
func (e *Engine) readLastConfirmed() (*rules.Ruleset, time.Time, error) {
	path := e.lastConfirmedPath()
	b, err := os.ReadFile(path) //nolint:gosec // the executor's own state file
	if errors.Is(err, os.ErrNotExist) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	rs, err := rules.ParseLive(string(b))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("last-confirmed.rules: %w", err)
	}
	e.classifier().Classify(rs)
	return rs, fi.ModTime(), nil
}

// restoreIfMissing runs at start-up, after any pending apply was rolled back. If the last
// confirmed state has rulewarden chains and none of them exists live (a reboot without
// netfilter-persistent, an "iptables -F -X", a "netfilter-persistent reload"), it restores
// the confirmed state's rulewarden-owned and unowned rules atomically, with no timer because
// the state was confirmed before. Any other difference is left for drift detection, so hand
// edits made while rulewarden was stopped are shown rather than silently undone. Tool-owned
// rules are never touched.
func (e *Engine) restoreIfMissing(ctx context.Context) {
	if e.cfg.ReadOnly != "" {
		return
	}
	target, _, err := e.readLastConfirmed()
	if err != nil {
		e.cfg.Log.Error("start-up restore: cannot read the last confirmed state", "err", err)
		return
	}
	if target == nil || (!persist.HasManaged(target) && len(target.IPSets) == 0) {
		return
	}
	live, _, err := e.snapshot(ctx)
	if err != nil {
		e.cfg.Log.Error("start-up restore: cannot read the live ruleset", "err", err)
		return
	}
	if persist.HasManaged(live) || (!persist.HasManaged(target) && len(live.IPSets) > 0) {
		return
	}
	// A partial inventory is drift, never permission to replace live sets.
	if len(live.IPSets) > 0 && len(live.IPSets.ChangesTo(target.IPSets)) != 0 {
		return
	}
	cs := persist.RestoreChangeSet(live, target)
	o := Outcome{ApplyID: newID(), Actor: "executor", Result: "restored", At: e.cfg.Now().UTC(),
		Reason: "rulewarden's chains were missing at start-up"}
	if err := e.applyNoTimer(ctx, live, cs); err != nil {
		e.cfg.Log.Error("start-up restore failed; the host runs without rulewarden's rules", "err", err)
		o.Result, o.Reason = "failed", "start-up restore: "+err.Error()
	} else {
		e.cfg.Log.Warn("rulewarden's chains were missing; restored the last confirmed state", "chains", len(cs.Changes))
	}
	e.record(o)
}

// applyNoTimer applies a change set that restores confirmed state: validated, syntax-checked,
// atomic and verified like an apply, but with no rollback timer. It refuses anything that
// would need an owner acknowledgement. Caller holds mu (or runs before serving).
func (e *Engine) applyNoTimer(ctx context.Context, base *rules.Ruleset, cs rules.ChangeSet) error {
	if cs.Count() == 0 {
		return nil
	}
	desired, issues := rules.ApplyChangeSet(base, cs)
	if len(issues) > 0 {
		return fmt.Errorf("invalid restore: %v", issues)
	}
	e.classifier().Classify(desired)
	if req := RequiredAcks(base, desired, cs); len(req) > 0 {
		return fmt.Errorf("restore would change tool-owned rules: %v", req)
	}
	p1, p2, err := rules.BuildRestore(base, cs)
	if err != nil {
		return err
	}
	if len(cs.IPSets) > 0 {
		for _, ch := range cs.IPSets {
			if ch.BaseHash != "" || ch.Desired == nil {
				return errors.New("startup can only create missing sets")
			}
		}
		p := &Pending{ChangeSet: cs, BaseText: rules.Render(base)}
		if err := e.run.RestoreSets(ctx, planSets(p, desired.IPSets)); err != nil {
			return errors.Join(err, e.finishSets(ctx, p, false))
		}
	}
	if err := e.restoreRules(ctx, p1, true); err != nil {
		return fmt.Errorf("iptables-restore --test: %w", err)
	}
	if err := e.restoreRules(ctx, p1, false); err != nil {
		return fmt.Errorf("iptables-restore: %w", err)
	}
	if p2 != "" {
		if err := e.run.Restore(ctx, p2, false); err != nil {
			e.cfg.Log.Warn("start-up restore: phase 2 failed", "err", err)
		}
	}
	after, _, err := e.snapshot(ctx)
	if err != nil {
		return err
	}
	return verifyTouched(desired, after, cs)
}
