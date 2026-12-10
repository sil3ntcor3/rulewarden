package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/persist"
)

// persistNotice is the layout banner about the boot file (ADR-0004).
type persistNotice struct {
	Error   bool   // high severity: the next boot would restore something else
	Text    string // what is wrong
	Rewrite bool   // an admin can fix it by rewriting the boot file
}

// persistNoticeFor returns the banner for an executor status, or nil when all is well.
func persistNoticeFor(st *executor.Status) *persistNotice {
	if st == nil || st.PersistMode != executor.PersistNetfilter {
		return nil
	}
	if !st.PersistDetected {
		if !st.HasConfirmed {
			return nil
		}
		return &persistNotice{Text: "Confirmed changes will not survive a reboot: netfilter-persistent is not installed on this host."}
	}
	switch st.PersistFile {
	case string(persist.FileForeign), string(persist.FileModified):
		return &persistNotice{Error: true, Rewrite: st.HasConfirmed,
			Text: "The boot file /etc/iptables/rules.v4 was changed outside rulewarden (for example by \"netfilter-persistent save\"). The next boot would load it, including other tools' runtime rules."}
	case string(persist.FileMissing):
		if st.HasConfirmed {
			return &persistNotice{Rewrite: true, Text: "The boot file /etc/iptables/rules.v4 is missing: confirmed changes will not survive a reboot."}
		}
	case "unreadable":
		return &persistNotice{Error: true, Text: "The executor can't read the boot file /etc/iptables/rules.v4. Check its permissions."}
	}
	return nil
}

// persistRewrite writes the boot file again from the last confirmed state (admin).
func (s *Server) persistRewrite(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	o, err := s.Exec.RewriteBootFile(r.Context(), sc.User.Username)
	if err != nil {
		redirectFlash(w, r, "/admin/settings#persistence", "The boot file was not rewritten: "+errMessage(err)+".")
		return
	}
	s.audit(r, audit.PersistRewritten, "/etc/iptables/rules.v4", map[string]any{"notes": o.Notes})
	redirectFlash(w, r, "/admin/settings#persistence", "The boot file now holds the last confirmed state again.")
}

const settingRestoresSeen = "persist.restores_seen"

// auditRestores records the executor's start-up restores (and failed attempts) in the audit
// log, once each, and the hook repairs it found interrupted at start-up (auditInterrupted).
// The caller holds s.reconcile.
func (s *Server) auditRestores(ctx context.Context, st *executor.Status) {
	var seen time.Time
	_ = s.Store.GetSetting(ctx, settingRestoresSeen, &seen)
	newest := seen
	for i := len(st.Recent) - 1; i >= 0; i-- { // oldest first
		o := st.Recent[i]
		if !o.At.After(seen) {
			continue
		}
		switch {
		case o.Actor != "executor":
			if o.Result != "failed" || !strings.HasPrefix(o.Reason, executor.RepairInterrupted) {
				continue
			}
			s.auditInterrupted(ctx, o)
		case o.Result == "restored":
			s.auditRestore(ctx, audit.PersistRestored, o)
		case o.Result == "failed":
			s.auditRestore(ctx, audit.PersistRestoreFail, o)
		default:
			continue
		}
		if o.At.After(newest) {
			newest = o.At
		}
	}
	if newest.After(seen) {
		if err := s.Store.SetSetting(ctx, settingRestoresSeen, newest, 0); err != nil {
			s.Log.Warn("persist: remember audited restores", "err", err)
		}
	}
}

func (s *Server) auditRestore(ctx context.Context, typ audit.Type, o executor.Outcome) {
	s.auditEvent(ctx, audit.Event{ActorName: "executor", Type: typ, Target: o.ApplyID,
		Details: map[string]any{"reason": o.Reason, "at": o.At.UTC().Format(time.RFC3339)}})
}

// persistedNote tells the user whether a confirmed state was written to the boot file.
func persistedNote(o *executor.Outcome) string {
	switch {
	case o == nil:
		return ""
	case o.Persisted && len(o.Notes) > 0:
		return " Saved for reboot, with " + strconv.Itoa(len(o.Notes)) + " rule(s) left out of the boot file (see the executor log)."
	case o.Persisted:
		return " Saved for reboot."
	case len(o.Notes) > 0:
		return " Not saved for reboot: " + o.Notes[len(o.Notes)-1] + "."
	}
	return ""
}
