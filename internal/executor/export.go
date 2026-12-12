package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// ExportState is what a backup needs from the executor's state directory: the last confirmed
// ruleset and the recent outcomes, with a hash to detect a change between two reads.
type ExportState struct {
	LastConfirmed string `json:"last_confirmed"` // last-confirmed.rules, "" when nothing was confirmed
	HasConfirmed  bool   `json:"has_confirmed"`
	OutcomesJSON  string `json:"outcomes_json"`            // json.Marshal of the recent outcomes; "[]" when none
	Pending       bool   `json:"pending"`                  // an apply awaits confirmation or repair.json exists
	PendingWhat   string `json:"pending_what,omitempty"`   // "apply <id> by <actor>" or "hook repair"
	StateHash     string `json:"state_hash"`               // hex sha256(LastConfirmed + "\x00" + OutcomesJSON)
	LatestOutcome string `json:"latest_outcome,omitempty"` // ApplyID of the newest outcome
}

// ExportState returns a consistent snapshot of the confirmed state. It only reads files and
// memory: it never calls the Runner and works in read-only mode.
func (e *Engine) ExportState(_ context.Context) (*ExportState, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	x := &ExportState{}
	b, err := os.ReadFile(e.lastConfirmedPath())
	switch {
	case err == nil:
		x.LastConfirmed, x.HasConfirmed = string(b), true
	case !errors.Is(err, os.ErrNotExist):
		return nil, errf(CodeInternal, "cannot read last confirmed state: %v", err)
	}

	recent := e.recent
	if recent == nil {
		recent = []Outcome{}
	}
	oj, err := json.Marshal(recent)
	if err != nil {
		return nil, errf(CodeInternal, "cannot encode outcomes: %v", err)
	}
	x.OutcomesJSON = string(oj)
	if len(recent) > 0 {
		x.LatestOutcome = recent[0].ApplyID
	}

	if e.pending != nil {
		x.Pending = true
		x.PendingWhat = fmt.Sprintf("apply %s by %s", e.pending.ApplyID, e.pending.Actor)
	} else if r, err := e.journal.ReadRepair(); err != nil || r != nil {
		// An unreadable record counts as pending too: it cannot be shown to be harmless.
		x.Pending, x.PendingWhat = true, "hook repair"
	}

	h := sha256.Sum256([]byte(x.LastConfirmed + "\x00" + x.OutcomesJSON))
	x.StateHash = hex.EncodeToString(h[:])
	return x, nil
}
