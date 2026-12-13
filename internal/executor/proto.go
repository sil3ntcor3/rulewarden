// Package executor is rulewarden's privileged component (ADR-0002, ADR-0003). It owns the
// only path to the kernel's netfilter state: it re-validates every request, enforces the
// protection policy, applies changes atomically with iptables-restore --noflush, and owns the
// journalled rollback timer.
package executor

import (
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/owners"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// ProtocolVersion is the executor socket protocol version.
const ProtocolVersion = 1

// MaxRequestBytes caps one request on the socket.
const MaxRequestBytes = 1 << 20

// Operations.
const (
	OpStatus   = "status"
	OpSnapshot = "snapshot"
	OpApply    = "apply"
	OpConfirm  = "confirm"
	OpRollback = "rollback"
	OpPersist  = "persist"           // record the live state as confirmed (drift adopt)
	OpRewrite  = "rewrite-boot-file" // write the boot file again from the last confirmed state
	// OpRepairHooks puts rulewarden's hooks back first in their parent, with no timer.
	OpRepairHooks = "repair-hooks"
	// OpExportState is read-only: the confirmed state and outcomes a backup copies.
	OpExportState = "export-state"
)

// Request is one JSON request on the executor socket.
type Request struct {
	V               int              `json:"v"`
	Op              string           `json:"op"`
	ApplyID         string           `json:"apply_id,omitempty"`
	Actor           string           `json:"actor,omitempty"`
	Reason          string           `json:"reason,omitempty"`
	ChangeSet       *rules.ChangeSet `json:"change_set,omitempty"`
	RollbackSeconds int              `json:"rollback_seconds,omitempty"`
	Counters        bool             `json:"counters,omitempty"`
	ExpectHash      string           `json:"expect_hash,omitempty"` // persist: persist.StateHash of the reviewed state
	Hooks           []string         `json:"hooks,omitempty"`       // repair-hooks: hooks.Ref strings to repair
}

// Error codes returned to the web service.
const (
	CodeBadRequest     = "bad_request"
	CodePending        = "apply_pending"
	CodeNotPending     = "not_pending"
	CodeConflict       = "conflict"
	CodeValidation     = "validation"
	CodeForbiddenOwner = "forbidden_owner"
	CodeKernelRejected = "kernel_rejected"
	CodeVerifyFailed   = "verify_failed"
	CodeReadOnly       = "read_only"
	CodeInternal       = "internal"
)

// Error is a structured error.
type Error struct {
	Code    string   `json:"code"`
	Message string   `json:"message"`
	Details []string `json:"details,omitempty"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// Response is one JSON response.
type Response struct {
	OK       bool         `json:"ok"`
	Error    *Error       `json:"error,omitempty"`
	Status   *Status      `json:"status,omitempty"`
	Snapshot *Snapshot    `json:"snapshot,omitempty"`
	Apply    *ApplyResult `json:"apply,omitempty"`
	Outcome  *Outcome     `json:"outcome,omitempty"`
	Export   *ExportState `json:"export,omitempty"`
}

// Status describes the executor.
type Status struct {
	Version          string          `json:"version"`
	Backend          string          `json:"backend"`
	IptablesVersion  string          `json:"iptables_version"`
	ReadOnly         bool            `json:"read_only"`
	ReadOnlyReason   string          `json:"read_only_reason,omitempty"`
	ForeignEdits     bool            `json:"foreign_edits"`
	PersistMode      string          `json:"persist_mode"`
	PersistDetected  bool            `json:"persist_detected"`            // netfilter-persistent's plugin is installed
	PersistFile      string          `json:"persist_file,omitempty"`      // persist.FileState, or "unreadable"
	PersistConfirmed *time.Time      `json:"persist_confirmed,omitempty"` // when the state in the boot file was confirmed
	HasConfirmed     bool            `json:"has_confirmed"`               // last-confirmed.rules exists
	Pending          *PendingInfo    `json:"pending,omitempty"`
	Recent           []Outcome       `json:"recent,omitempty"`
	MinTimer         int             `json:"min_timer_seconds"`
	MaxTimer         int             `json:"max_timer_seconds"`
	ExtraPrefixes    []owners.Prefix `json:"extra_prefixes,omitempty"`
}

// PendingInfo describes the apply awaiting confirmation.
type PendingInfo struct {
	RollbackOnly bool      `json:"rollback_only,omitempty"`
	ApplyID      string    `json:"apply_id"`
	Actor        string    `json:"actor"`
	Started      time.Time `json:"started"`
	Deadline     time.Time `json:"deadline"`
}

// Snapshot is the live state.
type Snapshot struct {
	IPSetError      string               `json:"ipset_error,omitempty"`
	ForeignSets     []string             `json:"foreign_sets,omitempty"`
	Taken           time.Time            `json:"taken"`
	SaveText        string               `json:"save_text"`
	NativeTables    []owners.NativeTable `json:"native_tables,omitempty"`
	NativeText      map[string]string    `json:"native_text,omitempty"` // "family name" -> nft list table output
	NativeStateless map[string]string    `json:"native_stateless"`      // "family name" -> nft --stateless list table output
}

// ApplyResult is returned by a successful apply.
type ApplyResult struct {
	ApplyID      string    `json:"apply_id"`
	Deadline     time.Time `json:"deadline"`
	ObservedText string    `json:"observed_text"`
}

// Outcome records how an apply ended.
type Outcome struct {
	ApplyID   string    `json:"apply_id"`
	Actor     string    `json:"actor"`
	Result    string    `json:"result"` // "confirmed", "rolled_back", "failed", "restored", "persisted", "boot-file-rewritten", "hooks-repaired"
	Reason    string    `json:"reason,omitempty"`
	At        time.Time `json:"at"`
	Conflicts []string  `json:"conflicts,omitempty"`
	Fallback  string    `json:"fallback,omitempty"`  // "", "plain", "minimal-safe"
	Persisted bool      `json:"persisted,omitempty"` // the boot file was written
	Notes     []string  `json:"notes,omitempty"`     // rules left out of the boot file, persistence errors, declined hooks
	Repairs   []Repair  `json:"repairs,omitempty"`   // repair-hooks: the hooks put back
}

// Repair describes one hook that repair-hooks put back first in its parent.
type Repair struct {
	Hook   string `json:"hook"`            // hooks.Ref string, for example "filter/INPUT→RW-INPUT"
	Parent string `json:"parent"`          // the chain the hook is now first in (its effective parent)
	Wrong  string `json:"wrong"`           // "missing", "moved below N rules", ...
	Front  string `json:"front,omitempty"` // the rule that had been first in Parent, if any
	// Verified is true when the ruleset read back after the repair passed hooks.Verify. A
	// repair the kernel took but that could not be verified is reported with false in a
	// "failed" outcome.
	Verified bool `json:"verified"`
}
