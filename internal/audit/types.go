// Package audit is rulewarden's tamper-evident audit log. Every event is hash-chained to
// its predecessor, hash = SHA-256(prev_hash || canonical_json(event_without_hash)), so
// editing or deleting a stored row is detected by Verify (threat model T4, R1).
//
// Canonical JSON: object keys sorted, no insignificant whitespace, no HTML escaping, numbers
// kept exactly as encoded, timestamps as RFC 3339 with nanoseconds in UTC. The hashed
// object has the keys actor_id, actor_ip, actor_name, details, id, session, target, ts and
// type; the genesis prev_hash is 32 zero bytes.
//
// Details must never contain secrets: values under keys that look like passwords, TOTP
// secrets, tokens or recovery codes are replaced with "[REDACTED]" before hashing and
// storage.
package audit

import (
	"slices"
	"strings"
)

// Type is an audit event type, "<category>.<action>".
type Type string

// Event types.
const (
	AuthLogin          Type = "auth.login"
	AuthLoginFailed    Type = "auth.login_failed"
	AuthLoginThrottled Type = "auth.login_throttled" // sign-ins refused before any check (per-IP limit, busy, locked), counted; one event per reason and window
	AuthLogout         Type = "auth.logout"
	AuthLocked         Type = "auth.locked"
	TwoFAEnabled       Type = "2fa.enabled"
	TwoFADisabled      Type = "2fa.disabled"
	TwoFARecoveryUsed  Type = "2fa.recovery_used"
	UserCreated        Type = "user.created"
	UserUpdated        Type = "user.updated"
	UserDeleted        Type = "user.deleted"
	UserUnlocked       Type = "user.unlocked"
	SettingsChanged    Type = "settings.changed"
	ProtectionUnlocked Type = "protection.unlocked"
	ProtectionLocked   Type = "protection.locked"
	ApplyRequested     Type = "apply.requested"
	ApplyApplied       Type = "apply.applied"
	ApplyFailed        Type = "apply.failed"
	ApplyConfirmed     Type = "apply.confirmed"
	ApplyRolledBack    Type = "apply.rolled_back"
	RevertRequested    Type = "revert.requested"
	DriftDetected      Type = "drift.detected"
	DriftAdopted       Type = "drift.adopted"
	DriftDiscarded     Type = "drift.discarded"
	DriftCleared       Type = "drift.cleared"
	DriftDismissed     Type = "drift.dismissed" // an overwrite notice was dismissed
	HookRepaired       Type = "hook.repaired"
	NftTableAdded      Type = "nft.table_added"        // a native nftables table appeared
	NftTableRemoved    Type = "nft.table_removed"      // ... or vanished
	PersistRestored    Type = "persist.restored"       // the executor restored the confirmed state at start-up
	PersistRestoreFail Type = "persist.restore_failed" // ... and failed
	PersistRewritten   Type = "persist.rewritten"      // an admin rewrote the boot file
	DraftImported      Type = "draft.imported"         // an iptables-save file was imported into a draft
	RulesetExported    Type = "ruleset.exported"       // a ruleset was downloaded
	TemplateCreated    Type = "template.created"
	TemplateUpdated    Type = "template.updated"
	TemplateDeleted    Type = "template.deleted"
	ExecutorEvent      Type = "executor.event"
	SetupCompleted     Type = "setup.completed"
	AuditExported      Type = "audit.exported" // the audit log was downloaded
)

var allTypes = []Type{
	AuthLogin, AuthLoginFailed, AuthLoginThrottled, AuthLogout, AuthLocked,
	TwoFAEnabled, TwoFADisabled, TwoFARecoveryUsed,
	UserCreated, UserUpdated, UserDeleted, UserUnlocked,
	SettingsChanged, ProtectionUnlocked, ProtectionLocked,
	ApplyRequested, ApplyApplied, ApplyFailed, ApplyConfirmed, ApplyRolledBack,
	RevertRequested, DriftDetected, DriftAdopted, DriftDiscarded, DriftCleared, DriftDismissed, HookRepaired, NftTableAdded, NftTableRemoved,
	PersistRestored, PersistRestoreFail, PersistRewritten, DraftImported, RulesetExported,
	TemplateCreated, TemplateUpdated, TemplateDeleted,
	ExecutorEvent, SetupCompleted, AuditExported,
}

// Types returns every known event type.
func Types() []Type { return slices.Clone(allTypes) }

// Valid reports whether t is a known event type.
func (t Type) Valid() bool { return slices.Contains(allTypes, t) }

// Category returns the part before the dot ("auth" for "auth.login").
func (t Type) Category() string {
	c, _, _ := strings.Cut(string(t), ".")
	return c
}

// CategoryTypes maps a UI filter category (spec §3.12: auth, 2fa, user, apply, confirm,
// rollback, revert, drift, settings, executor, protection, hook, setup, persist, draft,
// ruleset, template, audit, nft) to the type
// patterns accepted by Filter.Types. Unknown categories return nil.
func CategoryTypes(category string) []string {
	switch category {
	case "auth", "audit", "2fa", "user", "apply", "revert", "drift", "settings", "executor", "protection", "hook", "setup", "persist", "draft", "ruleset", "template", "nft":
		return []string{category + ".*"}
	case "confirm":
		return []string{string(ApplyConfirmed)}
	case "rollback":
		return []string{string(ApplyRolledBack)}
	}
	return nil
}
