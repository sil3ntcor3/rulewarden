package store

import "errors"

// Sentinel errors returned by repository methods. Compare with errors.Is.
var (
	// ErrNotFound means the requested row does not exist.
	ErrNotFound = errors.New("store: not found")
	// ErrUsernameTaken means another user already has that username (case-insensitive).
	ErrUsernameTaken = errors.New("store: username already taken")
	// ErrLastAdmin means the change would leave no active (enabled) admin.
	ErrLastAdmin = errors.New("store: cannot remove the last active admin")
	// ErrUserHasVersions means the user authored versions and can only be disabled.
	ErrUserHasVersions = errors.New("store: user authored versions and cannot be deleted")
	// ErrSchemaTooNew means the database was migrated by a newer rulewarden release.
	ErrSchemaTooNew = errors.New("store: database schema is newer than this binary supports")
	// ErrConflict means the row is not in a state that allows the requested transition.
	ErrConflict = errors.New("store: conflicting state")
	// ErrBuiltinTemplate means built-in templates cannot be changed or deleted.
	ErrBuiltinTemplate = errors.New("store: built-in templates are read-only")
	// ErrNameTaken means another template already has that name.
	ErrNameTaken = errors.New("store: name already taken")
	// ErrInvalid means an argument failed validation (unknown role, kind, status, bad JSON...).
	ErrInvalid = errors.New("store: invalid argument")
	// ErrSetupUnavailable means first-run setup is not possible: users already exist or no
	// valid setup token matched.
	ErrSetupUnavailable = errors.New("store: setup unavailable")
)
