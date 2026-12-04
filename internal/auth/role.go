// Package auth implements rulewarden's authentication: Argon2id password hashing with a
// concurrency limit, the password policy, TOTP two-factor authentication with replay
// protection, recovery codes, AES-256-GCM encryption of TOTP secrets, server-side sessions,
// login throttling and account lockout, step-up re-authentication, the first-run setup
// token, and the role hierarchy.
//
// See docs/threat-model.md (S1–S3, I2, I3, D2, D3, E1, E4, §4) for the threats each control
// addresses. Persistence is delegated to internal/store; auditing is the caller's job
// (internal/audit), using the information returned by these functions.
package auth

import "fmt"

// Role is a user's authorisation level. Roles are ordered viewer < operator < admin.
type Role string

// The three roles.
const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleAdmin    Role = "admin"
)

func (r Role) rank() int {
	switch r {
	case RoleViewer:
		return 1
	case RoleOperator:
		return 2
	case RoleAdmin:
		return 3
	}
	return 0
}

// Valid reports whether r is one of the defined roles.
func (r Role) Valid() bool { return r.rank() > 0 }

// AtLeast reports whether r grants at least the privileges of min. Unknown roles never
// satisfy any minimum (deny by default).
func (r Role) AtLeast(min Role) bool {
	return r.Valid() && min.Valid() && r.rank() >= min.rank()
}

// String returns the role name.
func (r Role) String() string { return string(r) }

// ParseRole converts a stored or submitted role name into a Role.
func ParseRole(s string) (Role, error) {
	r := Role(s)
	if !r.Valid() {
		return "", fmt.Errorf("auth: unknown role %q", s)
	}
	return r, nil
}
