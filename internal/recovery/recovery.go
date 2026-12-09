// Package recovery implements `rulewarden recover`: the way back in for an admin who is
// locked out of the UI. It runs on the host (docker compose exec web rulewarden recover ...),
// opens the same database as the web service, never prompts, and never creates users or
// changes roles: it restores access, it does not grant it.
package recovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/auth"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// Deps are the services recover works with.
type Deps struct {
	Store *store.Store
	Auth  *auth.Service
	Audit *audit.Log
}

const usage = `Usage: rulewarden recover <command>

Commands:
  unlock <user>          lift a temporary lockout
  reset-2fa <user>       remove the user's two-factor authentication and end their sessions
  reset-password <user>  set a temporary password (printed once) and end their sessions
  security-defaults      put the security settings back to their defaults
  list-admins            show the admins and their state (read-only)
`

// Run executes one recover command and returns the process exit code: 0 on success, 1 on a
// failure (including an unknown user), 2 on a usage error.
func Run(ctx context.Context, d Deps, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usageError(stderr)
	}
	cmd, rest := args[0], args[1:]
	var err error
	switch {
	case cmd == "security-defaults" && len(rest) == 0:
		err = securityDefaults(ctx, d, stdout)
	case cmd == "list-admins" && len(rest) == 0:
		err = listAdmins(ctx, d, stdout)
	case (cmd == "unlock" || cmd == "reset-2fa" || cmd == "reset-password") && len(rest) == 1:
		err = userCommand(ctx, d, cmd, rest[0], stdout)
	default:
		return usageError(stderr)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func usageError(stderr io.Writer) int {
	fmt.Fprint(stderr, usage)
	return 2
}

func userCommand(ctx context.Context, d Deps, cmd, name string, stdout io.Writer) error {
	u, err := d.Store.GetUserByUsername(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no user %q", name)
	}
	if err != nil {
		return err
	}
	switch cmd {
	case "unlock":
		if err := d.Auth.Unlock(ctx, u.ID); err != nil {
			return err
		}
		if err := record(ctx, d, audit.UserUnlocked, u.Username, map[string]any{"command": cmd}); err != nil {
			return fmt.Errorf("%s was unlocked but the audit event failed: %w", u.Username, err)
		}
		fmt.Fprintf(stdout, "Unlocked %s.\n", u.Username)
	case "reset-2fa":
		// ResetTOTP also ends the user's sessions.
		if err := d.Auth.ResetTOTP(ctx, u.ID); err != nil {
			return err
		}
		if err := record(ctx, d, audit.UserUpdated, u.Username, map[string]any{"command": cmd, "change": "2fa reset"}); err != nil {
			return fmt.Errorf("two-factor authentication was reset but the audit event failed: %w", err)
		}
		fmt.Fprintf(stdout, "Two-factor authentication reset for %s; their sessions are ended.\n", u.Username)
	case "reset-password":
		// ResetPassword also ends the user's sessions and forces a change at next sign-in.
		pw, err := d.Auth.ResetPassword(ctx, u.ID)
		if err != nil {
			return err
		}
		if err := record(ctx, d, audit.UserUpdated, u.Username, map[string]any{"command": cmd, "change": "password reset"}); err != nil {
			return fmt.Errorf("password was reset but the audit event failed: %w; run the command again for a new temporary password", err)
		}
		fmt.Fprintf(stdout, "Temporary password for %s: %s\n", u.Username, pw)
		fmt.Fprintln(stdout, "It must be changed at next sign-in. It is not stored or shown again.")
	}
	return nil
}

func securityDefaults(ctx context.Context, d Deps, stdout io.Writer) error {
	def := auth.DefaultSecurity()
	if err := d.Store.SetSetting(ctx, auth.SettingSecurity, def, 0); err != nil {
		return err
	}
	if err := record(ctx, d, audit.SettingsChanged, auth.SettingSecurity,
		map[string]any{"command": "security-defaults", "area": "security", "new": def}); err != nil {
		return fmt.Errorf("security settings were reset but the audit event failed: %w", err)
	}
	fmt.Fprintln(stdout, "Security settings are back to their defaults.")
	return nil
}

func listAdmins(ctx context.Context, d Deps, stdout io.Writer) error {
	users, err := d.Store.ListUsers(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, "username\t2fa\tlocked_until\tdisabled")
	now := time.Now()
	for _, u := range users {
		if u.Role != store.RoleAdmin {
			continue
		}
		fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", u.Username, onOff(u.TOTPEnabled), lockedUntil(u, now), yesNo(u.Disabled))
	}
	return nil
}

func lockedUntil(u store.User, now time.Time) string {
	if !u.LockedAt(now) {
		return "-"
	}
	return u.LockedUntil.UTC().Format(time.RFC3339)
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func record(ctx context.Context, d Deps, t audit.Type, target string, details map[string]any) error {
	details["via"] = "recover"
	_, err := d.Audit.Append(ctx, audit.Event{ActorName: "recover", Type: t, Target: target, Details: details})
	return err
}
