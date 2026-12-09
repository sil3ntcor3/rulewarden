package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// SettingSecurity is the settings key holding the Security JSON.
const SettingSecurity = "security"

// Security is the admin-tunable session and lockout policy. Auth reads it at the moment
// it is used, so a change applies without restarting the service.
type Security struct {
	IdleMinutes         int  `json:"idle_minutes"`
	LifetimeHours       int  `json:"lifetime_hours"`
	LockoutThreshold    int  `json:"lockout_threshold"`
	LockoutFirstMinutes int  `json:"lockout_first_minutes"`
	LockoutMaxHours     int  `json:"lockout_max_hours"`
	AdminsRequire2FA    bool `json:"admins_require_2fa"`
}

// FieldError is one validation problem, tagged with the JSON name of the field.
type FieldError struct{ Field, Msg string }

// DefaultSecurity returns the production defaults.
func DefaultSecurity() Security {
	return Security{
		IdleMinutes:         30,
		LifetimeHours:       12,
		LockoutThreshold:    10,
		LockoutFirstMinutes: 15,
		LockoutMaxHours:     24,
	}
}

// Validate checks every range (inclusive) and that the maximum lock is not shorter than
// the first lock.
func (s Security) Validate() []FieldError {
	var errs []FieldError
	check := func(field, label, unit string, v, lo, hi int) {
		if v < lo || v > hi {
			errs = append(errs, FieldError{field, fmt.Sprintf("%s: %d–%d %s.", label, lo, hi, unit)})
		}
	}
	check("idle_minutes", "Idle timeout", "minutes", s.IdleMinutes, 5, 240)
	check("lifetime_hours", "Session lifetime", "hours", s.LifetimeHours, 1, 72)
	check("lockout_threshold", "Lockout threshold", "failures", s.LockoutThreshold, 5, 50)
	check("lockout_first_minutes", "First lockout", "minutes", s.LockoutFirstMinutes, 1, 240)
	check("lockout_max_hours", "Maximum lockout", "hours", s.LockoutMaxHours, 1, 72)
	if s.LockoutMaxHours >= 1 && s.LockoutMaxHours <= 72 && s.LockoutFirstMinutes >= 1 &&
		time.Duration(s.LockoutMaxHours)*time.Hour < time.Duration(s.LockoutFirstMinutes)*time.Minute {
		errs = append(errs, FieldError{"lockout_max_hours", "Maximum lockout: must not be shorter than the first lockout."})
	}
	return errs
}

// Lockout converts the setting to the store's policy.
func (s Security) Lockout() store.LockoutPolicy {
	return store.LockoutPolicy{
		Threshold: s.LockoutThreshold,
		Base:      time.Duration(s.LockoutFirstMinutes) * time.Minute,
		Max:       time.Duration(s.LockoutMaxHours) * time.Hour,
	}
}

// limits is the effective policy in the units the code uses. Config overrides allow
// sub-minute values in tests, which Security cannot express.
type limits struct {
	idle, lifetime time.Duration
	lockout        store.LockoutPolicy
	adminsRequire  bool
}

func limitsOf(s Security) limits {
	return limits{
		idle:          time.Duration(s.IdleMinutes) * time.Minute,
		lifetime:      time.Duration(s.LifetimeHours) * time.Hour,
		lockout:       s.Lockout(),
		adminsRequire: s.AdminsRequire2FA,
	}
}

// configOverrides returns the defaults with each non-zero Config value replacing its
// field. raw must be the Config as passed to New, before defaults were applied.
func configOverrides(raw Config) limits {
	l := limitsOf(DefaultSecurity())
	if raw.IdleTimeout > 0 {
		l.idle = raw.IdleTimeout
	}
	if raw.AbsoluteTimeout > 0 {
		l.lifetime = raw.AbsoluteTimeout
	}
	if raw.Lockout.Threshold > 0 {
		l.lockout.Threshold = raw.Lockout.Threshold
	}
	if raw.Lockout.Base > 0 {
		l.lockout.Base = raw.Lockout.Base
	}
	if raw.Lockout.Max > 0 {
		l.lockout.Max = raw.Lockout.Max
	}
	return l
}

// limits reads the stored setting on every call. A missing or invalid setting falls back
// to the defaults merged with the Config overrides.
func (s *Service) limits(ctx context.Context) limits {
	var sec Security
	if err := s.st.GetSetting(ctx, SettingSecurity, &sec); err == nil && len(sec.Validate()) == 0 {
		return limitsOf(sec)
	}
	return s.fallback
}

// Security returns the policy in force.
func (s *Service) Security(ctx context.Context) Security {
	var sec Security
	if err := s.st.GetSetting(ctx, SettingSecurity, &sec); err == nil && len(sec.Validate()) == 0 {
		return sec
	}
	l := s.fallback
	return Security{
		IdleMinutes:         int(l.idle / time.Minute),
		LifetimeHours:       int(l.lifetime / time.Hour),
		LockoutThreshold:    l.lockout.Threshold,
		LockoutFirstMinutes: int(l.lockout.Base / time.Minute),
		LockoutMaxHours:     int(l.lockout.Max / time.Hour),
	}
}

// SessionState is State with the stored "admins require 2FA" setting applied.
func (s *Service) SessionState(ctx context.Context, se store.Session, u store.User) AuthState {
	return State(se, u, s.limits(ctx).adminsRequire)
}
