package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// Config tunes the Service. Zero fields take the documented defaults, which are the
// production values from the threat model; tests override PasswordParams/RecoveryParams
// with cheap ones.
type Config struct {
	PasswordParams      Params        // default DefaultParams()
	RecoveryParams      Params        // default DefaultRecoveryParams()
	MaxConcurrentHashes int           // default 2
	IdleTimeout         time.Duration // default 30m
	AbsoluteTimeout     time.Duration // default 12h
	MFATimeout          time.Duration // how long a password-only session may wait for its second factor; default 10m
	TouchInterval       time.Duration // minimum time between last_seen updates; default 1m
	Lockout             store.LockoutPolicy
	LoginRate           rate.Limit // default 5 per minute
	LoginBurst          int        // default 10
	TOTPIssuer          string     // default "rulewarden"
	SetupTokenTTL       time.Duration
	Clock               store.Clock // default store.SystemClock
	Rand                io.Reader   // default crypto/rand.Reader
}

func (c *Config) setDefaults() {
	if c.PasswordParams == (Params{}) {
		c.PasswordParams = DefaultParams()
	}
	if c.RecoveryParams == (Params{}) {
		c.RecoveryParams = DefaultRecoveryParams()
	}
	if c.MaxConcurrentHashes <= 0 {
		c.MaxConcurrentHashes = 2
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = 30 * time.Minute
	}
	if c.AbsoluteTimeout <= 0 {
		c.AbsoluteTimeout = 12 * time.Hour
	}
	if c.MFATimeout <= 0 {
		c.MFATimeout = 10 * time.Minute
	}
	if c.TouchInterval <= 0 {
		c.TouchInterval = time.Minute
	}
	if c.Lockout.Threshold <= 0 {
		c.Lockout.Threshold = 10
	}
	if c.Lockout.Base <= 0 {
		c.Lockout.Base = 15 * time.Minute
	}
	if c.Lockout.Max <= 0 {
		c.Lockout.Max = 24 * time.Hour
	}
	if c.LoginRate <= 0 {
		c.LoginRate = rate.Every(time.Minute / 5)
	}
	if c.LoginBurst <= 0 {
		c.LoginBurst = 10
	}
	if c.TOTPIssuer == "" {
		c.TOTPIssuer = "rulewarden"
	}
	if c.SetupTokenTTL <= 0 {
		c.SetupTokenTTL = 60 * time.Minute
	}
	if c.Clock == nil {
		c.Clock = store.SystemClock{}
	}
	if c.Rand == nil {
		c.Rand = rand.Reader
	}
}

// Service ties the auth primitives to the store. It is safe for concurrent use.
type Service struct {
	cfg       Config
	st        *store.Store
	box       *SecretBox
	passwords *Hasher
	recovery  *Hasher
	limiter   *Limiter
	policy    *PasswordPolicy
	ipLimit   *IPLimiter
	phantoms  *phantomLockouts
	refusals  refusalCounts
	dummyHash string
	fallback  limits // defaults merged with Config overrides, used when no valid setting exists
}

// New builds a Service. box encrypts TOTP secrets; it must use the key from
// LoadSecretKey.
func New(st *store.Store, box *SecretBox, cfg Config) (*Service, error) {
	if st == nil || box == nil {
		return nil, errors.New("auth: store and secret box are required")
	}
	fallback := configOverrides(cfg)
	cfg.setDefaults()
	lim := NewLimiter(cfg.MaxConcurrentHashes)
	pw, err := NewHasher(cfg.PasswordParams, lim, cfg.Rand)
	if err != nil {
		return nil, err
	}
	rc, err := NewHasher(cfg.RecoveryParams, lim, cfg.Rand)
	if err != nil {
		return nil, err
	}
	s := &Service{
		cfg:       cfg,
		fallback:  fallback,
		st:        st,
		box:       box,
		passwords: pw,
		recovery:  rc,
		limiter:   lim,
		policy:    NewPasswordPolicy(),
		ipLimit:   NewIPLimiter(cfg.LoginRate, cfg.LoginBurst, cfg.Clock),
		phantoms:  newPhantomLockouts(),
	}
	// A real hash with the current parameters: verifying against it for unknown users costs
	// the same as verifying a real password (timing equalisation, threat model S1).
	if s.dummyHash, err = pw.Hash(context.Background(), "rulewarden-dummy-password"); err != nil {
		return nil, fmt.Errorf("auth: init dummy hash: %w", err)
	}
	return s, nil
}

// Config returns the effective configuration (with defaults applied).
func (s *Service) Config() Config { return s.cfg }

// Policy returns the password policy.
func (s *Service) Policy() *PasswordPolicy { return s.policy }

// Hasher returns the password hasher.
func (s *Service) Hasher() *Hasher { return s.passwords }

func (s *Service) now() time.Time { return s.cfg.Clock.Now().UTC() }

// HashPassword checks password against the policy and returns its Argon2id hash.
func (s *Service) HashPassword(ctx context.Context, password, username string) (string, error) {
	if err := s.policy.Check(password, username); err != nil {
		return "", err
	}
	return s.passwords.Hash(ctx, password)
}

// HashLimiter returns the limiter shared by password and recovery-code hashing.
func (s *Service) HashLimiter() *Limiter { return s.limiter }

// refusalCounts holds the process-wide report windows for sign-in refusals that are not
// tied to one client: a request that ended before its check finished (waiting for a
// hashing slot, during the hash, or in a store call), and an attempt on a locked account.
// Neither finishes a password check, so neither is audited one row per request; the per-IP
// map can be cycled past its cap, so a per-client count would not bound them either.
type refusalCounts struct {
	mu     sync.Mutex
	busy   windowCount
	locked windowCount
}

// lockedRefusal is the error for a sign-in attempt on a locked account.
func (s *Service) lockedRefusal(retry time.Duration) error {
	s.refusals.mu.Lock()
	defer s.refusals.mu.Unlock()
	report, n := s.refusals.locked.note(s.now(), s.ipLimit.refill())
	return &ThrottledError{RetryAfter: retry, Account: true, Report: report, Refused: n}
}

// hashErr turns ErrBusy from a sign-in hash check into a counted *BusyError; other errors
// pass through.
func (s *Service) hashErr(err error) error {
	if !errors.Is(err, ErrBusy) {
		return err
	}
	s.refusals.mu.Lock()
	defer s.refusals.mu.Unlock()
	report, n := s.refusals.busy.note(s.now(), s.ipLimit.refill())
	return &BusyError{Report: report, Refused: n, Err: err}
}
