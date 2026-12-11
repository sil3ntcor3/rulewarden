package auth

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Params are Argon2id parameters.
type Params struct {
	Memory  uint32 // KiB
	Time    uint32 // iterations
	Threads uint8
	SaltLen uint32 // bytes
	KeyLen  uint32 // bytes
}

// DefaultParams are the production password-hashing parameters from threat model §4:
// m=64 MiB, t=3, p=2, 16-byte salt, 32-byte key.
func DefaultParams() Params {
	return Params{Memory: 64 * 1024, Time: 3, Threads: 2, SaltLen: 16, KeyLen: 32}
}

// DefaultRecoveryParams are used for recovery-code hashes. The codes carry 60 bits of
// entropy, so the OWASP minimum (m=19 MiB, t=2, p=1) is ample and keeps checking a code
// against all ten stored hashes affordable.
func DefaultRecoveryParams() Params {
	return Params{Memory: 19 * 1024, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}
}

// Bounds accepted when parsing stored hashes, so a tampered row cannot make us allocate
// unbounded memory or spin forever.
const (
	maxMemoryKiB = 1 << 20 // 1 GiB
	maxTime      = 64
	maxKeyLen    = 128
	maxSaltLen   = 64
)

func (p Params) validate() error {
	if p.Memory < 8*uint32(p.Threads) || p.Memory > maxMemoryKiB || p.Time == 0 || p.Time > maxTime ||
		p.Threads == 0 || p.SaltLen < 8 || p.SaltLen > maxSaltLen || p.KeyLen < 16 || p.KeyLen > maxKeyLen {
		return errors.New("auth: unsupported argon2id parameters (memory, time, threads, salt or key length out of range)")
	}
	return nil
}

var errMalformedHash = errors.New("auth: malformed argon2id hash")

// phc is a decoded PHC string.
type phc struct {
	params Params
	salt   []byte
	key    []byte
}

// encodePHC renders $argon2id$v=19$m=65536,t=3,p=2$<salt>$<key> (unpadded standard base64).
func encodePHC(p Params, salt, key []byte) string {
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Time, p.Threads, b64.EncodeToString(salt), b64.EncodeToString(key))
}

// decodePHC parses a hash produced by encodePHC.
func decodePHC(s string) (phc, error) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return phc{}, errMalformedHash
	}
	var p Params
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return phc{}, errMalformedHash
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return phc{}, errMalformedHash
		}
		switch k {
		case "m":
			p.Memory = uint32(n)
		case "t":
			p.Time = uint32(n)
		case "p":
			if n > 255 {
				return phc{}, errMalformedHash
			}
			p.Threads = uint8(n)
		default:
			return phc{}, errMalformedHash
		}
	}
	b64 := base64.RawStdEncoding
	salt, err := b64.DecodeString(parts[4])
	if err != nil {
		return phc{}, errMalformedHash
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil {
		return phc{}, errMalformedHash
	}
	p.SaltLen, p.KeyLen = uint32(len(salt)), uint32(len(key)) //nolint:gosec // lengths of a parsed PHC string, far below 2^32
	if err := p.validate(); err != nil {
		return phc{}, fmt.Errorf("%w: %v", errMalformedHash, err)
	}
	return phc{params: p, salt: salt, key: key}, nil
}

// Hasher hashes and verifies secrets with Argon2id. All Hashers created with the same
// Limiter share its concurrency budget (threat model D2).
type Hasher struct {
	params  Params
	limiter *Limiter
	rand    io.Reader
}

// NewHasher returns a Hasher producing hashes with params. rand supplies salts.
func NewHasher(params Params, limiter *Limiter, rand io.Reader) (*Hasher, error) {
	if err := params.validate(); err != nil {
		return nil, err
	}
	if limiter == nil || rand == nil {
		return nil, errors.New("auth: hasher needs a limiter and a random source")
	}
	return &Hasher{params: params, limiter: limiter, rand: rand}, nil
}

// Params returns the parameters new hashes are created with.
func (h *Hasher) Params() Params { return h.params }

// Hash returns the PHC-encoded Argon2id hash of secret. It blocks until a hashing slot is
// free. If ctx ends before the hash is done (waiting or during the work) it returns ErrBusy.
func (h *Hasher) Hash(ctx context.Context, secret string) (string, error) {
	salt := make([]byte, h.params.SaltLen)
	if _, err := io.ReadFull(h.rand, salt); err != nil {
		return "", fmt.Errorf("auth: read salt: %w", err)
	}
	release, err := h.limiter.Acquire(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	key := argon2.IDKey([]byte(secret), salt, h.params.Time, h.params.Memory, h.params.Threads, h.params.KeyLen)
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%w: %v", ErrBusy, err)
	}
	return encodePHC(h.params, salt, key), nil
}

// Verify reports whether secret matches the PHC-encoded hash, using the parameters stored
// in the hash and a constant-time comparison. A malformed hash is an error. If ctx ends
// before the check is done (waiting or during the work) it returns ErrBusy and no result, so
// a request that has gone away never acts on the outcome.
func (h *Hasher) Verify(ctx context.Context, encoded, secret string) (bool, error) {
	d, err := decodePHC(encoded)
	if err != nil {
		return false, err
	}
	release, err := h.limiter.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	key := argon2.IDKey([]byte(secret), d.salt, d.params.Time, d.params.Memory, d.params.Threads, d.params.KeyLen)
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("%w: %v", ErrBusy, err)
	}
	return subtle.ConstantTimeCompare(key, d.key) == 1, nil
}

// NeedsRehash reports whether encoded was made with different parameters than the
// Hasher's current ones (or cannot be parsed), so it should be re-hashed after the next
// successful verification.
func (h *Hasher) NeedsRehash(encoded string) bool {
	d, err := decodePHC(encoded)
	if err != nil {
		return true
	}
	return d.params != h.params
}
