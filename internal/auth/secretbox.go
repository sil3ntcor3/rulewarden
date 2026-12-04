package auth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Environment variables that carry the secret-box key (threat model I2, I3).
const (
	SecretKeyEnv     = "RULEWARDEN_SECRET_KEY"      //nolint:gosec // variable name, not a credential; base64 of 32 random bytes
	SecretKeyFileEnv = "RULEWARDEN_SECRET_KEY_FILE" //nolint:gosec // variable name; path to a file holding the key (Docker secrets)
)

// SecretKeySize is the AES-256 key size in bytes.
const SecretKeySize = 32

// sealedVersion prefixes every sealed value so the format (or key) can be rotated later.
const sealedVersion byte = 1

// ErrDecrypt means a sealed value could not be opened: wrong key, wrong associated data,
// or tampered ciphertext.
var ErrDecrypt = errors.New("auth: cannot decrypt sealed value")

// SecretBox encrypts small secrets (TOTP seeds) at rest with AES-256-GCM.
// Sealed format: version(1) || nonce(12) || ciphertext||tag.
type SecretBox struct {
	aead cipher.AEAD
	rand io.Reader
}

// NewSecretBox returns a SecretBox using a 32-byte key. rand supplies nonces.
func NewSecretBox(key []byte, rand io.Reader) (*SecretBox, error) {
	if len(key) != SecretKeySize {
		return nil, fmt.Errorf("auth: secret key must be %d bytes, got %d", SecretKeySize, len(key))
	}
	if rand == nil {
		return nil, errors.New("auth: secret box needs a random source")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &SecretBox{aead: aead, rand: rand}, nil
}

// Seal encrypts plaintext bound to ad (associated data, e.g. the user id), so a sealed
// value copied to another user's row does not decrypt.
func (b *SecretBox) Seal(plaintext, ad []byte) ([]byte, error) {
	ns := b.aead.NonceSize()
	out := make([]byte, 1+ns, 1+ns+len(plaintext)+b.aead.Overhead())
	out[0] = sealedVersion
	if _, err := io.ReadFull(b.rand, out[1:]); err != nil {
		return nil, fmt.Errorf("auth: read nonce: %w", err)
	}
	return b.aead.Seal(out, out[1:1+ns], plaintext, ad), nil //nolint:gosec // nonce is read from b.rand just above
}

// Open decrypts a value produced by Seal with the same ad.
func (b *SecretBox) Open(sealed, ad []byte) ([]byte, error) {
	ns := b.aead.NonceSize()
	if len(sealed) < 1+ns+b.aead.Overhead() || sealed[0] != sealedVersion {
		return nil, ErrDecrypt
	}
	pt, err := b.aead.Open(nil, sealed[1:1+ns], sealed[1+ns:], ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// LoadSecretKey reads the key from RULEWARDEN_SECRET_KEY_FILE (preferred, for Docker
// secrets) or RULEWARDEN_SECRET_KEY. Setting both is an error, as is setting neither.
// getenv and readFile are injected for testing (normally os.Getenv and os.ReadFile).
// The key value is never included in errors.
func LoadSecretKey(getenv func(string) string, readFile func(string) ([]byte, error)) ([]byte, error) {
	inline, path := getenv(SecretKeyEnv), getenv(SecretKeyFileEnv)
	switch {
	case inline != "" && path != "":
		return nil, fmt.Errorf("auth: set only one of %s and %s", SecretKeyEnv, SecretKeyFileEnv)
	case path != "":
		b, err := readFile(path)
		if err != nil {
			return nil, fmt.Errorf("auth: read %s: %w", SecretKeyFileEnv, err)
		}
		key, err := DecodeSecretKey(string(bytes.TrimSpace(b)))
		if err != nil {
			return nil, fmt.Errorf("auth: %s: %w", SecretKeyFileEnv, err)
		}
		return key, nil
	case inline != "":
		key, err := DecodeSecretKey(strings.TrimSpace(inline))
		if err != nil {
			return nil, fmt.Errorf("auth: %s: %w", SecretKeyEnv, err)
		}
		return key, nil
	}
	return nil, fmt.Errorf("auth: %s or %s must be set (generate one with: openssl rand -base64 32)",
		SecretKeyEnv, SecretKeyFileEnv)
}

// DecodeSecretKey decodes a base64 key (standard or URL alphabet, padded or not) and
// checks that it is exactly 32 bytes.
func DecodeSecretKey(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if key, err := enc.DecodeString(s); err == nil {
			if len(key) != SecretKeySize {
				return nil, fmt.Errorf("key must decode to %d bytes, got %d", SecretKeySize, len(key))
			}
			return key, nil
		}
	}
	return nil, errors.New("key is not valid base64")
}
