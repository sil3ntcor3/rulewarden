package auth

import (
	"fmt"
	"io"
	"strings"
)

// Recovery codes look like "7k3m-9qrt-x2vb": 12 characters of Crockford base32 (lower
// case, no i, l, o or u), i.e. 60 bits of entropy each.
const (
	RecoveryCodeCount = 10
	recoveryCodeLen   = 12
	recoveryAlphabet  = "0123456789abcdefghjkmnpqrstvwxyz" // 32 symbols
)

// randomBase32 returns n characters drawn uniformly from recoveryAlphabet.
func randomBase32(rand io.Reader, n int) (string, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand, buf); err != nil {
		return "", fmt.Errorf("auth: read random: %w", err)
	}
	for i, b := range buf {
		buf[i] = recoveryAlphabet[b&31] // 256 is a multiple of 32: no modulo bias
	}
	return string(buf), nil
}

// formatRecoveryCode inserts the dashes: xxxx-xxxx-xxxx.
func formatRecoveryCode(raw string) string {
	return raw[0:4] + "-" + raw[4:8] + "-" + raw[8:12]
}

// generateRecoveryCodes returns n new codes in display format.
func generateRecoveryCodes(rand io.Reader, n int) ([]string, error) {
	codes := make([]string, n)
	for i := range codes {
		raw, err := randomBase32(rand, recoveryCodeLen)
		if err != nil {
			return nil, err
		}
		codes[i] = formatRecoveryCode(raw)
	}
	return codes, nil
}

// NormalizeRecoveryCode canonicalises user input: it lower-cases, drops dashes and spaces,
// maps the look-alikes i/l to 1 and o to 0, and returns the 12-character form that is
// hashed. ok is false if the input cannot be a recovery code.
func NormalizeRecoveryCode(input string) (code string, ok bool) {
	var b strings.Builder
	for _, r := range strings.ToLower(input) {
		switch r {
		case '-', ' ', '\t':
			continue
		case 'i', 'l':
			r = '1'
		case 'o':
			r = '0'
		}
		if !strings.ContainsRune(recoveryAlphabet, r) {
			return "", false
		}
		b.WriteRune(r)
		if b.Len() > recoveryCodeLen {
			return "", false
		}
	}
	if b.Len() != recoveryCodeLen {
		return "", false
	}
	return b.String(), true
}
