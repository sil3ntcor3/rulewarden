package auth

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"image/png"
	"io"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// TOTP parameters (RFC 6238): SHA-1, 6 digits, 30-second steps, ±1 step of clock skew.
// These are what every common authenticator app supports.
const (
	totpPeriod    = 30
	totpDigits    = otp.DigitsSix
	totpAlgorithm = otp.AlgorithmSHA1
	totpSkew      = 1
	totpSecretLen = 20 // bytes (160 bits, RFC 4226 recommendation)
	qrSize        = 256
)

// Enrollment is what the account page shows while setting up TOTP.
type Enrollment struct {
	Secret string // base32 secret, shown as a fallback to the QR code
	URI    string // otpauth:// URI encoded in the QR code
	QRPNG  []byte // PNG image of the URI, for a data: URI (CSP allows img-src data:)
}

// newTOTPKey generates a fresh TOTP secret for account at issuer.
func newTOTPKey(issuer, account string, rand io.Reader) (*otp.Key, error) {
	return totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: account,
		Period:      totpPeriod,
		SecretSize:  totpSecretLen,
		Digits:      totpDigits,
		Algorithm:   totpAlgorithm,
		Rand:        rand,
	})
}

// enrollmentFor renders the enrolment data (URI and QR PNG) for key.
func enrollmentFor(key *otp.Key) (Enrollment, error) {
	img, err := key.Image(qrSize, qrSize)
	if err != nil {
		return Enrollment{}, fmt.Errorf("auth: render QR code: %w", err)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return Enrollment{}, fmt.Errorf("auth: encode QR code: %w", err)
	}
	return Enrollment{Secret: key.Secret(), URI: key.URL(), QRPNG: buf.Bytes()}, nil
}

// normalizeTOTPCode strips spaces and returns the code if it is exactly six ASCII digits.
func normalizeTOTPCode(code string) (string, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 {
		return "", false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return "", false
		}
	}
	return code, true
}

// matchTOTP checks code against secret for the time-steps now-skew..now+skew and returns
// the matching time-step. Every candidate step is computed and compared in constant time,
// so timing does not reveal which step matched.
func matchTOTP(secret, code string, now time.Time) (step int64, ok bool) {
	code, valid := normalizeTOTPCode(code)
	if !valid {
		return 0, false
	}
	opts := totp.ValidateOpts{Period: totpPeriod, Digits: totpDigits, Algorithm: totpAlgorithm}
	current := now.Unix() / totpPeriod
	for s := current - totpSkew; s <= current+totpSkew; s++ {
		want, err := totp.GenerateCodeCustom(secret, time.Unix(s*totpPeriod, 0), opts)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && !ok {
			step, ok = s, true
		}
	}
	return step, ok
}

// totpCodeAt returns the code for secret at t. It exists for tests and tooling.
func totpCodeAt(secret string, t time.Time) (string, error) {
	return totp.GenerateCodeCustom(secret, t, totp.ValidateOpts{Period: totpPeriod, Digits: totpDigits, Algorithm: totpAlgorithm})
}
