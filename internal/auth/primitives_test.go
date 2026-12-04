package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRoleAtLeast(t *testing.T) {
	tests := []struct {
		r, min Role
		want   bool
	}{
		{RoleAdmin, RoleAdmin, true},
		{RoleAdmin, RoleOperator, true},
		{RoleAdmin, RoleViewer, true},
		{RoleOperator, RoleAdmin, false},
		{RoleOperator, RoleOperator, true},
		{RoleOperator, RoleViewer, true},
		{RoleViewer, RoleOperator, false},
		{RoleViewer, RoleViewer, true},
		{Role("root"), RoleViewer, false},
		{RoleAdmin, Role("bogus"), false},
		{Role(""), Role(""), false},
	}
	for _, tc := range tests {
		if got := tc.r.AtLeast(tc.min); got != tc.want {
			t.Errorf("%q.AtLeast(%q) = %v, want %v", tc.r, tc.min, got, tc.want)
		}
	}
	for _, s := range []string{"viewer", "operator", "admin"} {
		if r, err := ParseRole(s); err != nil || r.String() != s {
			t.Errorf("ParseRole(%q) = %v, %v", s, r, err)
		}
	}
	if _, err := ParseRole("Admin"); err == nil {
		t.Error("ParseRole is case-insensitive; want exact")
	}
}

func TestDefaultParamsPHC(t *testing.T) {
	h, err := NewHasher(DefaultParams(), NewLimiter(2), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := h.Hash(context.Background(), "violet umbrella harbor")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`^\$argon2id\$v=19\$m=65536,t=3,p=2\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`)
	if !re.MatchString(enc) {
		t.Fatalf("hash %q does not match PHC format", enc)
	}
	if ok, err := h.Verify(context.Background(), enc, "violet umbrella harbor"); !ok || err != nil {
		t.Fatalf("Verify = %v, %v", ok, err)
	}
	if h.NeedsRehash(enc) {
		t.Error("NeedsRehash on fresh default hash")
	}
	if DefaultRecoveryParams().validate() != nil {
		t.Error("recovery params invalid")
	}
}

func TestHasher(t *testing.T) {
	ctx := context.Background()
	h, err := NewHasher(cheapParams, NewLimiter(2), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if h.Params() != cheapParams {
		t.Error("Params mismatch")
	}
	a, _ := h.Hash(ctx, "secret one")
	b, _ := h.Hash(ctx, "secret one")
	if a == b {
		t.Error("same salt used twice")
	}
	verify := []struct {
		secret string
		want   bool
	}{{"secret one", true}, {"secret One", false}, {"", false}, {"secret one ", false}}
	for _, tc := range verify {
		if ok, err := h.Verify(ctx, a, tc.secret); ok != tc.want || err != nil {
			t.Errorf("Verify(%q) = %v, %v", tc.secret, ok, err)
		}
	}

	other := cheapParams
	other.Time = 2
	h2, _ := NewHasher(other, NewLimiter(1), rand.Reader)
	rehash := []struct {
		enc  string
		want bool
	}{{a, true}, {"garbage", true}}
	for _, tc := range rehash {
		if got := h2.NeedsRehash(tc.enc); got != tc.want {
			t.Errorf("NeedsRehash(%q) = %v", tc.enc, got)
		}
	}
	if ok, err := h2.Verify(ctx, a, "secret one"); !ok || err != nil {
		t.Errorf("verify with stored params = %v, %v", ok, err)
	}

	if _, err := NewHasher(Params{}, NewLimiter(1), rand.Reader); err == nil {
		t.Error("zero params accepted")
	}
	if _, err := NewHasher(cheapParams, nil, rand.Reader); err == nil {
		t.Error("nil limiter accepted")
	}
	bad, _ := NewHasher(cheapParams, NewLimiter(1), errReader{})
	if _, err := bad.Hash(ctx, "x"); err == nil {
		t.Error("hash without entropy succeeded")
	}
}

func TestDecodePHCRejectsMalformed(t *testing.T) {
	good := encodePHC(cheapParams, bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 32))
	if _, err := decodePHC(good); err != nil {
		t.Fatalf("good hash rejected: %v", err)
	}
	salt := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16))
	key := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	bad := []string{
		"",
		"$argon2i$v=19$m=64,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=16$m=64,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1$" + salt + "$" + key + "$extra",
		"$argon2id$v=19$m=64,t=1,p=1,x=2$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=one,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1,p1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1,p=300$" + salt + "$" + key,
		"$argon2id$v=19$m=99999999,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=0,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1,p=1$!!!$" + key,
		"$argon2id$v=19$m=64,t=1,p=1$" + salt + "$!!!",
		"$argon2id$v=19$m=64,t=1,p=1$" + salt + "$AAAA",
	}
	h, _ := NewHasher(cheapParams, NewLimiter(1), rand.Reader)
	for _, s := range bad {
		if _, err := decodePHC(s); err == nil {
			t.Errorf("decodePHC(%q) accepted", s)
		}
		if _, err := h.Verify(context.Background(), s, "x"); !errors.Is(err, errMalformedHash) {
			t.Errorf("Verify(%q) err = %v", s, err)
		}
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(0)
	if l.Capacity() != 1 {
		t.Fatalf("capacity = %d", l.Capacity())
	}
	l = NewLimiter(2)
	r1, _ := l.Acquire(context.Background())
	r2, _ := l.Acquire(context.Background())
	if l.InUse() != 2 {
		t.Fatalf("in use = %d", l.InUse())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := l.Acquire(ctx); !errors.Is(err, ErrBusy) {
		t.Fatalf("third acquire = %v, want ErrBusy", err)
	}
	h, _ := NewHasher(cheapParams, l, rand.Reader)
	if _, err := h.Hash(ctx, "x"); !errors.Is(err, ErrBusy) {
		t.Errorf("Hash while saturated = %v", err)
	}
	enc := encodePHC(cheapParams, make([]byte, 16), make([]byte, 32))
	if _, err := h.Verify(ctx, enc, "x"); !errors.Is(err, ErrBusy) {
		t.Errorf("Verify while saturated = %v", err)
	}
	r1()
	r3, err := l.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r2()
	r3()
	if l.InUse() != 0 {
		t.Errorf("in use after release = %d", l.InUse())
	}
}

func TestLimiterBoundsConcurrentHashes(t *testing.T) {
	l := NewLimiter(2)
	h, _ := NewHasher(Params{Memory: 1024, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}, l, rand.Reader)
	done := make(chan struct{})
	peakCh := make(chan int)
	go func() {
		peak := 0
		for {
			select {
			case <-done:
				peakCh <- peak
				return
			default:
				if n := l.InUse(); n > peak {
					peak = n
				}
			}
		}
	}()
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() { _, err := h.Hash(context.Background(), "x"); errs <- err }()
	}
	for i := 0; i < 8; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	close(done)
	if peak := <-peakCh; peak > 2 {
		t.Fatalf("peak concurrent hashes = %d, want <= 2", peak)
	}
}

func TestPasswordPolicy(t *testing.T) {
	p := NewPasswordPolicy()
	if p.Size() < 95000 {
		t.Fatalf("deny-list has %d entries, want >= 95000 (case-folded)", p.Size())
	}
	tests := []struct {
		name     string
		password string
		username string
		want     error
	}{
		{"too short", "elevenchars", "", ErrPasswordTooShort},
		{"empty", "", "", ErrPasswordTooShort},
		{"exactly 12", "lilac-otter7", "", nil},
		{"multibyte counted as runes", "ääääääääääää", "", nil},
		{"multibyte too short", "äääääääääää", "", ErrPasswordTooShort},
		{"256 ok", strings.Repeat("ab", 128), "", nil},
		{"257 too long", strings.Repeat("a", 257), "", ErrPasswordTooLong},
		{"common", "q1w2e3r4t5y6", "", ErrPasswordCommon},
		{"common other case", "Q1W2E3R4T5Y6", "", ErrPasswordCommon},
		{"common mixed case", "PassWord1234", "", ErrPasswordCommon},
		{"username", "alice-longname", "Alice-LongName", ErrPasswordIsName},
		{"fine", alicePassword, "alice", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := p.Check(tc.password, tc.username)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Check = %v, want %v", err, tc.want)
			}
			if err != nil && err.Error() == "" {
				t.Error("empty error message")
			}
		})
	}
	small := newPasswordPolicy(4, 8, "Foo\r\n\nbar\nBAR\n")
	if small.Size() != 2 || !small.IsCommon("FOO") || !small.IsCommon("bar") || small.IsCommon("baz") {
		t.Errorf("small policy wrong: size %d", small.Size())
	}
}

func TestSecretBox(t *testing.T) {
	box, err := NewSecretBox(testKey, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal([]byte("JBSWY3DPEHPK3PXP"), totpAD(7))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("JBSWY3DPEHPK3PXP")) {
		t.Fatal("plaintext visible in sealed value")
	}
	pt, err := box.Open(sealed, totpAD(7))
	if err != nil || string(pt) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("Open = %q, %v", pt, err)
	}
	again, _ := box.Seal([]byte("JBSWY3DPEHPK3PXP"), totpAD(7))
	if bytes.Equal(again, sealed) {
		t.Error("nonce reused")
	}

	otherKey, _ := NewSecretBox(bytes.Repeat([]byte{9}, 32), rand.Reader)
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 1
	badVersion := append([]byte(nil), sealed...)
	badVersion[0] = 2
	cases := []struct {
		name   string
		box    *SecretBox
		sealed []byte
		ad     []byte
	}{
		{"other user (AD)", box, sealed, totpAD(8)},
		{"tampered", box, tampered, totpAD(7)},
		{"wrong key", otherKey, sealed, totpAD(7)},
		{"bad version", box, badVersion, totpAD(7)},
		{"short", box, sealed[:10], totpAD(7)},
		{"empty", box, nil, totpAD(7)},
	}
	for _, tc := range cases {
		if _, err := tc.box.Open(tc.sealed, tc.ad); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%s: Open err = %v, want ErrDecrypt", tc.name, err)
		}
	}
	if _, err := NewSecretBox([]byte("short"), rand.Reader); err == nil {
		t.Error("short key accepted")
	}
	if _, err := NewSecretBox(testKey, nil); err == nil {
		t.Error("nil rand accepted")
	}
	noRand, _ := NewSecretBox(testKey, errReader{})
	if _, err := noRand.Seal([]byte("x"), nil); err == nil {
		t.Error("seal without entropy succeeded")
	}
}

func TestLoadSecretKey(t *testing.T) {
	key := bytes.Repeat([]byte{0xAB}, 32)
	std := base64.StdEncoding.EncodeToString(key)
	url := base64.RawURLEncoding.EncodeToString(key)
	short := base64.StdEncoding.EncodeToString(key[:16])
	files := map[string]string{"/run/secrets/key": " " + std + "\n", "/run/secrets/bad": "not base64 !!"}
	readFile := func(p string) ([]byte, error) {
		if v, ok := files[p]; ok {
			return []byte(v), nil
		}
		return nil, os.ErrNotExist
	}
	tests := []struct {
		name    string
		env     map[string]string
		wantErr bool
	}{
		{"inline std", map[string]string{SecretKeyEnv: std}, false},
		{"inline raw url", map[string]string{SecretKeyEnv: url}, false},
		{"inline padded spaces", map[string]string{SecretKeyEnv: "  " + std + " "}, false},
		{"file", map[string]string{SecretKeyFileEnv: "/run/secrets/key"}, false},
		{"both", map[string]string{SecretKeyEnv: std, SecretKeyFileEnv: "/run/secrets/key"}, true},
		{"neither", map[string]string{}, true},
		{"short key", map[string]string{SecretKeyEnv: short}, true},
		{"not base64", map[string]string{SecretKeyEnv: "%%%"}, true},
		{"missing file", map[string]string{SecretKeyFileEnv: "/nope"}, true},
		{"bad file", map[string]string{SecretKeyFileEnv: "/run/secrets/bad"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := LoadSecretKey(func(k string) string { return tc.env[k] }, readFile)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if err == nil && !bytes.Equal(got, key) {
				t.Fatalf("key = %x", got)
			}
			if err != nil && strings.Contains(err.Error(), std) {
				t.Fatal("error leaks the key")
			}
		})
	}
}

func TestTOTPMatching(t *testing.T) {
	// RFC 6238 appendix B SHA-1 seed "12345678901234567890"; at T=59 the 8-digit code is
	// 94287082, so the 6-digit code is 287082.
	const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if step, ok := matchTOTP(rfcSecret, "287082", time.Unix(59, 0)); !ok || step != 1 {
		t.Fatalf("RFC 6238 vector: step %d ok %v", step, ok)
	}
	now := time.Date(2026, 3, 1, 12, 0, 10, 0, time.UTC)
	cur := now.Unix() / 30
	tests := []struct {
		name   string
		offset int64
		ok     bool
	}{
		{"current", 0, true},
		{"previous (skew)", -1, true},
		{"next (skew)", 1, true},
		{"two back", -2, false},
		{"two ahead", 2, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, _ := totpCodeAt(rfcSecret, time.Unix((cur+tc.offset)*30, 0))
			step, ok := matchTOTP(rfcSecret, code, now)
			if ok != tc.ok || (ok && step != cur+tc.offset) {
				t.Fatalf("matchTOTP = %d, %v", step, ok)
			}
		})
	}
	code, _ := totpCodeAt(rfcSecret, now)
	formats := []struct {
		in string
		ok bool
	}{
		{code, true},
		{" " + code[:3] + " " + code[3:] + " ", true},
		{code[:5], false},
		{code + "1", false},
		{"12345a", false},
		{"", false},
	}
	for _, f := range formats {
		if _, ok := matchTOTP(rfcSecret, f.in, now); ok != f.ok {
			t.Errorf("matchTOTP(%q) = %v, want %v", f.in, ok, f.ok)
		}
	}
	if _, ok := matchTOTP("not base32 !", "123456", now); ok {
		t.Error("invalid secret matched")
	}
}

func TestEnrollmentArtifacts(t *testing.T) {
	key, err := newTOTPKey("rulewarden", "alice", rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	en, err := enrollmentFor(key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(en.QRPNG, []byte("\x89PNG\r\n\x1a\n")) {
		t.Error("QR is not a PNG")
	}
	for _, want := range []string{"otpauth://totp/", "issuer=rulewarden", "secret=" + en.Secret, "digits=6", "period=30", "algorithm=SHA1"} {
		if !strings.Contains(en.URI, want) {
			t.Errorf("URI %q lacks %q", en.URI, want)
		}
	}
	if len(en.Secret) != 32 { // 20 bytes base32
		t.Errorf("secret length %d", len(en.Secret))
	}
	if _, err := newTOTPKey("rulewarden", "alice", errReader{}); err == nil {
		t.Error("key generation without entropy succeeded")
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, err := generateRecoveryCodes(rand.Reader, RecoveryCodeCount)
	if err != nil || len(codes) != 10 {
		t.Fatalf("generate = %d, %v", len(codes), err)
	}
	re := regexp.MustCompile(`^[0-9a-hjkmnp-tv-z]{4}-[0-9a-hjkmnp-tv-z]{4}-[0-9a-hjkmnp-tv-z]{4}$`)
	seen := map[string]bool{}
	for _, c := range codes {
		if !re.MatchString(c) {
			t.Errorf("code %q has wrong format", c)
		}
		if seen[c] {
			t.Errorf("duplicate code %q", c)
		}
		seen[c] = true
	}
	if _, err := generateRecoveryCodes(errReader{}, 1); err == nil {
		t.Error("generation without entropy succeeded")
	}
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"7k3m-9qrt-x2vb", "7k3m9qrtx2vb", true},
		{"7K3M 9QRT X2VB", "7k3m9qrtx2vb", true},
		{"ilo0-abcd-efgh", "1100abcdefgh", true},
		{"7k3m-9qrt-x2v", "", false},
		{"7k3m-9qrt-x2vbb", "", false},
		{"7k3m-9qrt-x2vu", "", false},
		{"7k3m_9qrt_x2vb", "", false},
		{"", "", false},
	}
	for _, tc := range tests {
		got, ok := NormalizeRecoveryCode(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("NormalizeRecoveryCode(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}
