package auth

import (
	"bufio"
	_ "embed"
	"slices"
	"strings"
	"unicode/utf8"
)

// commonPasswords is the bundled deny-list, one password per line.
//
// Source: SecLists (https://github.com/danielmiessler/SecLists), commit 081acf43,
// files Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt (the UK NCSC
// "PwnedPasswordsTop100k" list derived from Have I Been Pwned) merged with
// Passwords/Common-Credentials/10k-most-common.txt, de-duplicated, order preserved.
// SecLists is distributed under the MIT License, Copyright (c) 2018 Daniel Miessler.
//
//go:embed data/common-passwords.txt
var commonPasswords string

// Password length limits (threat model §4, NIST SP 800-63B: length, no composition rules).
const (
	MinPasswordLength = 12
	MaxPasswordLength = 256
)

// PasswordPolicy checks new passwords against length limits and the common-password list.
// It is immutable after construction and safe for concurrent use.
type PasswordPolicy struct {
	min, max int
	common   []string // lower-cased, sorted, unique
}

// NewPasswordPolicy builds the default policy (12–256 characters, bundled deny-list).
func NewPasswordPolicy() *PasswordPolicy {
	return newPasswordPolicy(MinPasswordLength, MaxPasswordLength, commonPasswords)
}

func newPasswordPolicy(min, max int, list string) *PasswordPolicy {
	set := make([]string, 0, strings.Count(list, "\n")+1)
	sc := bufio.NewScanner(strings.NewReader(list))
	for sc.Scan() {
		if w := strings.TrimRight(sc.Text(), "\r"); w != "" {
			set = append(set, strings.ToLower(w))
		}
	}
	slices.Sort(set)
	return &PasswordPolicy{min: min, max: max, common: slices.Compact(set)}
}

// Size returns the number of entries in the deny-list.
func (p *PasswordPolicy) Size() int { return len(p.common) }

// IsCommon reports whether password is on the deny-list, ignoring case.
func (p *PasswordPolicy) IsCommon(password string) bool {
	_, found := slices.BinarySearch(p.common, strings.ToLower(password))
	return found
}

// Check returns nil if password is acceptable for username, or a *PolicyError. Length is
// counted in Unicode code points.
func (p *PasswordPolicy) Check(password, username string) error {
	n := utf8.RuneCountInString(password)
	switch {
	case n < p.min:
		return &PolicyError{Reason: ErrPasswordTooShort, Min: p.min, Max: p.max}
	case n > p.max:
		return &PolicyError{Reason: ErrPasswordTooLong, Min: p.min, Max: p.max}
	case username != "" && strings.EqualFold(password, username):
		return &PolicyError{Reason: ErrPasswordIsName, Min: p.min, Max: p.max}
	case p.IsCommon(password):
		return &PolicyError{Reason: ErrPasswordCommon, Min: p.min, Max: p.max}
	}
	return nil
}
