package rules

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// token is one word of a rule specification. quoted is true when any part of it was
// inside double quotes, so a quoted "!" or "-m" is data, not syntax.
type token struct {
	text   string
	quoted bool
}

var errUnterminatedQuote = errors.New("unterminated quoted string")

// tokenize splits a rule specification the way iptables-restore does: words are
// separated by spaces or tabs; a double quote opens a quoted section in which a
// backslash escapes the next character; the closing quote ends the word.
func tokenize(s string) ([]token, error) {
	var (
		toks    []token
		buf     strings.Builder
		inTok   bool
		quoted  bool
		inQuote bool
		escaped bool
	)
	flush := func() {
		toks = append(toks, token{text: buf.String(), quoted: quoted})
		buf.Reset()
		inTok, quoted = false, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			switch {
			case escaped:
				buf.WriteByte(c)
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inQuote = false
				flush()
			default:
				buf.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"':
			inQuote, inTok, quoted = true, true, true
		case ' ', '\t':
			if inTok {
				flush()
			}
		default:
			buf.WriteByte(c)
			inTok = true
		}
	}
	if inQuote {
		return nil, errUnterminatedQuote
	}
	if inTok {
		flush()
	}
	return toks, nil
}

// saveString quotes s exactly like xtables_save_string: bare when it consists only of
// letters, digits, '_' and '-', otherwise double-quoted with double quotes, backslashes
// and single quotes backslash-escaped.
func saveString(s string) string {
	s = sanitize(s)
	plain := s != ""
	for i := 0; i < len(s) && plain; i++ {
		plain = isAlnum(s[i]) || s[i] == '_' || s[i] == '-'
	}
	if plain {
		return s
	}
	return quote(s)
}

func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == '"' || c == '\\' || c == '\'' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
	return b.String()
}

// renderArg prints a non-free-text word: bare when it cannot be mistaken for syntax,
// quoted otherwise. Validated arguments are always bare; quoting is defence in depth.
func renderArg(s string) string {
	s = sanitize(s)
	if s == "" || s == "!" || strings.ContainsAny(s, " \t\"\\'") {
		return quote(s)
	}
	return s
}

// isUnsafeByte reports control characters other than tab.
func isUnsafeByte(c byte) bool { return (c < 0x20 && c != '\t') || c == 0x7f }

// sanitize replaces control characters and invalid UTF-8 with U+FFFD so that rendered
// text can never contain a line break or NUL, even for unvalidated input.
func sanitize(s string) string {
	clean := true
	for i := 0; i < len(s); i++ {
		if isUnsafeByte(s[i]) {
			clean = false
			break
		}
	}
	if clean && utf8.ValidString(s) {
		return s
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	return strings.Map(func(r rune) rune {
		if r < 0x80 && isUnsafeByte(byte(r)) { //nolint:gosec // r < 0x80 fits in a byte
			return '\uFFFD'
		}
		return r
	}, s)
}
