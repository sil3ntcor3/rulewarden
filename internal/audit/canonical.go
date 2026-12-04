package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// HashSize is the size of an event hash (SHA-256).
const HashSize = sha256.Size

// genesisHash returns the prev_hash of the first event: 32 zero bytes.
func genesisHash() []byte { return make([]byte, HashSize) }

// redacted replaces sensitive values in details.
const redacted = "[REDACTED]"

// sensitiveKeyParts are matched against detail keys after lower-casing and removing
// everything but letters and digits.
var sensitiveKeyParts = []string{
	"password", "passwd", "passphrase", "secret", "totp", "token", "recoverycode",
	"cookie", "apikey", "privatekey",
}

// isSensitiveKey reports whether a details key may carry a secret.
func isSensitiveKey(k string) bool {
	var b strings.Builder
	for _, r := range strings.ToLower(k) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	norm := b.String()
	for _, p := range sensitiveKeyParts {
		if strings.Contains(norm, p) {
			return true
		}
	}
	return false
}

// normalizeTimes converts time.Time values inside maps and slices to RFC 3339 nano UTC
// strings, so callers can pass times in any zone and still get canonical output.
func normalizeTimes(v any) any {
	switch x := v.(type) {
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano)
	case *time.Time:
		if x == nil {
			return nil
		}
		return x.UTC().Format(time.RFC3339Nano)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = normalizeTimes(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = normalizeTimes(e)
		}
		return out
	}
	return v
}

// redact replaces the values of sensitive keys anywhere in a decoded JSON tree. It returns
// the redacted key paths.
func redact(v any, path string, found *[]string) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			p := k
			if path != "" {
				p = path + "." + k
			}
			if isSensitiveKey(k) {
				x[k] = redacted
				*found = append(*found, p)
				continue
			}
			x[k] = redact(e, p, found)
		}
	case []any:
		for i, e := range x {
			x[i] = redact(e, path, found)
		}
	}
	return v
}

// decodeJSON parses b preserving numbers exactly.
func decodeJSON(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("audit: trailing data after JSON value")
	}
	return v, nil
}

// canonicalJSON encodes v with sorted object keys, no insignificant whitespace and no
// HTML escaping. v must be built from maps, slices, strings, json.Number, numbers, bools
// and nil (encoding/json sorts map keys).
func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// canonicalDetails turns caller-supplied details into the canonical stored form and
// reports which keys were redacted. nil details become {}.
func canonicalDetails(details map[string]any) (json.RawMessage, []string, error) {
	if details == nil {
		return json.RawMessage(`{}`), nil, nil
	}
	raw, err := json.Marshal(normalizeTimes(details))
	if err != nil {
		return nil, nil, fmt.Errorf("audit: encode details: %w", err)
	}
	tree, err := decodeJSON(raw)
	if err != nil {
		return nil, nil, err
	}
	var found []string
	tree = redact(tree, "", &found)
	out, err := canonicalJSON(tree)
	return out, found, err
}

// canonicalEvent is the hashed form of a record: every field except prev_hash and hash.
func canonicalEvent(r Record) ([]byte, error) {
	details := any(map[string]any{})
	if len(r.Details) > 0 {
		var err error
		if details, err = decodeJSON(r.Details); err != nil {
			return nil, fmt.Errorf("audit: event %d details: %w", r.ID, err)
		}
	}
	return canonicalJSON(map[string]any{
		"id":         r.ID,
		"ts":         r.TS.UTC().Format(time.RFC3339Nano),
		"actor_id":   r.ActorID,
		"actor_name": r.ActorName,
		"actor_ip":   r.ActorIP,
		"session":    r.Session,
		"type":       string(r.Type),
		"target":     r.Target,
		"details":    details,
	})
}

// computeHash returns SHA-256(prev || canonical_json(r without hashes)).
func computeHash(prev []byte, r Record) ([]byte, error) {
	c, err := canonicalEvent(r)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(prev)
	h.Write(c)
	return h.Sum(nil), nil
}
