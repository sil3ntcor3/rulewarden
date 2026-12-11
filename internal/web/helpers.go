package web

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sil3ntcor3/rulewarden/internal/diff"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// maxFlash is the longest flash message, in bytes, that flashDecode accepts.
const maxFlash = 500

func flashEncode(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// flashFit returns prefix+body+suffix, with body cut short (at a rune boundary, ending in
// "…") so the whole stays within maxFlash bytes.
func flashFit(prefix, body, suffix string) string {
	const ellipsis = "…"
	room := maxFlash - len(prefix) - len(suffix)
	if len(body) > room {
		cut := max(room-len(ellipsis), 0)
		for cut > 0 && !utf8.RuneStart(body[cut]) {
			cut--
		}
		body = body[:cut] + ellipsis
	}
	return prefix + body + suffix
}

func flashDecode(s string) string {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || !utf8.Valid(b) || len(b) > maxFlash {
		return ""
	}
	return string(b)
}

// statusLabel words a version status the way the UI spec does.
func statusLabel(s store.VersionStatus) string {
	switch s {
	case store.StatusConfirmed:
		return "confirmed ✓"
	case store.StatusRolledBack:
		return "rolled back ↩"
	case store.StatusFailed:
		return "failed ✗"
	case store.StatusPending:
		return "pending ⏱"
	}
	return string(s)
}

var funcs = template.FuncMap{
	"statusLabel": statusLabel,
	"abbr":        abbr,
	"ago":         ago,
	"hhmm":        hhmm,
	"ts":          func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") },
	"add":         func(a, b int) int { return a + b },
	"has":         func(l []string, v string) bool { return slices.Contains(l, v) },
	"pretty": func(b []byte) string {
		var buf bytes.Buffer
		if json.Indent(&buf, b, "", "  ") != nil {
			return string(b)
		}
		return buf.String()
	},
	"join":  strings.Join,
	"ticks": ticks,
	"svcLabel": func(s string) string {
		return map[string]string{"ssh": "SSH (22/tcp)", "http": "HTTP (80/tcp)", "https": "HTTPS (443/tcp)",
			"dns": "DNS (53 tcp+udp)", "wireguard": "WireGuard (51820/udp)", "custom": "Custom"}[s]
	},
	"dirLabel": func(s string) string {
		return map[string]string{"in": "Incoming", "out": "Outgoing", "both": "Both", "forward": "Forwarded through this host"}[s]
	},
	"itemsSeen": func(items []driftItemView, seen map[string]time.Time, canRepair bool) itemsSeen {
		return itemsSeen{items, seen, canRepair}
	},
	"lines":      func(s string) []string { return strings.Split(strings.TrimRight(s, "\n"), "\n") },
	"lower":      strings.ToLower,
	"upper":      strings.ToUpper,
	"hasPrefix":  strings.HasPrefix,
	"trimPrefix": strings.TrimPrefix,
	"rule":       rules.RenderRule,
	"line":       func(chain string, r *rules.Rule) string { return "-A " + chain + " " + rules.RenderRule(r) },
	"contains": func(list []string, s string) bool {
		for _, x := range list {
			if x == s {
				return true
			}
		}
		return false
	},
	"dataPNG": func(b []byte) template.URL {
		// Only ever called with PNG bytes produced by the server (TOTP QR code).
		return template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(b)) //nolint:gosec // base64 of server-generated PNG bytes
	},
	"verdictClass": func(v string) string {
		switch v {
		case "ACCEPT", "DROP", "REJECT", "UNKNOWN", "RETURN", "LOG":
			return "v-" + v
		}
		return "v-jump"
	},
	"counts": func(c diff.Chain) string {
		a, r, m, mv := c.Counts()
		var parts []string
		for _, p := range []struct {
			n    int
			word string
		}{{a, "added"}, {r, "removed"}, {m, "modified"}, {mv, "moved"}} {
			if p.n > 0 {
				parts = append(parts, strconv.Itoa(p.n)+" "+p.word)
			}
		}
		return strings.Join(parts, ", ")
	},
	"seconds": func(d time.Duration) int { return int(d / time.Second) },
	"list":    func(v ...string) []string { return v },
	"dict": func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			if k, ok := kv[i].(string); ok {
				m[k] = kv[i+1]
			}
		}
		return m
	},
}

// abbr formats counters: 12.4k, 3.1M.
func abbr(n uint64) string {
	switch {
	case n >= 1_000_000_000:
		return fmt.Sprintf("%.1fG", float64(n)/1e9)
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 10_000:
		return fmt.Sprintf("%.1fk", float64(n)/1e3)
	}
	return strconv.FormatUint(n, 10)
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}

func formInt(r *http.Request, key string, def int) int {
	v := strings.TrimSpace(r.PostFormValue(key))
	if v == "" {
		v = strings.TrimSpace(r.URL.Query().Get(key))
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func pathInt(r *http.Request, key string) (int, bool) {
	n, err := strconv.Atoi(r.PathValue(key))
	return n, err == nil
}

var knownTables = []string{"filter", "nat", "mangle", "raw"}

func validTable(t string) bool {
	for _, k := range knownTables {
		if k == t {
			return true
		}
	}
	return false
}
