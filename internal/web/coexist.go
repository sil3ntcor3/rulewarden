package web

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// ufw and firewalld (docs/superpowers/specs/2026-12-10-coexistence-design.md §4): while one of
// them is active every page shows a banner, and applies are refused until an admin
// acknowledges it. An acknowledgement is dropped once the tool has been absent for
// ackDropScans consecutive drift scans, so a later re-enable asks again but a reload (which
// deletes and recreates its chains) doesn't. The gate is web's alone; the executor doesn't
// enforce it.
const (
	settingCoexAck = "coexistence.ack"
	ackDropScans   = 3
	ackGateText    = "An admin must acknowledge this on the Coexistence page before changes can be applied."
)

// conflictText is each tool's red banner text (ADR-0005 §6). Text in backticks is a command.
var conflictText = map[string]string{
	"ufw":       "ufw is managing this firewall. Running `ufw reload`, `ufw enable` or `ufw disable` rewrites its chains and can conflict with rulewarden. Pick one tool for INPUT rules.",
	"firewalld": "firewalld is managing this firewall. A firewalld reload can reset policies and flush iptables rules on some versions. Pick one tool.",
}

// coexAck is one tool's acknowledgement. Absent counts the consecutive drift scans that did
// not see the tool.
type coexAck struct {
	By     string    `json:"by"`
	At     time.Time `json:"at"`
	Absent int       `json:"absent"`
}

// conflictBanner is an active tool shown in the layout (red until acknowledged, then amber).
type conflictBanner struct {
	Tool, Text string
	Acked      bool
	By         string
	At         time.Time
}

// conflictCache holds the tools owners.Conflicts found in the newest live state, for pages
// that don't load live state themselves.
type conflictCache struct {
	mu    sync.Mutex
	tools []string
}

func (c *conflictCache) set(tools []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tools = slices.Clone(tools)
}

func (c *conflictCache) get() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.tools)
}

// coexAcks returns the stored acknowledgements by tool.
func (s *Server) coexAcks(ctx context.Context) map[string]coexAck {
	m := map[string]coexAck{}
	if err := s.Store.GetSetting(ctx, settingCoexAck, &m); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.Log.Warn("cannot read coexistence acknowledgements", "err", err)
	}
	if m == nil {
		m = map[string]coexAck{}
	}
	return m
}

// conflictBanners pairs the active tools with their acknowledgements.
func (s *Server) conflictBanners(ctx context.Context, active []string) []conflictBanner {
	if len(active) == 0 {
		return nil
	}
	acks := s.coexAcks(ctx)
	out := make([]conflictBanner, 0, len(active))
	for _, tool := range active {
		b := conflictBanner{Tool: tool, Text: conflictText[tool]}
		if a, ok := acks[tool]; ok {
			b.Acked, b.By, b.At = true, a.By, a.At
		}
		out = append(out, b)
	}
	return out
}

// unackedConflicts returns the banners of the active tools nobody has acknowledged: while
// there are any, drafts can't be applied.
func (s *Server) unackedConflicts(ctx context.Context, active []string) []conflictBanner {
	var out []conflictBanner
	for _, b := range s.conflictBanners(ctx, active) {
		if !b.Acked {
			out = append(out, b)
		}
	}
	return out
}

// trackAcks updates the acknowledgements after a drift scan saw the active tools: a tool seen
// resets its absent count, a tool not seen counts one more, and ackDropScans in a row drop
// its acknowledgement. The caller holds s.reconcile.
func (s *Server) trackAcks(ctx context.Context, active []string) {
	s.ackMu.Lock()
	defer s.ackMu.Unlock()
	acks := s.coexAcks(ctx)
	changed := false
	var dropped []string
	for tool, a := range acks {
		switch {
		case slices.Contains(active, tool):
			if a.Absent == 0 {
				continue
			}
			a.Absent = 0
			acks[tool] = a
		case a.Absent+1 >= ackDropScans:
			delete(acks, tool)
			dropped = append(dropped, tool)
		default:
			a.Absent++
			acks[tool] = a
		}
		changed = true
	}
	if !changed {
		return
	}
	if err := s.Store.SetSetting(ctx, settingCoexAck, acks, 0); err != nil {
		s.Log.Warn("cannot store coexistence acknowledgements", "err", err)
		return
	}
	slices.Sort(dropped)
	for _, tool := range dropped {
		s.auditEvent(ctx, audit.Event{ActorName: "drift-scan", Type: audit.SettingsChanged, Target: settingCoexAck,
			Details: map[string]any{"tool": tool, "old": "acknowledged", "new": "dropped",
				"reason": "not seen in 3 consecutive drift scans"}})
	}
}

// coexAckSet acknowledges an active ufw or firewalld (admin, step-up).
func (s *Server) coexAckSet(w http.ResponseWriter, r *http.Request) {
	if !s.steppedUp(w, r, "/coexistence") {
		return
	}
	tool := strings.TrimSpace(r.PostFormValue("tool"))
	ls, err := s.live(r.Context(), false)
	if err != nil {
		redirectFlash(w, r, "/coexistence", "Can't read the live ruleset, so nothing was acknowledged.")
		return
	}
	if _, known := conflictText[tool]; !known || !slices.Contains(ls.ToolConflicts, tool) {
		redirectFlash(w, r, "/coexistence", "That tool isn't active on this host, so there is nothing to acknowledge.")
		return
	}
	s.ackMu.Lock()
	defer s.ackMu.Unlock()
	acks := s.coexAcks(r.Context())
	if _, ok := acks[tool]; ok {
		redirectFlash(w, r, "/coexistence", tool+" is already acknowledged.")
		return
	}
	sc := sess(r)
	acks[tool] = coexAck{By: sc.User.Username, At: time.Now().UTC()}
	if err := s.Store.SetSetting(r.Context(), settingCoexAck, acks, sc.User.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, audit.SettingsChanged, settingCoexAck, map[string]any{"tool": tool, "new": "acknowledged"})
	redirectFlash(w, r, "/coexistence", tool+" acknowledged. Drafts can be applied while it is active; the banner stays as a reminder.")
}

// ticks renders text with `quoted` parts as <code>.
func ticks(text string) template.HTML {
	parts := strings.Split(template.HTMLEscapeString(text), "`")
	var b strings.Builder
	for i, p := range parts {
		if i%2 == 1 && i < len(parts)-1 {
			b.WriteString("<code>" + p + "</code>")
		} else {
			if i%2 == 1 {
				b.WriteString("`")
			}
			b.WriteString(p)
		}
	}
	return template.HTML(b.String()) //nolint:gosec // escaped above; only <code> is added
}
