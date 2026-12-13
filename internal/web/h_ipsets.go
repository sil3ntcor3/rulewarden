package web

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/auth"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

type setRow struct {
	Name, Hash, Change string
	Set                rules.IPSet
	Uses               []string
}

type setsPage struct {
	Rows                   []setRow
	Addresses, Foreign     []string
	Editable, Editing      bool
	Name, Kind, Hash, Text string
	Selected               []string
	Error, Warning         string
}

func setUses(rs *rules.Ruleset) map[string][]string {
	uses := map[string][]string{}
	for _, name := range rs.IPSets.Names() {
		if s := rs.IPSets[name]; s.Type == rules.SetList {
			for _, v := range s.Members {
				uses[v] = append(uses[v], strings.TrimPrefix(name, rules.IPSetPrefix))
			}
		}
	}
	for _, t := range rs.Tables {
		for _, c := range t.Chains {
			for i, r := range c.Rules {
				for _, name := range rules.SetReferences(r) {
					uses[name] = append(uses[name], fmt.Sprintf("%s/%s #%d", t.Name, c.Name, i+1))
				}
			}
		}
	}
	return uses
}

// Both the list and the rule editor see the same draft, including sets that
// have never been applied. A viewer always sees the live inventory.
func (s *Server) ipsets(w http.ResponseWriter, r *http.Request) {
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live IP sets. Check the executor log.")
		return
	}
	sc := sess(r)
	d, err := s.loadDraft(r.Context(), sc.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	operator := sc.Role.AtLeast(auth.RoleOperator)
	p := setsPage{Foreign: ls.Snapshot.ForeignSets, Warning: ls.Snapshot.IPSetError}
	view := ls.RS
	if operator && ls.Status.Pending == nil {
		p.Editable = !ls.Status.ReadOnly
		var issues []rules.Issue
		view, issues = s.classifyDraft(ls, d.ChangeSet)
		for _, is := range issues {
			if strings.HasPrefix(is.Path, "conflict:ipset/") {
				p.Editable = false
				p.Warning = "Your draft is out of date. Rebase it on the Draft page before editing sets."
			}
		}
	}
	sets := view.IPSets
	uses := setUses(view)
	for _, name := range sets.Names() {
		row := setRow{Name: strings.TrimPrefix(name, rules.IPSetPrefix), Hash: sets.Hash(name), Set: sets[name], Uses: uses[name]}
		if old := ls.RS.IPSets.Hash(name); old == "" {
			row.Change = "New"
		} else if old != row.Hash {
			row.Change = "Edited"
		}
		if row.Set.Type == rules.AddressSet {
			p.Addresses = append(p.Addresses, name)
		}
		p.Rows = append(p.Rows, row)
	}
	for _, ch := range d.ChangeSet.IPSets {
		if p.Editable && ch.Desired == nil {
			p.Rows = append(p.Rows, setRow{Name: strings.TrimPrefix(ch.Name, rules.IPSetPrefix), Change: "Deleted", Set: ls.RS.IPSets[ch.Name]})
		}
	}
	render := func(status int) { s.render(w, r, status, "ipsets", "IP sets", p) }
	if r.Method == http.MethodGet {
		if p.Editable {
			if name := r.URL.Query().Get("edit"); name != "" {
				key := rules.IPSetPrefix + name
				set, ok := sets[key]
				if !ok {
					s.fail(w, r, http.StatusNotFound, "IP set not found.")
					return
				}
				p.Name, p.Kind, p.Editing, p.Hash = name, set.Type, true, sets.Hash(key)
				p.Text, p.Selected = strings.Join(set.Members, "\n"), set.Members
			} else if r.URL.Query().Get("new") == "group" {
				p.Kind = rules.SetList
			} else if r.URL.Query().Get("new") == "address" {
				p.Kind = rules.AddressSet
			}
		}
		render(http.StatusOK)
		return
	}
	if !p.Editable {
		s.fail(w, r, http.StatusConflict, "Check the current apply, draft and IP set status before editing.")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "Could not read all entries.")
		return
	}
	p.Name, p.Kind, p.Hash = strings.TrimSpace(r.PostFormValue("name")), r.PostFormValue("kind"), r.PostFormValue("hash")
	p.Text, p.Selected = r.PostFormValue("entries"), r.PostForm["member"]
	p.Editing = p.Hash != ""
	key := rules.IPSetPrefix + p.Name
	invalid := func(msg string) { p.Error = msg; render(http.StatusUnprocessableEntity) }
	if !rules.ManagedSet(key) {
		invalid("Use 1–25 letters, numbers, dots, underscores or hyphens. Start with a letter, number or underscore.")
		return
	}
	if sets.Hash(key) != p.Hash {
		if !p.Editing {
			invalid("That name is already in use.")
			return
		}
		s.fail(w, r, http.StatusConflict, "This set changed. Reload IP sets and review the new members.")
		return
	}
	next := sets.Clone()
	switch r.PostFormValue("action") {
	case "delete":
		if !p.Editing || len(uses[key]) > 0 {
			invalid("Remove references to this set before deleting it.")
			return
		}
		delete(next, key)
	case "undo":
		if old, ok := ls.RS.IPSets[key]; ok {
			next[key] = old
		} else {
			if len(uses[key]) > 0 {
				invalid("Remove references to this set first.")
				return
			}
			delete(next, key)
		}
	case "save":
		entries := p.Selected
		if p.Kind == rules.AddressSet {
			entries = strings.FieldsFunc(p.Text, func(c rune) bool { return c == ',' || c == '\n' || c == '\r' || c == ' ' || c == '\t' })
		}
		set, err := rules.NewIPSet(p.Kind, entries)
		if err != nil {
			invalid(err.Error())
			return
		}
		if old, ok := ls.RS.IPSets[key]; ok && old.Type != set.Type {
			invalid("Choose another name to create a different type of set.")
			return
		}
		next[key] = set
	default:
		invalid("Choose an action.")
		return
	}
	if err := next.Validate(); err != nil {
		invalid(err.Error())
		return
	}
	d.ChangeSet.IPSets = ls.RS.IPSets.ChangesTo(next)
	s.commit(w, r, d, "/ipsets", "Draft updated. Review and apply it to change the host.")
}
