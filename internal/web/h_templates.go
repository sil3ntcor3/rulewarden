package web

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// Template pages (spec §4.5): the list, using a template, and creating, editing and deleting
// user templates.

type templatesPage struct {
	Templates    []ruleTemplate
	Broken       []string // templates that can't be read
	Table, Chain string   // passed on to Use when coming from a chain page
}

func (s *Server) loadTemplates(r *http.Request) ([]ruleTemplate, []string, error) {
	list, err := s.Store.ListTemplates(r.Context())
	if err != nil {
		return nil, nil, err
	}
	var out []ruleTemplate
	var broken []string
	for _, st := range list {
		t, err := templateFromStore(st)
		if err != nil {
			broken = append(broken, st.Name)
			continue
		}
		out = append(out, t)
	}
	return out, broken, nil
}

func (s *Server) templatesIndex(w http.ResponseWriter, r *http.Request) {
	list, broken, err := s.loadTemplates(r)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	q := r.URL.Query()
	s.render(w, r, http.StatusOK, "templates", "Templates", templatesPage{Templates: list, Broken: broken, Table: q.Get("table"), Chain: q.Get("chain")})
}

// templateByID loads the template named by the {id} path value, writing the error page
// itself when it can't.
func (s *Server) templateByID(w http.ResponseWriter, r *http.Request) (ruleTemplate, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, "No such template.")
		return ruleTemplate{}, false
	}
	return s.templateWithID(w, r, id)
}

func (s *Server) templateWithID(w http.ResponseWriter, r *http.Request, id int64) (ruleTemplate, bool) {
	st, err := s.Store.GetTemplate(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.fail(w, r, http.StatusNotFound, "No such template.")
		return ruleTemplate{}, false
	}
	if err != nil {
		s.internal(w, r, err)
		return ruleTemplate{}, false
	}
	t, err := templateFromStore(st)
	if err != nil {
		s.internal(w, r, err)
		return ruleTemplate{}, false
	}
	return t, true
}

// --- using a template ---

type templateUsePage struct {
	T        ruleTemplate
	Values   map[string]string
	Chains   []string
	Chain    string
	Pos      string // top, bottom, before
	BeforeN  string
	PolicyOn bool
	Info     []string
	Errs     map[string]string
	ErrList  []string
	Preview  []string // "-A CHAIN ..." lines
	Notes    []string
	Issues   []rules.Issue
}

// targetChains are the chains of table a template may go to: the editable chains of the
// draft, plus the template's default chain when the draft doesn't have it yet.
func targetChains(view *rules.Ruleset, ls *liveState, t ruleTemplate) []string {
	var out []string
	if tb := view.Table(t.Schema.Table); tb != nil {
		for _, c := range tb.Chains {
			if ls.editable(c.Owner) {
				out = append(out, c.Name)
			}
		}
	}
	if !slices.Contains(out, t.Schema.Chain) {
		out = append([]string{t.Schema.Chain}, out...)
	}
	return out
}

func (s *Server) templateUse(w http.ResponseWriter, r *http.Request) {
	t, ok := s.templateByID(w, r)
	if !ok {
		return
	}
	sc := sess(r)
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return
	}
	d, err := s.loadDraft(r.Context(), sc.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	view, _ := s.classifyDraft(ls, d.ChangeSet)
	if view == nil {
		view = ls.RS
	}
	p := templateUsePage{T: t, Values: map[string]string{}, Chains: targetChains(view, ls, t), Chain: t.Schema.Chain,
		Pos: "bottom", Errs: map[string]string{}}
	if r.Method == http.MethodGet {
		for _, pm := range t.Schema.Params {
			p.Values[pm.Name] = pm.Default
		}
		if c := r.URL.Query().Get("chain"); slices.Contains(p.Chains, c) && r.URL.Query().Get("table") == t.Schema.Table {
			p.Chain = c
		}
		p.PolicyOn = t.Schema.Policy != ""
		s.render(w, r, http.StatusOK, "template_use", t.Name, p)
		return
	}
	for _, pm := range t.Schema.Params {
		p.Values[pm.Name] = strings.TrimSpace(r.PostFormValue("p_" + pm.Name))
	}
	// The chain must be one the page offered.
	if i := slices.Index(p.Chains, r.PostFormValue("chain")); i >= 0 {
		p.Chain = p.Chains[i]
	} else {
		p.Errs["chain"] = "Choose one of the offered chains"
	}
	p.Pos, p.BeforeN = r.PostFormValue("pos"), strings.TrimSpace(r.PostFormValue("before_n"))
	p.PolicyOn = t.Schema.Policy != "" && r.PostFormValue("policy") == "1"
	tgt := tplTarget{Table: t.Schema.Table, Chain: p.Chain}
	switch p.Pos {
	case "top":
		tgt.Pos = 0
	case "bottom":
		tgt.Pos = -1
	case "before":
		n, err := strconv.Atoi(p.BeforeN)
		if err != nil || n < 1 {
			p.Errs["before_n"] = "Enter a rule number (1 or more)"
		}
		tgt.Pos = n
	default:
		p.Errs["pos"] = "Choose where the rules go"
	}
	if p.PolicyOn {
		// The policy was written for the template's own built-in chain; it never follows the
		// rules to another one (Baseline host's DROP on OUTPUT would cut the host off).
		if b := t.PolicyChain(); builtinOf(t.Schema.Table, p.Chain) == b {
			tgt.Policy = t.Schema.Policy
		} else {
			p.Info = append(p.Info, "The suggested "+t.Schema.Policy+" policy is for "+t.Schema.Table+"/"+b+", so it is not applied when the rules go to "+p.Chain+".")
		}
	}
	rs, errs := t.render(p.Values, p.Chain)
	for _, e := range errs {
		p.Errs[e.Field] = e.Msg
		p.ErrList = append(p.ErrList, e.Msg)
	}
	for f, m := range p.Errs {
		if f == "pos" || f == "before_n" || f == "chain" {
			p.ErrList = append(p.ErrList, m)
		}
	}
	if len(p.Errs) > 0 {
		s.render(w, r, http.StatusUnprocessableEntity, "template_use", t.Name, p)
		return
	}
	cs := d.ChangeSet
	cs.Changes = slices.Clone(cs.Changes) // draft ops replace changes, never mutate their chains
	notes, err := applyTemplate(ls.RS, &cs, view, ls.editable, tgt, rs)
	if err != nil {
		p.ErrList = append(p.ErrList, "The rules can't be added to your draft: "+err.Error())
		s.render(w, r, http.StatusConflict, "template_use", t.Name, p)
		return
	}
	for _, rule := range rs {
		p.Preview = append(p.Preview, "-A "+p.Chain+" "+rules.RenderRule(rule))
	}
	p.Notes = notes
	_, p.Issues = s.classifyDraft(ls, cs)
	if r.PostFormValue("do") != "add" {
		s.render(w, r, http.StatusOK, "template_use", t.Name, p)
		return
	}
	d.ChangeSet = cs
	if err := s.saveDraft(r.Context(), d); err != nil {
		s.internal(w, r, err)
		return
	}
	// Like the wizards' "Add to draft", go to the draft: the redirect target stays a fixed path.
	redirectFlash(w, r, "/draft", t.Name+": "+plural(len(rs), "rule")+" added to your draft. Review it and apply as usual.")
}

// --- creating and editing user templates ---

type templateEditPage struct {
	T       ruleTemplate
	Params  []tplParam // the declared parameters plus blank rows
	Rules   string
	Action  string
	Errs    map[string]string
	ErrList []string
}

func (s *Server) renderTemplateEdit(w http.ResponseWriter, r *http.Request, status int, t ruleTemplate, errs []fieldErr) {
	p := templateEditPage{T: t, Rules: strings.Join(t.Rules, "\n"), Action: "/templates", Errs: map[string]string{}}
	if t.ID != 0 {
		p.Action = "/templates/" + strconv.FormatInt(t.ID, 10)
	}
	p.Params = append(slices.Clone(t.Schema.Params), tplParam{Type: "cidr"}, tplParam{Type: "port"}, tplParam{Type: "text"})
	for _, e := range errs {
		if _, seen := p.Errs[e.Field]; !seen {
			p.Errs[e.Field] = e.Msg
		}
		p.ErrList = append(p.ErrList, e.Msg)
	}
	title := "New template"
	if t.ID != 0 {
		title = "Edit " + t.Name
	}
	s.render(w, r, status, "template_edit", title, p)
}

func parseTemplateForm(r *http.Request) ruleTemplate {
	_ = r.ParseForm()
	f := r.PostForm
	t := ruleTemplate{
		Name:        strings.TrimSpace(f.Get("name")),
		Description: strings.TrimSpace(f.Get("description")),
		Schema:      tplSchema{Table: f.Get("table"), Chain: strings.TrimSpace(f.Get("chain")), Policy: f.Get("policy")},
	}
	for _, line := range strings.Split(f.Get("rules"), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			t.Rules = append(t.Rules, line)
		}
	}
	names, types, labels, defaults := f["param_name"], f["param_type"], f["param_label"], f["param_default"]
	at := func(xs []string, i int) string {
		if i < len(xs) {
			return strings.TrimSpace(xs[i])
		}
		return ""
	}
	for i, n := range names {
		if n = strings.TrimSpace(n); n != "" {
			t.Schema.Params = append(t.Schema.Params, tplParam{Name: n, Type: at(types, i), Label: at(labels, i), Default: at(defaults, i)})
		}
	}
	return t
}

func (s *Server) templateNew(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	t := ruleTemplate{Schema: tplSchema{Table: "filter", Chain: "RW-INPUT"}}
	switch {
	case q.Get("from") != "":
		id, err := strconv.ParseInt(q.Get("from"), 10, 64)
		if err != nil {
			s.fail(w, r, http.StatusNotFound, "No such template.")
			return
		}
		src, ok := s.templateWithID(w, r, id)
		if !ok {
			return
		}
		t = src
		t.ID, t.Builtin, t.Name = 0, false, src.Name+" (copy)"
	case q.Get("table") != "" && q.Get("chain") != "":
		t.Schema.Table, t.Schema.Chain = q.Get("table"), q.Get("chain")
		ls, err := s.live(r.Context(), false)
		if err != nil {
			s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
			return
		}
		d, err := s.loadDraft(r.Context(), sess(r).User.ID)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		if c := DraftChain(ls.RS, &d.ChangeSet, t.Schema.Table, t.Schema.Chain); c != nil {
			for _, v := range q["rule"] {
				if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= len(c.Rules) {
					t.Rules = append(t.Rules, rules.RenderRule(c.Rules[n-1]))
				}
			}
		}
	}
	s.renderTemplateEdit(w, r, http.StatusOK, t, nil)
}

func (s *Server) templateCreate(w http.ResponseWriter, r *http.Request) {
	t := parseTemplateForm(r)
	if errs := t.check(); len(errs) > 0 {
		s.renderTemplateEdit(w, r, http.StatusUnprocessableEntity, t, errs)
		return
	}
	st, err := t.toStore()
	if err != nil {
		s.internal(w, r, err)
		return
	}
	st.CreatedBy = sess(r).User.ID
	created, err := s.Store.CreateTemplate(r.Context(), st)
	if errors.Is(err, store.ErrNameTaken) {
		s.renderTemplateEdit(w, r, http.StatusUnprocessableEntity, t, []fieldErr{{"name", "A template with this name already exists"}})
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.audit(r, audit.TemplateCreated, created.Name, map[string]any{"id": created.ID})
	redirectFlash(w, r, "/templates", "Template “"+created.Name+"” saved.")
}

func (s *Server) templateEdit(w http.ResponseWriter, r *http.Request) {
	t, ok := s.templateByID(w, r)
	if !ok {
		return
	}
	if t.Builtin {
		s.fail(w, r, http.StatusForbidden, "Built-in templates are read-only. Duplicate it to change it.")
		return
	}
	s.renderTemplateEdit(w, r, http.StatusOK, t, nil)
}

func (s *Server) templateUpdate(w http.ResponseWriter, r *http.Request) {
	old, ok := s.templateByID(w, r)
	if !ok {
		return
	}
	if old.Builtin {
		s.fail(w, r, http.StatusForbidden, "Built-in templates are read-only. Duplicate it to change it.")
		return
	}
	t := parseTemplateForm(r)
	t.ID = old.ID
	if errs := t.check(); len(errs) > 0 {
		s.renderTemplateEdit(w, r, http.StatusUnprocessableEntity, t, errs)
		return
	}
	st, err := t.toStore()
	if err != nil {
		s.internal(w, r, err)
		return
	}
	switch err := s.Store.UpdateTemplate(r.Context(), st); {
	case errors.Is(err, store.ErrNameTaken):
		s.renderTemplateEdit(w, r, http.StatusUnprocessableEntity, t, []fieldErr{{"name", "A template with this name already exists"}})
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	s.audit(r, audit.TemplateUpdated, t.Name, map[string]any{"id": t.ID})
	redirectFlash(w, r, "/templates", "Template “"+t.Name+"” saved.")
}

func (s *Server) templateDelete(w http.ResponseWriter, r *http.Request) {
	t, ok := s.templateByID(w, r)
	if !ok {
		return
	}
	switch err := s.Store.DeleteTemplate(r.Context(), t.ID); {
	case errors.Is(err, store.ErrBuiltinTemplate):
		s.fail(w, r, http.StatusForbidden, "Built-in templates are read-only.")
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	s.audit(r, audit.TemplateDeleted, t.Name, map[string]any{"id": t.ID})
	redirectFlash(w, r, "/templates", "Template “"+t.Name+"” deleted.")
}
