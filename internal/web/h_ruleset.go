package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/auth"
	"github.com/sil3ntcor3/rulewarden/internal/diff"
	"github.com/sil3ntcor3/rulewarden/internal/lockout"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// loadDraft returns the user's draft change set (empty if none).
func (s *Server) loadDraft(ctx context.Context, userID int64) (store.Draft, error) {
	d, err := s.Store.GetDraft(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return store.Draft{UserID: userID, ChangeSet: rules.ChangeSet{Family: rules.FamilyIPv4}}, nil
	}
	return d, err
}

func (s *Server) saveDraft(ctx context.Context, d store.Draft) error {
	if d.ChangeSet.Count() == 0 {
		err := s.Store.DeleteDraft(ctx, d.UserID)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	if d.ChangeSet.Family == "" {
		d.ChangeSet.Family = rules.FamilyIPv4
	}
	_, err := s.Store.SaveDraft(ctx, d.UserID, d.BaseVersionID, d.ChangeSet)
	return err
}

// ---- dashboard ----

type dashView struct {
	Policy     string
	Open       []string
	Tools      []string
	Native     []string
	NativeAt   time.Time // newest native table change, if under 24 h old
	Versions   []store.VersionSummary
	Events     any
	AllIfaces  bool
	DraftCount int
	RuleCount  int
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	v := dashView{AllIfaces: strings.HasPrefix(s.Cfg.Listen, "0.0.0.0:") || strings.HasPrefix(s.Cfg.Listen, ":")}
	if ls, err := s.live(r.Context(), false); err == nil {
		v.Policy, v.Open = exposure(ls.RS)
		v.Tools = ls.Tools
		for _, t := range ls.Snapshot.NativeTables {
			v.Native = append(v.Native, t.Family+" "+t.Name)
		}
		v.NativeAt = s.nativeChangedAt(r.Context())
		for _, t := range ls.RS.Tables {
			for _, c := range t.Chains {
				v.RuleCount += len(c.Rules)
			}
		}
	}
	if page, err := s.Store.ListVersions(r.Context(), store.VersionFilter{Limit: 5}); err == nil {
		v.Versions = page.Items
	}
	if d, err := s.loadDraft(r.Context(), sc.User.ID); err == nil {
		v.DraftCount = d.ChangeSet.Count()
	}
	if sc.Role.AtLeast(auth.RoleAdmin) {
		if p, err := s.Audit.List(r.Context(), auditFilter("auth", 5)); err == nil {
			v.Events = p.Records
		}
	}
	s.render(w, r, http.StatusOK, "dashboard", "Dashboard", v)
}

// ---- ruleset browser ----

func (s *Server) rulesetRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/ruleset/filter/INPUT", http.StatusSeeOther)
}

func (s *Server) tableView(w http.ResponseWriter, r *http.Request) {
	t := r.PathValue("table")
	if !validTable(t) {
		s.fail(w, r, http.StatusNotFound, "Unknown table.")
		return
	}
	first := map[string]string{"filter": "INPUT", "nat": "PREROUTING", "mangle": "PREROUTING", "raw": "PREROUTING"}[t]
	http.Redirect(w, r, "/ruleset/"+t+"/"+first, http.StatusSeeOther)
}

type rowView struct {
	Index    int // 1-based position in the draft chain; 0 for removed rows
	Kind     string
	Rule     *rules.Rule
	Sum      ruleSummary
	Line     string
	Owner    rules.Owner
	Editable bool
	Locked   bool
	Hook     string // RW chain this rule hooks, if any
	Runtime  bool   // edit to a tool-owned rule: runtime only
	Movable  bool   // shows "Move into rulewarden's chain" (unowned rule of a built-in chain)
	MoveWhy  string // why the item is disabled; "" when it can be used
}

type chainPage struct {
	Table       string
	Chain       string
	Tables      []string
	Groups      []chainGroup
	Live        *rules.Chain
	Draft       *rules.Chain
	Rows        []rowView
	Owner       rules.Owner
	Locked      bool
	CanEdit     bool
	IsNew       bool
	IsDeleted   bool
	Changed     bool
	Policy      string
	Counters    bool
	Native      int
	Issues      []rules.Issue
	DraftN      int
	JumpTargets []string
}

func (s *Server) chainView(w http.ResponseWriter, r *http.Request) {
	sc := sess(r)
	t, c := r.PathValue("table"), r.PathValue("chain")
	if !validTable(t) {
		s.fail(w, r, http.StatusNotFound, "Unknown table.")
		return
	}
	counters := r.URL.Query().Get("counters") == "1"
	ls, err := s.live(r.Context(), counters)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset: the executor is unreachable or returned an error.")
		s.Log.Error("live", "err", err)
		return
	}
	d, err := s.loadDraft(r.Context(), sc.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	drs, issues := s.classifyDraft(ls, d.ChangeSet)
	if drs == nil {
		drs = ls.RS
	}
	lc := ls.RS.Lookup(t, c)
	dc := DraftChain(ls.RS, &d.ChangeSet, t, c)
	if dcls := drs.Lookup(t, c); dcls != nil && dc != nil {
		dc = dcls // classified copy
	}
	if lc == nil && dc == nil {
		s.fail(w, r, http.StatusNotFound, "No chain "+c+" in table "+t+".")
		return
	}
	p := chainPage{Table: t, Chain: c, Tables: knownTables, Live: lc, Draft: dc, Counters: counters,
		Native: len(ls.Snapshot.NativeTables), DraftN: d.ChangeSet.Count()}
	// Chain list shows the draft view of the table so new chains appear.
	p.Groups = groupChains(drs.Table(t), ls.Unlocked)
	ref := dc
	if ref == nil {
		ref = lc
		p.IsDeleted = true
	}
	p.IsNew = lc == nil
	p.Owner = ref.Owner
	p.Policy = ref.Policy
	p.Locked = ref.Owner.Kind == rules.OwnerTool && !ls.Unlocked[ref.Owner.Name]
	p.CanEdit = sc.Role.AtLeast(auth.RoleOperator) && !p.Locked && !p.IsDeleted
	if dt := drs.Table(t); dt != nil {
		for _, ch := range dt.Chains {
			if !ch.Builtin && ch.Name != c {
				p.JumpTargets = append(p.JumpTargets, ch.Name)
			}
		}
	}
	for _, is := range issues {
		if strings.Contains(is.Path, t+"/"+c) {
			p.Issues = append(p.Issues, is)
		}
	}
	dd := diff.Chains(t, lc, dc)
	p.Changed = dd.Changed()
	for _, l := range dd.Lines {
		var rv rowView
		switch l.Kind {
		case diff.Removed:
			rv = rowView{Kind: "removed", Rule: lc.Rules[l.OldIndex-1]}
		default:
			rv = rowView{Index: l.NewIndex, Kind: string(l.Kind), Rule: dc.Rules[l.NewIndex-1]}
		}
		rv.Sum = summarize(rv.Rule)
		rv.Line = "-A " + c + " " + rules.RenderRule(rv.Rule)
		rv.Owner = rv.Rule.Owner
		rv.Locked = rv.Owner.Kind == rules.OwnerTool && !ls.Unlocked[rv.Owner.Name]
		rv.Editable = p.CanEdit && rv.Index > 0 && !rv.Locked
		rv.Runtime = rv.Owner.Kind == rules.OwnerTool && !rv.Locked
		if rv.Rule.Target != nil && strings.HasPrefix(rv.Rule.Target.Name, rules.ManagedPrefix) && !strings.HasPrefix(c, rules.ManagedPrefix) {
			rv.Hook = rv.Rule.Target.Name
		}
		if rv.Editable && dc.Builtin && rv.Hook == "" && rv.Owner.Kind != rules.OwnerTool && rv.Owner.Kind != rules.OwnerRulewarden {
			rv.Movable = true
			if err := MovableIntoManaged(dc, rv.Rule); err != nil {
				rv.MoveWhy = err.Error()
			}
		}
		p.Rows = append(p.Rows, rv)
	}
	s.render(w, r, http.StatusOK, "chain", t+" "+c, p)
}

func (s *Server) nftView(w http.ResponseWriter, r *http.Request) {
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return
	}
	s.render(w, r, http.StatusOK, "nft", "Native nftables tables", ls.Snapshot)
}

// ---- edits (all go to the user's draft) ----

// editCtx loads live + draft and checks that the chain may be edited.
func (s *Server) editCtx(w http.ResponseWriter, r *http.Request) (*liveState, store.Draft, string, string, bool) {
	sc := sess(r)
	t, c := r.PathValue("table"), r.PathValue("chain")
	if !validTable(t) {
		s.fail(w, r, http.StatusNotFound, "Unknown table.")
		return nil, store.Draft{}, "", "", false
	}
	ls, err := s.live(r.Context(), false)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Can't read the live ruleset.")
		return nil, store.Draft{}, "", "", false
	}
	d, err := s.loadDraft(r.Context(), sc.User.ID)
	if err != nil {
		s.internal(w, r, err)
		return nil, store.Draft{}, "", "", false
	}
	return ls, d, t, c, true
}

// chainOwner returns the owner of a chain in the draft (classified).
func (s *Server) chainOwner(ls *liveState, cs rules.ChangeSet, t, c string) rules.Owner {
	drs, _ := s.classifyDraft(ls, cs)
	if drs != nil {
		if ch := drs.Lookup(t, c); ch != nil {
			return ch.Owner
		}
	}
	if ch := ls.RS.Lookup(t, c); ch != nil {
		return ch.Owner
	}
	return rules.Owner{}
}

func lockedMsg(o rules.Owner) string {
	return "Owned by " + o.Name + ": read-only until an admin unlocks " + o.Name + "'s rules in Settings → Protection."
}

func chainURL(t, c string) string { return "/ruleset/" + url.PathEscape(t) + "/" + url.PathEscape(c) }

// ruleAt returns the draft rule at 1-based index n and checks its lock state.
func (s *Server) ruleAt(ls *liveState, d *store.Draft, t, c string, n int) (*rules.Rule, error) {
	dc := DraftChain(ls.RS, &d.ChangeSet, t, c)
	if dc == nil || n < 1 || n > len(dc.Rules) {
		return nil, errors.New("that rule no longer exists in your draft")
	}
	drs, _ := s.classifyDraft(ls, d.ChangeSet)
	r := dc.Rules[n-1]
	if drs != nil {
		if cc := drs.Lookup(t, c); cc != nil && n <= len(cc.Rules) {
			r = cc.Rules[n-1]
		}
	}
	if !ls.editable(r.Owner) {
		return nil, errors.New(lockedMsg(r.Owner))
	}
	return r, nil
}

func (s *Server) commit(w http.ResponseWriter, r *http.Request, d store.Draft, to, msg string) {
	if err := s.saveDraft(r.Context(), d); err != nil {
		s.internal(w, r, err)
		return
	}
	redirectFlash(w, r, to, msg)
}

func (s *Server) chainPolicy(w http.ResponseWriter, r *http.Request) {
	ls, d, t, c, ok := s.editCtx(w, r)
	if !ok {
		return
	}
	if err := SetPolicy(ls.RS, &d.ChangeSet, t, c, r.PostFormValue("policy")); err != nil {
		redirectFlash(w, r, chainURL(t, c), err.Error())
		return
	}
	s.commit(w, r, d, chainURL(t, c), "Policy change added to your draft. Review the lockout analysis before applying.")
}

func (s *Server) chainCreate(w http.ResponseWriter, r *http.Request) {
	ls, d, t, _, ok := s.editCtx(w, r)
	if !ok {
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	if err := CreateChain(ls.RS, &d.ChangeSet, t, name); err != nil {
		redirectFlash(w, r, "/ruleset/"+t, err.Error())
		return
	}
	if o := s.chainOwner(ls, d.ChangeSet, t, name); !ls.editable(o) {
		redirectFlash(w, r, "/ruleset/"+t, "The name "+name+" belongs to "+o.Name+", whose chains are locked.")
		return
	}
	s.commit(w, r, d, chainURL(t, name), "Chain "+name+" will be created when you apply. It does nothing until a rule jumps to it.")
}

func (s *Server) chainDelete(w http.ResponseWriter, r *http.Request) {
	ls, d, t, c, ok := s.editCtx(w, r)
	if !ok {
		return
	}
	if o := s.chainOwner(ls, d.ChangeSet, t, c); !ls.editable(o) {
		redirectFlash(w, r, chainURL(t, c), lockedMsg(o))
		return
	}
	if err := DeleteChain(ls.RS, &d.ChangeSet, t, c); err != nil {
		redirectFlash(w, r, chainURL(t, c), err.Error())
		return
	}
	s.commit(w, r, d, "/ruleset/"+t, "Chain "+c+" will be deleted when you apply. Remove any rules that jump to it in the same draft.")
}

type editorPage struct {
	IPSets       []string
	Table, Chain string
	Form         ruleForm
	Errors       []fieldErr
	Preview      string
	Targets      []string
	RejectWith   []string
	States       []string
	JumpTargets  []string
	ChainLen     int
	Builtin      bool
	Runtime      bool
}

func (s *Server) editorPage(ls *liveState, d *store.Draft, t, c string, f ruleForm) editorPage {
	view, _ := s.classifyDraft(ls, d.ChangeSet)
	ep := editorPage{Table: t, Chain: c, Form: f, RejectWith: rejectWith, States: validStates, IPSets: view.IPSets.Names()}
	// Preserve a stale selection on validation errors. Falling back to a
	// blank address on resubmit would silently broaden the match.
	for _, name := range []string{f.SrcSet, f.DstSet} {
		if name != "" && !slices.Contains(ep.IPSets, name) {
			ep.IPSets = append(ep.IPSets, name)
		}
	}
	dc := DraftChain(ls.RS, &d.ChangeSet, t, c)
	if dc != nil {
		ep.ChainLen, ep.Builtin = len(dc.Rules), dc.Builtin
	}
	ep.Runtime = s.chainOwner(ls, d.ChangeSet, t, c).Kind == rules.OwnerTool
	for _, x := range formTargets {
		nat := x == "MASQUERADE" || x == "SNAT" || x == "DNAT" || x == "REDIRECT"
		if (t == "nat") == nat || x == "JUMP" || x == "RETURN" || (t == "nat" && x == "ACCEPT") || (t != "nat" && x == "LOG") {
			ep.Targets = append(ep.Targets, x)
		}
	}
	if dt := ls.RS.Table(t); dt != nil {
		for _, ch := range dt.Chains {
			if !ch.Builtin && ch.Name != c {
				ep.JumpTargets = append(ep.JumpTargets, ch.Name)
			}
		}
	}
	for _, ch := range d.ChangeSet.Changes {
		if ch.Table == t && ch.Op == rules.OpCreate && ch.Chain != c {
			ep.JumpTargets = append(ep.JumpTargets, ch.Chain)
		}
	}
	return ep
}

func (s *Server) ruleNew(w http.ResponseWriter, r *http.Request) {
	ls, d, t, c, ok := s.editCtx(w, r)
	if !ok {
		return
	}
	if o := s.chainOwner(ls, d.ChangeSet, t, c); !ls.editable(o) {
		s.fail(w, r, http.StatusForbidden, lockedMsg(o))
		return
	}
	f := ruleForm{Mode: "form", Target: "ACCEPT", Proto: "tcp", Position: formInt(r, "position", 0)}
	if t == "nat" {
		f.Target = "MASQUERADE"
		f.Proto = ""
	}
	s.render(w, r, http.StatusOK, "editor", "New rule in "+c, s.editorPage(ls, &d, t, c, f))
}

func (s *Server) ruleEdit(w http.ResponseWriter, r *http.Request) {
	ls, d, t, c, ok := s.editCtx(w, r)
	if !ok {
		return
	}
	n, _ := pathInt(r, "n")
	rule, err := s.ruleAt(ls, &d, t, c, n)
	if err != nil {
		redirectFlash(w, r, chainURL(t, c), err.Error())
		return
	}
	f := formFromRule(rule)
	f.Index, f.Position = n, n
	ep := s.editorPage(ls, &d, t, c, f)
	ep.Preview = "-A " + c + " " + rules.RenderRule(rule)
	s.render(w, r, http.StatusOK, "editor", "Edit rule "+strconv.Itoa(n)+" in "+c, ep)
}

// rulePreview validates the form and returns the canonical line (htmx partial).
func (s *Server) rulePreview(w http.ResponseWriter, r *http.Request) {
	t, c := r.PathValue("table"), r.PathValue("chain")
	if !validTable(t) {
		http.Error(w, "unknown table", http.StatusNotFound)
		return
	}
	f := parseRuleForm(r)
	_, line, errs := f.buildRule(t, c)
	data := map[string]any{"Chain": c, "Line": line, "Errors": errs}
	t2 := s.pages["editor"]
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t2.ExecuteTemplate(w, "preview", data); err != nil {
		s.Log.Error("preview", "err", err)
	}
}

func (s *Server) ruleSave(w http.ResponseWriter, r *http.Request) {
	ls, d, t, c, ok := s.editCtx(w, r)
	if !ok {
		return
	}
	if o := s.chainOwner(ls, d.ChangeSet, t, c); !ls.editable(o) {
		s.fail(w, r, http.StatusForbidden, lockedMsg(o))
		return
	}
	f := parseRuleForm(r)
	rule, line, errs := f.buildRule(t, c)
	if len(errs) == 0 && len(rules.SetReferences(rule)) > 0 {
		view, _ := s.classifyDraft(ls, d.ChangeSet)
		for _, name := range rules.SetReferences(rule) {
			if _, ok := view.IPSets[name]; !ok {
				errs = append(errs, fieldErr{"", "Choose an existing managed IP set. " + name + " is not available."})
			}
		}
	}
	if len(errs) == 0 {
		var err error
		if f.Index > 0 {
			if _, err = s.ruleAt(ls, &d, t, c, f.Index); err == nil {
				err = ReplaceRule(ls.RS, &d.ChangeSet, t, c, f.Index-1, rule)
				if err == nil && f.Position > 0 && f.Position != f.Index {
					err = MoveRule(ls.RS, &d.ChangeSet, t, c, f.Index-1, clamp(f.Position-1, DraftChain(ls.RS, &d.ChangeSet, t, c)))
				}
			}
		} else {
			err = InsertRule(ls.RS, &d.ChangeSet, t, c, f.Position-1, rule)
		}
		if err != nil {
			errs = append(errs, fieldErr{"", err.Error()})
		}
	}
	if len(errs) > 0 {
		ep := s.editorPage(ls, &d, t, c, f)
		ep.Errors, ep.Preview = errs, line
		s.render(w, r, http.StatusUnprocessableEntity, "editor", "Rule in "+c, ep)
		return
	}
	s.commit(w, r, d, chainURL(t, c), "Saved to your draft. Nothing changes on the host until you apply.")
}

func clamp(i int, c *rules.Chain) int {
	if c == nil || i < 0 {
		return 0
	}
	if i >= len(c.Rules) {
		return len(c.Rules) - 1
	}
	return i
}

func (s *Server) ruleDelete(w http.ResponseWriter, r *http.Request) {
	ls, d, t, c, ok := s.editCtx(w, r)
	if !ok {
		return
	}
	n, _ := pathInt(r, "n")
	if _, err := s.ruleAt(ls, &d, t, c, n); err != nil {
		redirectFlash(w, r, chainURL(t, c), err.Error())
		return
	}
	if o := s.chainOwner(ls, d.ChangeSet, t, c); !ls.editable(o) {
		redirectFlash(w, r, chainURL(t, c), lockedMsg(o))
		return
	}
	if err := DeleteRule(ls.RS, &d.ChangeSet, t, c, n-1); err != nil {
		redirectFlash(w, r, chainURL(t, c), err.Error())
		return
	}
	s.commit(w, r, d, chainURL(t, c), "Rule "+strconv.Itoa(n)+" will be deleted when you apply.")
}

// ruleMove handles drag-and-drop (to=N) and the keyboard alternative (dir=up|down).
func (s *Server) ruleMove(w http.ResponseWriter, r *http.Request) {
	ls, d, t, c, ok := s.editCtx(w, r)
	if !ok {
		return
	}
	n, _ := pathInt(r, "n")
	if _, err := s.ruleAt(ls, &d, t, c, n); err != nil {
		redirectFlash(w, r, chainURL(t, c), err.Error())
		return
	}
	if o := s.chainOwner(ls, d.ChangeSet, t, c); !ls.editable(o) {
		redirectFlash(w, r, chainURL(t, c), lockedMsg(o))
		return
	}
	to := formInt(r, "to", 0)
	switch r.PostFormValue("dir") {
	case "up":
		to = n - 1
	case "down":
		to = n + 1
	}
	dc := DraftChain(ls.RS, &d.ChangeSet, t, c)
	if to < 1 || dc == nil || to > len(dc.Rules) || to == n {
		redirectFlash(w, r, chainURL(t, c), "")
		return
	}
	// Every rule the move shifts must be editable too: a locked rule keeps its relative order.
	lo, hi := min(n, to), max(n, to)
	for i := lo; i <= hi; i++ {
		if _, err := s.ruleAt(ls, &d, t, c, i); err != nil {
			redirectFlash(w, r, chainURL(t, c), "Can't move past a locked rule. "+err.Error())
			return
		}
	}
	if err := MoveRule(ls.RS, &d.ChangeSet, t, c, n-1, to-1); err != nil {
		redirectFlash(w, r, chainURL(t, c), err.Error())
		return
	}
	s.commit(w, r, d, chainURL(t, c), "Rule moved from position "+strconv.Itoa(n)+" to "+strconv.Itoa(to)+" in your draft.")
}

// ruleMoveManaged moves an unowned rule of a built-in chain into rulewarden's chain, in the
// draft only.
func (s *Server) ruleMoveManaged(w http.ResponseWriter, r *http.Request) {
	ls, d, t, c, ok := s.editCtx(w, r)
	if !ok {
		return
	}
	n, _ := pathInt(r, "n")
	if _, err := s.ruleAt(ls, &d, t, c, n); err != nil {
		redirectFlash(w, r, chainURL(t, c), err.Error())
		return
	}
	if err := MoveIntoManaged(ls.RS, &d.ChangeSet, t, c, n-1); err != nil {
		redirectFlash(w, r, chainURL(t, c), err.Error())
		return
	}
	s.commit(w, r, d, chainURL(t, c), "Rule "+strconv.Itoa(n)+" moves into "+managedChain(c)+" in your draft. Review the order, then apply.")
}

// lockoutEnv builds the lockout analysis environment for this request.
func (s *Server) lockoutEnv(r *http.Request) lockout.Env {
	env := lockout.Env{ClientIP: clientIP(r), LocalIP: localAddr(r), SSHPorts: s.Cfg.SSHPorts, UIPort: s.Cfg.UIPort()}
	if !env.ClientIP.IsValid() || clientIP(r) != peerAddr(r) {
		// Behind a proxy the packet that reaches INPUT comes from the proxy, not the user.
		env.ClientIP = peerAddr(r)
	}
	env.InIface = ifaceFor(env.ClientIP, env.LocalIP)
	return env
}
