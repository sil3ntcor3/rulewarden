package web

import (
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// wizardDef describes one wizard for the index and the form page.
type wizardDef struct {
	Name, Title, Summary string
	run                  func(wizardInput, wizardEnv) wizardResult
}

var wizardDefs = []wizardDef{
	{"allow-port", "Allow a port or service", "Open SSH, HTTP(S), DNS, WireGuard or any port, to anyone or only some addresses.", allowWizard},
	{"block", "Block an IP or range", "Drop or reject traffic from or to an address, a subnet or a range.", blockWizard},
	{"port-forward", "Port forward (DNAT)", "Forward an external port to a host behind this one.", portForwardWizard},
	{"masquerade", "NAT / masquerade", "Share this host's uplink with an internal subnet.", masqueradeWizard},
}

func wizardByName(name string) (wizardDef, bool) {
	for _, d := range wizardDefs {
		if d.Name == name {
			return d, true
		}
	}
	return wizardDef{}, false
}

// wizardPage is the data of the wizard form page.
type wizardPage struct {
	Def       wizardDef
	In        wizardInput
	Ifaces    []string
	Errs      map[string]string
	ErrList   []string
	Preview   *wizardResult
	Notes     []string      // chains and hooks the draft will get
	Issues    []rules.Issue // validation problems of the draft after adding the rules
	EstOffer  bool          // offer the ESTABLISHED,RELATED accept
	IPForward string
}

func (s *Server) wizardsIndex(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "wizards", "Wizards", wizardDefs)
}

func hostIfaces() []string {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, i := range ifs {
		out = append(out, i.Name)
	}
	sort.Strings(out)
	return out
}

func parseWizardInput(r *http.Request) wizardInput {
	v := func(k string) string { return r.PostFormValue(k) }
	b := func(k string) bool { return r.PostFormValue(k) == "1" }
	return wizardInput{
		Service: v("service"), Proto: v("proto"), Ports: v("ports"), From: v("from"), Addr: v("addr"),
		Iface: v("iface"), Comment: v("comment"), Established: b("established"), Forward: b("forward"),
		Temporary: b("temporary"), AckSelf: b("ack_self"), Subnet: v("subnet"), OutIface: v("out_iface"),
		ExtPort: v("ext_port"), DestIP: v("dest_ip"), DestPort: v("dest_port"), Direction: v("direction"), Action: v("action"),
	}
}

// wizardForm shows a wizard with its defaults (GET) or handles preview and add (POST).
func (s *Server) wizardForm(w http.ResponseWriter, r *http.Request) {
	def, ok := wizardByName(r.PathValue("name"))
	if !ok {
		s.fail(w, r, http.StatusNotFound, "No such wizard.")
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
	p := wizardPage{Def: def, Ifaces: hostIfaces(), Errs: map[string]string{}, IPForward: readIPForward()}
	switch def.Name {
	case "allow-port":
		p.EstOffer = needsEstablished(view)
	case "port-forward":
		p.EstOffer = needsForwardEstablished(view)
	}
	if r.Method == http.MethodGet {
		p.In = wizardInput{Service: "ssh", Proto: "tcp", From: "any", Direction: "in", Action: "DROP",
			Established: p.EstOffer, Forward: true}
		s.render(w, r, http.StatusOK, "wizard", def.Title, p)
		return
	}
	p.In = parseWizardInput(r)
	env := s.lockoutEnv(r)
	res := def.run(p.In, wizardEnv{View: view, Client: env.ClientIP, SSHPorts: env.SSHPorts, UIPort: env.UIPort})
	formFields := map[string]string{"src": "addr", "dst": "addr", "in": "iface", "out": "out_iface", "dport": "ports"}
	for _, e := range res.Errs {
		if f, ok := formFields[e.Field]; ok {
			e.Field = f
		}
		if e.Field != "" {
			p.Errs[e.Field] = e.Msg
		}
		p.ErrList = append(p.ErrList, e.Msg)
	}
	if len(res.Errs) > 0 {
		s.render(w, r, http.StatusUnprocessableEntity, "wizard", def.Title, p)
		return
	}
	cs := d.ChangeSet
	cs.Changes = slices.Clone(cs.Changes) // draft ops replace changes, never mutate their chains
	notes, err := applyWizard(ls.RS, &cs, res)
	if err != nil {
		p.ErrList = append(p.ErrList, "The rules can't be added to your draft: "+err.Error())
		s.render(w, r, http.StatusConflict, "wizard", def.Title, p)
		return
	}
	p.Preview, p.Notes = &res, notes
	_, issues := s.classifyDraft(ls, cs)
	p.Issues = issues
	action := r.PostFormValue("do")
	if action != "add" && action != "edit" {
		s.render(w, r, http.StatusOK, "wizard", def.Title, p)
		return
	}
	d.ChangeSet = cs
	if err := s.saveDraft(r.Context(), d); err != nil {
		s.internal(w, r, err)
		return
	}
	msg := def.Title + ": " + plural(len(res.Rules), "rule") + " added to your draft."
	if action == "edit" && len(res.Rules) > 0 {
		redirectFlash(w, r, chainURL(res.Rules[0].Table, managedChain(res.Rules[0].Builtin)), msg)
		return
	}
	redirectFlash(w, r, "/draft", msg+" Review it and apply as usual.")
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}
