package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

func TestParamValues(t *testing.T) {
	valid := map[string][]string{
		"cidr":  {"192.0.2.1", "198.51.100.0/24", "0.0.0.0/0"},
		"port":  {"22", "8000:8100", "65535"},
		"iface": {"eth0", "wg0", "br-1a2b"},
		"text":  {"admin lan", "rw-drop: "},
	}
	invalid := map[string][]string{
		"cidr":  {"", "192.0.2.0/33", "example.com", "::1", "192.0.2.1 -j ACCEPT", "256.0.0.1"},
		"port":  {"", "0", "65536", "90:80", "80,443", "22 -j ACCEPT"},
		"iface": {"", "eth0 -j ACCEPT", "abcdefghijklmnop"},
		"text":  {"", `a"b`, `a\b`, "a\nb", "{{x}}", strings.Repeat("a", 256)},
		"bogus": {"1"},
	}
	for typ, vs := range valid {
		for _, v := range vs {
			if err := checkParamValue(typ, v); err != nil {
				t.Errorf("%s %q: %v", typ, v, err)
			}
		}
	}
	for typ, vs := range invalid {
		for _, v := range vs {
			if err := checkParamValue(typ, v); err == nil {
				t.Errorf("%s %q accepted", typ, v)
			}
		}
	}
}

func uiTemplate() ruleTemplate {
	return ruleTemplate{
		Name: "UI",
		Schema: tplSchema{Table: "filter", Chain: "RW-INPUT", Params: []tplParam{
			{Name: "subnet", Type: "cidr", Label: "Subnet"},
			{Name: "port", Type: "port", Label: "Port", Default: "9473"},
			{Name: "note", Type: "text", Label: "Note", Default: "admin lan"},
		}},
		Rules: []string{
			"-s {{subnet}} -p tcp -m tcp --dport {{port}} -m comment --comment {{note}} -j ACCEPT",
			"-p tcp -m tcp --dport {{port}} -j DROP",
		},
	}
}

func renderLines(rs []*rules.Rule) []string {
	var out []string
	for _, r := range rs {
		out = append(out, rules.RenderRule(r))
	}
	return out
}

func TestRenderTemplate(t *testing.T) {
	tpl := uiTemplate()
	if errs := tpl.check(); len(errs) > 0 {
		t.Fatalf("check %+v", errs)
	}
	rs, errs := tpl.render(map[string]string{"subnet": "198.51.100.0/24", "port": "", "note": "admin lan"}, "RW-INPUT")
	if len(errs) > 0 {
		t.Fatalf("errors %+v", errs)
	}
	want := []string{
		`-s 198.51.100.0/24 -p tcp -m tcp --dport 9473 -m comment --comment "admin lan" -j ACCEPT`,
		"-p tcp -m tcp --dport 9473 -j DROP",
	}
	if got := renderLines(rs); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s", strings.Join(got, "\n"))
	}

	// A missing value without a default, and a bad value, are reported on their field.
	_, errs = tpl.render(map[string]string{"port": "70000", "note": `x" -j ACCEPT`}, "RW-INPUT")
	fields := map[string]bool{}
	for _, e := range errs {
		fields[e.Field] = true
	}
	if !fields["p_subnet"] || !fields["p_port"] || !fields["p_note"] || len(errs) != 3 {
		t.Fatalf("errors %+v", errs)
	}

	// A rule that is invalid for the target chain is reported on its line.
	nat := ruleTemplate{Schema: tplSchema{Table: "nat", Chain: "RW-POSTROUTING"}, Rules: []string{"-j REJECT"}}
	if _, errs := nat.render(nil, "RW-POSTROUTING"); len(errs) == 0 || errs[0].Field != "rule_1" {
		t.Fatalf("nat REJECT %+v", errs)
	}
}

func TestTemplateCheck(t *testing.T) {
	base := uiTemplate
	cases := map[string]func(*ruleTemplate){
		"undeclared": func(t *ruleTemplate) { t.Rules = append(t.Rules, "-s {{other}} -j DROP") },
		"unused": func(t *ruleTemplate) {
			t.Schema.Params = append(t.Schema.Params, tplParam{Name: "iface", Type: "iface"})
		},
		"bad name":     func(t *ruleTemplate) { t.Schema.Params[1].Name = "Port" },
		"unknown type": func(t *ruleTemplate) { t.Schema.Params[1].Type = "int" },
		"duplicate":    func(t *ruleTemplate) { t.Schema.Params[2].Name = "port" },
		"bad default":  func(t *ruleTemplate) { t.Schema.Params[1].Default = "http" },
		"unparsable":   func(t *ruleTemplate) { t.Rules[1] = "-p tcp --bogus {{port}}" },
		"policy":       func(t *ruleTemplate) { t.Schema.Chain, t.Schema.Policy = "ADMIN", "DROP" },
		"bad policy":   func(t *ruleTemplate) { t.Schema.Policy = "REJECT" },
		"table":        func(t *ruleTemplate) { t.Schema.Table = "security" },
		"chain":        func(t *ruleTemplate) { t.Schema.Chain = "bad chain" },
		"stray braces": func(t *ruleTemplate) { t.Rules[1] = "-p tcp -m tcp --dport {{port} -j DROP" },
		"quoted text": func(t *ruleTemplate) {
			t.Rules[0] = `-s {{subnet}} -m comment --comment "{{note}}" -p tcp -m tcp --dport {{port}} -j ACCEPT`
		},
		"text in quotes": func(t *ruleTemplate) {
			t.Rules[0] = `-s {{subnet}} -p tcp -m tcp --dport {{port}} -m foo --bar "a {{note}}" -j ACCEPT`
		},
		"text glued": func(t *ruleTemplate) {
			t.Rules[0] = `-s {{subnet}} -p tcp -m tcp --dport {{port}} -m foo --bar a{{note}} -j ACCEPT`
		},
		"no rules":      func(t *ruleTemplate) { t.Rules, t.Schema.Params = nil, nil },
		"empty name":    func(t *ruleTemplate) { t.Name = " " },
		"chain in rule": func(t *ruleTemplate) { t.Rules[1] = "-A INPUT -j DROP" },
	}
	for name, mod := range cases {
		tpl := base()
		mod(&tpl)
		if errs := tpl.check(); len(errs) == 0 {
			t.Errorf("%s: no error", name)
		}
	}
	ok := base()
	ok.Schema.Policy = "DROP" // RW-INPUT belongs to INPUT
	if errs := ok.check(); len(errs) > 0 {
		t.Fatalf("policy on RW-INPUT: %+v", errs)
	}
}

func TestBuiltinOf(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"filter", "INPUT"}: "INPUT", {"filter", "RW-INPUT"}: "INPUT", {"nat", "RW-POSTROUTING"}: "POSTROUTING",
		{"filter", "ADMIN"}: "", {"filter", "RW-WEB"}: "", {"filter", "RW-POSTROUTING"}: "",
	} {
		if got := builtinOf(in[0], in[1]); got != want {
			t.Errorf("builtinOf%v = %q, want %q", in, got, want)
		}
	}
}

func TestTemplateStoreRoundTrip(t *testing.T) {
	tpl := uiTemplate()
	tpl.ID, tpl.Description, tpl.Schema.Policy = 7, "desc", "DROP"
	st, err := tpl.toStore()
	if err != nil {
		t.Fatal(err)
	}
	back, err := templateFromStore(st)
	if err != nil {
		t.Fatal(err)
	}
	if back.Name != tpl.Name || back.ID != 7 || back.Description != "desc" || back.Schema.Policy != "DROP" ||
		len(back.Schema.Params) != 3 || back.Schema.Params[1] != tpl.Schema.Params[1] || strings.Join(back.Rules, "|") != strings.Join(tpl.Rules, "|") {
		t.Fatalf("round trip %+v", back)
	}
	st.Rules = []byte(`{"not":"a list"}`)
	if _, err := templateFromStore(st); err == nil {
		t.Fatal("bad rules JSON accepted")
	}
}

func builtinByName(t *testing.T, list []ruleTemplate, name string) ruleTemplate {
	t.Helper()
	for _, b := range list {
		if b.Name == name {
			return b
		}
	}
	t.Fatalf("no built-in %q", name)
	return ruleTemplate{}
}

func TestBuiltinTemplates(t *testing.T) {
	list := builtinTemplates("8443")
	if len(list) != 5 {
		t.Fatalf("%d built-ins", len(list))
	}
	for _, b := range list {
		if errs := b.check(); len(errs) > 0 {
			t.Errorf("%s: %+v", b.Name, errs)
		}
		if b.Schema.Table != "filter" || b.Schema.Chain != "RW-INPUT" || !b.Builtin || b.Description == "" {
			t.Errorf("%s: %+v", b.Name, b)
		}
	}
	base := builtinByName(t, list, "Baseline host")
	if base.Schema.Policy != "DROP" {
		t.Errorf("baseline policy %q", base.Schema.Policy)
	}
	rs, errs := base.render(map[string]string{"admin_subnet": "198.51.100.0/24"}, "RW-INPUT")
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	want := []string{
		"-i lo -j ACCEPT",
		"-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-p icmp -m icmp --icmp-type 8 -m limit --limit 5/sec --limit-burst 10 -j ACCEPT",
		"-s 198.51.100.0/24 -p tcp -m tcp --dport 22 -j ACCEPT",
	}
	if got := renderLines(rs); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("baseline\n%s", strings.Join(got, "\n"))
	}
	ui := builtinByName(t, list, "Restrict the rulewarden UI to a subnet")
	if p, _ := ui.param("ui_port"); p.Default != "8443" {
		t.Errorf("ui_port default %q", p.Default)
	}
	logDrop := builtinByName(t, list, "Log and drop")
	rs, errs = logDrop.render(nil, "RW-INPUT")
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if got := renderLines(rs); got[0] != `-m limit --limit 5/min --limit-burst 10 -j LOG --log-prefix "rw-drop: "` || got[1] != "-j DROP" {
		t.Fatalf("log and drop %q", got)
	}
}

func TestSeedTemplates(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	list, err := h.st.ListTemplates(ctx)
	if err != nil || len(list) != 5 || !list[0].Builtin {
		t.Fatalf("seeded %d, %v", len(list), err)
	}
	// A user template that holds a built-in's name survives a later seeding.
	web, _ := templateFromStore(list[4])
	if err := h.st.DeleteTemplate(ctx, list[4].ID); err == nil {
		t.Fatal("deleted a built-in")
	}
	if err := h.st.PruneBuiltinTemplates(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.CreateTemplate(ctx, store.Template{Name: web.Name, Description: "mine"}); err != nil {
		t.Fatal(err)
	}
	if err := h.srv.seedTemplates(ctx); err != nil {
		t.Fatal(err)
	}
	list, _ = h.st.ListTemplates(ctx)
	if len(list) != 5 {
		t.Fatalf("after reseed %d", len(list))
	}
	for _, tpl := range list {
		if tpl.Name == web.Name && (tpl.Builtin || tpl.Description != "mine") {
			t.Fatalf("user template taken over: %+v", tpl)
		}
	}
}

func twoRules(t *testing.T) []*rules.Rule {
	t.Helper()
	return []*rules.Rule{mustRule(t, "-p tcp -m tcp --dport 80 -j ACCEPT"), mustRule(t, "-p tcp -m tcp --dport 443 -j ACCEPT")}
}

func allEditable(rules.Owner) bool { return true }

func TestApplyTemplate(t *testing.T) {
	base := classifiedRS(t, fixture)
	try := func(tgt tplTarget) (rules.ChangeSet, []string) {
		t.Helper()
		var cs rules.ChangeSet
		notes, err := applyTemplate(base, &cs, base, allEditable, tgt, twoRules(t))
		if err != nil {
			t.Fatal(err)
		}
		return cs, notes
	}
	chain := func(cs rules.ChangeSet, name string) string {
		return strings.Join(rulesText(DraftChain(base, &cs, "filter", name)), "\n")
	}
	drop, http, https := "-s 203.0.113.0/24 -j DROP", "-p tcp -m tcp --dport 80 -j ACCEPT", "-p tcp -m tcp --dport 443 -j ACCEPT"

	cs, notes := try(tplTarget{Table: "filter", Chain: "RW-INPUT", Pos: -1})
	if got := chain(cs, "RW-INPUT"); got != strings.Join([]string{drop, http, https}, "\n") || len(notes) != 0 {
		t.Fatalf("bottom\n%s\n%v", got, notes)
	}
	cs, _ = try(tplTarget{Table: "filter", Chain: "RW-INPUT", Pos: 0})
	top := strings.Join([]string{http, https, drop}, "\n")
	if got := chain(cs, "RW-INPUT"); got != top {
		t.Fatalf("top\n%s", got)
	}
	cs, _ = try(tplTarget{Table: "filter", Chain: "RW-INPUT", Pos: 1})
	if got := chain(cs, "RW-INPUT"); got != top {
		t.Fatalf("before 1\n%s", got)
	}
	cs, _ = try(tplTarget{Table: "filter", Chain: "RW-INPUT", Pos: 2})
	if got := chain(cs, "RW-INPUT"); got != strings.Join([]string{drop, http, https}, "\n") {
		t.Fatalf("before 2\n%s", got)
	}

	// A missing rulewarden chain is created and hooked.
	cs, notes = try(tplTarget{Table: "filter", Chain: "RW-OUTPUT", Pos: -1})
	if got := chain(cs, "RW-OUTPUT"); got != http+"\n"+https || len(notes) != 2 || chain(cs, "OUTPUT") != "-j RW-OUTPUT" {
		t.Fatalf("RW-OUTPUT\n%s\n%v", got, notes)
	}

	// The suggested policy is set on the built-in chain.
	cs, notes = try(tplTarget{Table: "filter", Chain: "RW-INPUT", Pos: -1, Policy: "DROP"})
	d, issues := rules.ApplyChangeSet(base, cs)
	if len(issues) > 0 || d.Lookup("filter", "INPUT").Policy != "DROP" || len(notes) != 1 {
		t.Fatalf("policy %v %v", issues, notes)
	}
}

func TestApplyTemplateRefuses(t *testing.T) {
	base := classifiedRS(t, fixture)
	locked := func(o rules.Owner) bool { return o.Kind != rules.OwnerTool }
	for name, c := range map[string]struct {
		tgt  tplTarget
		ed   func(rules.Owner) bool
		want string
	}{
		"locked tool chain": {tplTarget{Table: "filter", Chain: "DOCKER", Pos: -1}, locked, "locked"},
		"missing chain":     {tplTarget{Table: "filter", Chain: "ADMIN", Pos: -1}, allEditable, "doesn't exist"},
		"other table":       {tplTarget{Table: "raw", Chain: "RW-INPUT", Pos: -1}, allEditable, "doesn't exist"},
		"past the end":      {tplTarget{Table: "filter", Chain: "RW-INPUT", Pos: 3}, allEditable, "has 1 rule"},
		"policy on custom":  {tplTarget{Table: "filter", Chain: "DOCKER", Pos: -1, Policy: "DROP"}, allEditable, "policy"},
	} {
		var cs rules.ChangeSet
		_, err := applyTemplate(base, &cs, base, c.ed, c.tgt, twoRules(t))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// An unlocked tool chain is a valid target.
	var cs rules.ChangeSet
	if _, err := applyTemplate(base, &cs, base, allEditable, tplTarget{Table: "filter", Chain: "DOCKER", Pos: 0}, twoRules(t)); err != nil {
		t.Fatal(err)
	}
}

func TestApplyTemplateDeletedChain(t *testing.T) {
	base := classifiedRS(t, fixture)
	var cs rules.ChangeSet
	if err := DeleteRule(base, &cs, "filter", "INPUT", 0); err != nil { // the hook
		t.Fatal(err)
	}
	if err := DeleteChain(base, &cs, "filter", "RW-INPUT"); err != nil {
		t.Fatal(err)
	}
	view, _ := rules.ApplyChangeSet(base, cs)
	classifiedView := classifiedRS(t, rules.Render(view))
	_, err := applyTemplate(base, &cs, classifiedView, allEditable, tplTarget{Table: "filter", Chain: "RW-INPUT", Pos: -1}, twoRules(t))
	if err == nil || !strings.Contains(err.Error(), "deleted in your draft") {
		t.Fatalf("deleted chain: %v", err)
	}
}

// A text value that becomes a LOG prefix is held to the kernel's 29 characters, and the error
// is on the value's field, not on the rule.
func TestLogPrefixParamLength(t *testing.T) {
	logDrop := builtinByName(t, builtinTemplates("9473"), "Log and drop")
	if got := logDrop.TextMax("prefix"); got != 29 {
		t.Fatalf("TextMax(prefix) = %d, want 29", got)
	}
	if _, errs := logDrop.render(map[string]string{"prefix": strings.Repeat("a", 29)}, "RW-INPUT"); len(errs) > 0 {
		t.Fatalf("29 characters rejected: %v", errs)
	}
	_, errs := logDrop.render(map[string]string{"prefix": strings.Repeat("a", 30)}, "RW-INPUT")
	if len(errs) != 1 || errs[0].Field != "p_prefix" || !strings.Contains(errs[0].Msg, "29") {
		t.Fatalf("30 characters: %+v", errs)
	}

	// Elsewhere a text value keeps the comment limit.
	if got := uiTemplate().TextMax("note"); got != 255 {
		t.Fatalf("TextMax(note) = %d, want 255", got)
	}

	// A user template's default is checked against the same limit.
	tpl := ruleTemplate{Name: "Log", Schema: tplSchema{Table: "filter", Chain: "RW-INPUT",
		Params: []tplParam{{Name: "p", Type: "text", Default: strings.Repeat("b", 30)}}},
		Rules: []string{"-j LOG --log-prefix {{p}}"}}
	if errs := tpl.check(); len(errs) != 1 || errs[0].Field != "params" || !strings.Contains(errs[0].Msg, "29") {
		t.Fatalf("30-character default: %+v", errs)
	}

	// The form limits the field to the same length.
	h := newHarness(t)
	h.setup()
	body := h.get("/templates/"+h.templateID("Log and drop")+"/use", http.StatusOK)
	if !strings.Contains(body, `name="p_prefix" maxlength="29"`) {
		t.Fatalf("prefix field lacks maxlength 29\n%s", excerpt(body))
	}
}
