package web

import (
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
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
		"undeclared":     func(t *ruleTemplate) { t.Rules = append(t.Rules, "-s {{other}} -j DROP") },
		"unused":         func(t *ruleTemplate) { t.Schema.Params = append(t.Schema.Params, tplParam{Name: "iface", Type: "iface"}) },
		"bad name":       func(t *ruleTemplate) { t.Schema.Params[1].Name = "Port" },
		"unknown type":   func(t *ruleTemplate) { t.Schema.Params[1].Type = "int" },
		"duplicate":      func(t *ruleTemplate) { t.Schema.Params[2].Name = "port" },
		"bad default":    func(t *ruleTemplate) { t.Schema.Params[1].Default = "http" },
		"unparsable":     func(t *ruleTemplate) { t.Rules[1] = "-p tcp --bogus {{port}}" },
		"policy":         func(t *ruleTemplate) { t.Schema.Chain, t.Schema.Policy = "ADMIN", "DROP" },
		"bad policy":     func(t *ruleTemplate) { t.Schema.Policy = "REJECT" },
		"table":          func(t *ruleTemplate) { t.Schema.Table = "security" },
		"chain":          func(t *ruleTemplate) { t.Schema.Chain = "bad chain" },
		"stray braces":   func(t *ruleTemplate) { t.Rules[1] = "-p tcp -m tcp --dport {{port} -j DROP" },
		"quoted text":    func(t *ruleTemplate) { t.Rules[0] = `-s {{subnet}} -m comment --comment "{{note}}" -p tcp -m tcp --dport {{port}} -j ACCEPT` },
		"no rules":       func(t *ruleTemplate) { t.Rules, t.Schema.Params = nil, nil },
		"empty name":     func(t *ruleTemplate) { t.Name = " " },
		"chain in rule":  func(t *ruleTemplate) { t.Rules[1] = "-A INPUT -j DROP" },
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
