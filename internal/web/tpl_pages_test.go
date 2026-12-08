package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
)

// templateID returns the id of the stored template with this name.
func (h *harness) templateID(name string) string {
	h.t.Helper()
	list, err := h.st.ListTemplates(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	for _, t := range list {
		if t.Name == name {
			return strconv.FormatInt(t.ID, 10)
		}
	}
	h.t.Fatalf("no template %q", name)
	return ""
}

// viewer creates bob as a viewer and returns his signed-in client.
func (h *harness) viewer() *http.Client {
	h.t.Helper()
	body := h.post("/admin/users", url.Values{"username": {"bob"}, "role": {"viewer"}}, http.StatusOK)
	m := regexp.MustCompile(`<code>([^<]+)</code>`).FindStringSubmatch(body)
	if m == nil {
		h.t.Fatalf("no temporary password\n%s", excerpt(body))
	}
	bob := newClient(h)
	resp, err := bob.PostForm(h.ts.URL+"/login", url.Values{"username": {"bob"}, "password": {m[1]}})
	h.check(resp, err, http.StatusOK)
	newPW := "granite-willow-copper-77"
	resp, err = bob.PostForm(h.ts.URL+"/account/password", url.Values{"current": {m[1]}, "new": {newPW}, "new2": {newPW}})
	h.check(resp, err, http.StatusOK)
	return bob
}

func TestTemplatePagesViewer(t *testing.T) {
	h := newHarness(t)
	h.setup()
	bob := h.viewer()
	resp, err := bob.Get(h.ts.URL + "/templates")
	if body := h.check(resp, err, http.StatusOK); !strings.Contains(body, "Baseline host") || strings.Contains(body, ">Use<") {
		t.Fatalf("viewer list\n%s", excerpt(body))
	}
	id := h.templateID("Baseline host")
	resp, err = bob.Get(h.ts.URL + "/templates/" + id + "/use")
	h.check(resp, err, http.StatusForbidden)
	resp, err = bob.Get(h.ts.URL + "/templates/new")
	h.check(resp, err, http.StatusForbidden)
}

func TestUseTemplate(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	id := h.templateID("Baseline host")
	if body := h.get("/templates", http.StatusOK); !strings.Contains(body, "/templates/"+id+"/use") || !strings.Contains(body, "Log and drop") {
		t.Fatalf("list\n%s", excerpt(body))
	}
	if body := h.get("/templates/"+id+"/use?chain=RW-INPUT", http.StatusOK); !strings.Contains(body, `name="p_admin_subnet"`) || !strings.Contains(body, `value="22"`) {
		t.Fatalf("use form\n%s", excerpt(body))
	}
	h.get("/templates/999/use", http.StatusNotFound)

	// A missing value is shown on its field.
	if body := h.post("/templates/"+id+"/use", url.Values{"chain": {"RW-INPUT"}, "pos": {"bottom"}, "policy": {"1"}}, http.StatusUnprocessableEntity); !strings.Contains(body, "Admin subnet: enter a value") {
		t.Fatalf("missing value\n%s", excerpt(body))
	}

	// Preview changes nothing.
	form := url.Values{"p_admin_subnet": {"198.51.100.0/24"}, "p_ssh_port": {""}, "chain": {"RW-INPUT"}, "pos": {"bottom"}, "policy": {"1"}, "do": {"preview"}}
	body := h.post("/templates/"+id+"/use", form, http.StatusOK)
	if !strings.Contains(body, "-A RW-INPUT -s 198.51.100.0/24 -p tcp -m tcp --dport 22 -j ACCEPT") || !strings.Contains(body, "set the policy of filter/INPUT to DROP") {
		t.Fatalf("preview\n%s", excerpt(body))
	}
	if _, err := h.st.GetDraft(ctx, 1); err == nil {
		t.Fatal("preview touched the draft")
	}

	// A position past the end is refused.
	bad := url.Values{"p_admin_subnet": {"198.51.100.0/24"}, "chain": {"RW-INPUT"}, "pos": {"before"}, "before_n": {"9"}}
	if body := h.post("/templates/"+id+"/use", bad, http.StatusConflict); !strings.Contains(body, "has 1 rule") {
		t.Fatalf("past the end\n%s", excerpt(body))
	}

	// Add without the policy: four rules, INPUT keeps ACCEPT.
	form.Del("policy")
	form.Set("do", "add")
	if body := h.post("/templates/"+id+"/use", form, http.StatusOK); !strings.Contains(body, "Baseline host: 4 rules added to your draft") {
		t.Fatalf("add\n%s", excerpt(body))
	}
	d, err := h.st.GetDraft(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	base := classifiedRS(t, fixture)
	if c := DraftChain(base, &d.ChangeSet, "filter", "RW-INPUT"); len(c.Rules) != 5 {
		t.Fatalf("RW-INPUT %v", rulesText(c))
	}
	if c := DraftChain(base, &d.ChangeSet, "filter", "INPUT"); c.Policy != "ACCEPT" {
		t.Fatalf("policy changed to %s", c.Policy)
	}

	// With the policy ticked, INPUT drops by default.
	form.Set("policy", "1")
	h.post("/templates/"+id+"/use", form, http.StatusOK)
	d, _ = h.st.GetDraft(ctx, 1)
	if c := DraftChain(base, &d.ChangeSet, "filter", "INPUT"); c.Policy != "DROP" {
		t.Fatalf("policy %s", c.Policy)
	}

	// A locked tool chain is not offered and is refused.
	if strings.Contains(h.get("/templates/"+id+"/use", http.StatusOK), `value="DOCKER"`) {
		t.Fatal("locked DOCKER offered")
	}
	form.Set("chain", "DOCKER")
	form.Del("policy")
	if body := h.post("/templates/"+id+"/use", form, http.StatusUnprocessableEntity); !strings.Contains(body, "Choose one of the offered chains") {
		t.Fatalf("locked\n%s", excerpt(body))
	}
}

func TestUserTemplates(t *testing.T) {
	h := newHarness(t)
	h.setup()

	// Prefilled from the chain page's selection.
	body := h.get("/templates/new?table=filter&chain=RW-INPUT&rule=1", http.StatusOK)
	if !strings.Contains(body, "-s 203.0.113.0/24 -j DROP") || !strings.Contains(body, `value="RW-INPUT"`) {
		t.Fatalf("prefill\n%s", excerpt(body))
	}
	if body := h.get("/ruleset/filter/RW-INPUT", http.StatusOK); !strings.Contains(body, `form="save-tpl"`) || !strings.Contains(body, "/templates?table=filter&amp;chain=RW-INPUT") {
		t.Fatalf("chain page\n%s", excerpt(body))
	}

	form := url.Values{
		"name": {"Block a scanner"}, "description": {"drop one source"}, "table": {"filter"}, "chain": {"RW-INPUT"},
		"rules":      {"-s {{src}} -m comment --comment {{why}} -j DROP\r\n\r\n-s {{other}} -j DROP"},
		"param_name": {"src", "why", ""}, "param_type": {"cidr", "text", "cidr"}, "param_label": {"Source", "Reason", ""}, "param_default": {"", "scanner", ""},
	}
	if body := h.post("/templates", form, http.StatusUnprocessableEntity); !strings.Contains(body, "{{other}}") {
		t.Fatalf("undeclared\n%s", excerpt(body))
	}
	form.Set("rules", "-s {{src}} -m comment --comment {{why}} -j DROP")
	if body := h.post("/templates", form, http.StatusOK); !strings.Contains(body, "Block a scanner") {
		t.Fatalf("create\n%s", excerpt(body))
	}
	if body := h.post("/templates", form, http.StatusUnprocessableEntity); !strings.Contains(body, "already") {
		t.Fatalf("duplicate name\n%s", excerpt(body))
	}
	id := h.templateID("Block a scanner")

	// Use it at the top of RW-INPUT.
	use := url.Values{"p_src": {"192.0.2.66"}, "chain": {"RW-INPUT"}, "pos": {"top"}, "do": {"add"}}
	h.post("/templates/"+id+"/use", use, http.StatusOK)
	d, _ := h.st.GetDraft(context.Background(), 1)
	if c := DraftChain(classifiedRS(t, fixture), &d.ChangeSet, "filter", "RW-INPUT"); rulesText(c)[0] != "-s 192.0.2.66/32 -m comment --comment scanner -j DROP" {
		t.Fatalf("RW-INPUT %v", rulesText(c))
	}

	// Edit, then delete.
	if body := h.get("/templates/"+id+"/edit", http.StatusOK); !strings.Contains(body, "drop one source") {
		t.Fatalf("edit form\n%s", excerpt(body))
	}
	form.Set("description", "v2")
	h.post("/templates/"+id, form, http.StatusOK)
	h.post("/templates/"+id+"/delete", nil, http.StatusOK)
	if strings.Contains(h.get("/templates", http.StatusOK), "Block a scanner") {
		t.Fatal("not deleted")
	}
	for _, typ := range []audit.Type{audit.TemplateCreated, audit.TemplateUpdated, audit.TemplateDeleted} {
		if n := h.auditCount(typ); n != 1 {
			t.Errorf("%s: %d events", typ, n)
		}
	}

	// Built-ins are read-only but can be duplicated.
	bid := h.templateID("Web server")
	h.get("/templates/"+bid+"/edit", http.StatusForbidden)
	h.post("/templates/"+bid, form, http.StatusForbidden)
	h.post("/templates/"+bid+"/delete", nil, http.StatusForbidden)
	if body := h.get("/templates/new?from="+bid, http.StatusOK); !strings.Contains(body, "Web server (copy)") || !strings.Contains(body, "--dport 443") {
		t.Fatalf("duplicate\n%s", excerpt(body))
	}
}

func TestTemplatePolicyStaysWithItsChain(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()
	id := h.templateID("Baseline host")
	if body := h.get("/templates/"+id+"/use", http.StatusOK); !strings.Contains(body, "policy of <code>filter/INPUT</code>") {
		t.Fatalf("label does not name the chain\n%s", excerpt(body))
	}
	// FORWARD is offered (built-in, editable); the INPUT policy must not follow the rules there.
	form := url.Values{"p_admin_subnet": {"198.51.100.0/24"}, "chain": {"FORWARD"}, "pos": {"bottom"}, "policy": {"1"}, "do": {"preview"}}
	body := h.post("/templates/"+id+"/use", form, http.StatusOK)
	if strings.Contains(body, "set the policy of filter/") || !strings.Contains(body, "not applied when the rules go to FORWARD") {
		t.Fatalf("preview\n%s", excerpt(body))
	}
	form.Set("do", "add")
	h.post("/templates/"+id+"/use", form, http.StatusOK)
	d, err := h.st.GetDraft(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range d.ChangeSet.Changes {
		if c.Desired != nil && c.Chain == "FORWARD" && c.Desired.Policy != "DROP" || c.Chain == "INPUT" {
			t.Errorf("policy or INPUT touched: %+v", c)
		}
	}
	if p := DraftChain(classifiedRS(t, fixture), &d.ChangeSet, "filter", "INPUT").Policy; p != "ACCEPT" {
		t.Errorf("INPUT policy %s", p)
	}
}
