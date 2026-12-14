package web

import (
	"net/url"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/drift"
	"github.com/sil3ntcor3/rulewarden/internal/persist"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

func TestIPSetSetupLink(t *testing.T) {
	s, err := New(Deps{})
	if err != nil {
		t.Fatal(err)
	}
	const link = `href="https://github.com/sil3ntcor3/rulewarden/blob/main/README.md#ip-sets"`
	for _, p := range []setsPage{
		{},
		{DraftConflict: true},
		{SetupWarning: "Missing NET_RAW", Editable: true},
		{SetupWarning: "Missing boot plugin"},
		{SetupWarning: "Missing NET_RAW and boot plugin", DraftConflict: true},
	} {
		var body strings.Builder
		if err := s.pages["ipsets"].ExecuteTemplate(&body, "content", pageData{Data: p}); err != nil {
			t.Fatal(err)
		}
		html := body.String()
		if strings.Contains(html, link) != (p.SetupWarning != "") ||
			!strings.Contains(html, p.SetupWarning) ||
			strings.Contains(html, "Your draft is out of date") != p.DraftConflict ||
			strings.Contains(html, "You can prepare a draft") != (p.Editable && p.SetupWarning != "") {
			t.Errorf("unexpected warnings for %+v: %s", p, excerpt(html))
		}
	}
}

func TestIPSetDraftFlow(t *testing.T) {
	h := newHarness(t)
	h.setup()
	check := func(body string, words ...string) {
		t.Helper()
		for _, word := range words {
			if !strings.Contains(body, word) {
				t.Fatalf("missing %q in %s", word, excerpt(body))
			}
		}
	}
	check(h.get("/ipsets?new=address", 200), "IPv4 addresses")
	host := url.Values{"action": {"save"}, "name": {"office"}, "kind": {"hash:net"}, "entries": {"192.0.2.6, 198.51.100.0/24"}}
	check(h.post("/ipsets", host, 200), "New in draft", "192.0.2.6")
	check(h.post("/ipsets", host, 422), "already in use")
	check(h.get("/draft", 200), "ipset/RWSET-office", "Lockout analysis", "198.51.100.0/24")
	check(h.get("/ipsets?new=group", 200), "RWSET-office")
	group := url.Values{"action": {"save"}, "name": {"staff"}, "kind": {"list:set"}, "member": {"RWSET-office"}}
	h.post("/ipsets", group, 200)
	check(h.get("/ipsets?edit=staff", 200), "checked", "Edit staff")
	check(h.get("/ruleset/filter/RW-INPUT/rules/new", 200), "RWSET-staff", "RWSET-office")
	rule := url.Values{"mode": {"form"}, "src_set": {"RWSET-staff"}, "dst_set": {"RWSET-office"}, "dst_not": {"on"}, "target": {"DROP"}}
	path := "/ruleset/filter/RW-INPUT/rules"
	check(h.post(path+"/preview", rule, 200), "--match-set RWSET-staff src", "! --match-set RWSET-office dst")
	rule.Set("src_set", "RWSET-stale")
	check(h.post(path, rule, 422), "is not available", "value=\"RWSET-stale\" selected")
	rule.Set("src_set", "RWSET-staff")
	rule.Set("src", "192.0.2.3")
	check(h.post(path, rule, 422), "Choose either")
	rule.Del("src")
	h.post(path, rule, 200)
	check(h.get(path+"/2/edit", 200), `value="RWSET-staff" selected`, `value="RWSET-office" selected`)
	check(h.get("/ipsets", 200), "filter/RW-INPUT #2")
	if strings.Contains(h.exec.text, "RWSET-") {
		t.Fatal("draft changed live state")
	}
	check(h.get("/transfer/export?what=draft", 200), "# rulewarden-ipset create RWSET-office", "add RWSET-staff RWSET-office")
	h.post("/draft/apply", url.Values{"timer": {"60"}}, 200)
	h.post("/apply/confirm", url.Values{"apply_id": {h.exec.pending.ApplyID}}, 200)
	check(h.get("/draft", 200), "draft is empty")
	rs, err := rules.ParseLive(h.exec.text)
	if err != nil {
		t.Fatal(err)
	}
	hash := rs.IPSets.Hash("RWSET-office")
	check(h.post("/ipsets", url.Values{"action": {"delete"}, "name": {"office"}, "hash": {hash}}, 422), "Remove references")
	host.Set("hash", hash)
	host.Set("entries", "203.0.113.1/24")
	check(h.post("/ipsets", host, 422), "host bits")
	host.Set("entries", "203.0.113.1")
	check(h.post("/ipsets", host, 200), "Edited in draft")
	h.post("/ipsets", host, 409)
	check(h.get("/draft", 200), "203.0.113.1", "192.0.2.6")
	h.post("/draft/apply", url.Values{"timer": {"60"}}, 200)
	h.post("/apply/rollback", url.Values{"apply_id": {h.exec.pending.ApplyID}}, 200)
	check(h.get("/draft", 200), "Your last apply was rolled back", "ipset/RWSET-office")
	h.post("/draft/discard", nil, 200)
	check(h.get("/ipsets", 200), "192.0.2.6")
}

func TestIPSetImportAndRemove(t *testing.T) {
	h := newHarness(t)
	h.setup()
	text := "# rulewarden-ipset create RWSET-office hash:net family inet\n# rulewarden-ipset add RWSET-office 192.0.2.1\n"
	h.post("/transfer/import", url.Values{"text": {text}, "confirm": {"1"}}, 200)
	rs, err := rules.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	h.post("/ipsets", url.Values{"name": {"office"}, "hash": {rs.IPSets.Hash("RWSET-office")}, "action": {"delete"}}, 200)
	if !strings.Contains(h.get("/draft", 200), "draft is empty") {
		t.Fatal("create then delete should cancel")
	}
}

func TestIPSetDriftRevertAndRebase(t *testing.T) {
	const name = "RWSET-office"
	base := &rules.Ruleset{Family: rules.FamilyIPv4, IPSets: rules.IPSets{name: {Type: rules.AddressSet, Members: []string{"192.0.2.5"}}}}
	live := base.Clone()
	live.IPSets[name].Members[0] = "192.0.2.7"
	items := drift.Actionable(drift.Compare(base, live))
	if len(items) != 1 || items[0].Scope() != "managed:ipset/"+name || !strings.Contains(items[0].Text(), "+ 192.0.2.7") || !strings.Contains(items[0].Text(), "- 192.0.2.5") {
		t.Fatal(items)
	}
	if persist.StateHash(base) == persist.StateHash(live) {
		t.Fatal("membership missing from drift check")
	}
	revert := persist.RestoreChangeSet(live, base)
	restored, issues := rules.ApplyChangeSet(live, revert)
	if len(issues) > 0 || len(drift.Compare(base, restored)) != 0 || PruneDraft(restored, revert).Count() > 0 {
		t.Fatal(issues, restored)
	}
	live.IPSets[name].Members[0] = "192.0.2.8"
	rebased, conflicts := RebaseDraft(live, revert)
	if len(conflicts) != 1 || conflicts[0] != "ipset/"+name || rebased.IPSets[0].BaseHash != live.IPSets.Hash(name) {
		t.Fatal(rebased, conflicts)
	}
	if done, conflicts := RebaseDraft(base, rebased); done.Count() != 0 || len(conflicts) > 0 {
		t.Fatal(done, conflicts)
	}
}

func TestIPSetFailedRollbackView(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.post("/ipsets", url.Values{"action": {"save"}, "name": {"test"}, "kind": {"hash:net"}}, 200)
	h.post("/draft/apply", url.Values{"timer": {"60"}}, 200)
	h.exec.pending.RollbackOnly = true
	for _, page := range []string{"/apply", "/"} {
		body := h.get(page, 200)
		if !strings.Contains(body, "Rollback incomplete") || strings.Contains(body, "Review and confirm") || strings.Contains(body, "Confirm: keep") {
			t.Fatal(page, excerpt(body))
		}
	}
}
