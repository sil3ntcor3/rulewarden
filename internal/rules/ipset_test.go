package rules

import (
	"slices"
	"strings"
	"testing"
)

func TestIPSetValidation(t *testing.T) {
	s, err := NewIPSet(AddressSet, []string{"198.51.100.0/24", "192.0.2.1/32"})
	if err != nil || !slices.Equal(s.Members, []string{"192.0.2.1", "198.51.100.0/24"}) {
		t.Fatalf("%v %v", s, err)
	}
	for _, v := range []string{"::1", "2001:db8::/32", "0.0.0.0/0", "203.0.113.3/24", "192.0.2.1\nflush", "192.0.2.1/33", "example.com", "192.0.2.1,192.0.2.2", ""} {
		if _, err := NewIPSet(AddressSet, []string{v}); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
	if _, err := NewIPSet(AddressSet, []string{"192.0.2.1", "192.0.2.1/32"}); err == nil {
		t.Fatal("duplicate accepted")
	}
	for _, name := range []string{"RWSET-", "foreign", "RWSET--host", "RWSET-a\nflush", "RWSET-a b", IPSetPrefix + strings.Repeat("z", 26)} {
		if ManagedSet(name) {
			t.Errorf("accepted name %q", name)
		}
	}
	if !ManagedSet(IPSetPrefix + strings.Repeat("z", 25)) {
		t.Fatal("max length refused")
	}
	for _, line := range []string{"-m set", "-m set --match-set RWSET-x src,dst", "-m set --match-set RWSET-x other", "-m set --match-set RWSET-x src --match-set RWSET-x dst"} {
		r, err := ParseRule(line)
		if err == nil && len(ValidateRule("filter", "INPUT", r)) == 0 {
			t.Errorf("accepted %q", line)
		}
	}
	for _, line := range []string{"-m set --match-set external src,dst -j DROP", "-m set --match-set RWSET-x src --return-nomatch -j DROP"} {
		r, err := ParseRule(line)
		if err != nil || r.Modelled || RenderRule(r) != line {
			t.Fatalf("opaque rule changed: %+v %v", r, err)
		}
	}
}

func TestIPSetChangeSet(t *testing.T) {
	sets := IPSets{"RWSET-host": {Type: AddressSet, Members: []string{"192.0.2.5"}}, "RWSET-group": {Type: SetList, Members: []string{"RWSET-host"}}}
	base, _ := ParseLive("")
	line := "-m set ! --match-set RWSET-group src -m set --match-set RWSET-host dst -j DROP"
	r, err := ParseRule(line)
	if err != nil || !r.Modelled || RenderRule(r) != line {
		t.Fatal(r, err)
	}
	cs := ChangeSet{IPSets: base.IPSets.ChangesTo(sets), Changes: []ChainChange{{Table: "filter", Chain: "RW-X", Op: OpCreate, Desired: &Chain{Rules: []*Rule{r}}}}}
	result, issues := ApplyChangeSet(base, cs)
	if len(issues) != 0 || len(base.IPSets) != 0 {
		t.Fatal(issues)
	}
	text := Render(result)
	back, err := ParseLive(text)
	if err != nil || Render(back) != text || len(sets.ChangesTo(back.IPSets)) != 0 || len(ValidateRuleset(back)) != 0 {
		t.Fatal(text, err)
	}
	if p, _, err := BuildRestore(base, cs); err != nil || !strings.Contains(p, line) || strings.Contains(p, "ipset create") {
		t.Fatal(p, err)
	}
	for _, name := range sets.Names() {
		if _, issues := ApplyChangeSet(result, ChangeSet{IPSets: []IPSetChange{{Name: name, BaseHash: sets.Hash(name)}}}); len(issues) == 0 {
			t.Fatalf("deleted %s still in use", name)
		}
	}
	change := IPSetChange{Name: "RWSET-host", Desired: &IPSet{Type: AddressSet}}
	if _, issues := ApplyChangeSet(result, ChangeSet{IPSets: []IPSetChange{change}}); len(issues) == 0 || !strings.HasPrefix(issues[0].Path, "conflict:") {
		t.Fatal(issues)
	}
	for _, ch := range []IPSetChange{
		{Name: "foreign", Desired: &IPSet{Type: AddressSet}},
		{Name: "RWSET-x", Desired: &IPSet{Type: "hash:ip,port"}},
		{Name: "RWSET-x", Desired: &IPSet{Type: SetList, Members: []string{"RWSET-group"}}},
		{Name: "RWSET-x", Desired: &IPSet{Type: SetList, Members: []string{"RWSET-y"}}},
		{Name: "RWSET-x", Desired: &IPSet{Type: AddressSet, Members: []string{"192.0.2.5\ndestroy"}}},
		{Name: "RWSET-x"},
	} {
		if _, issues := ApplyChangeSet(result, ChangeSet{IPSets: []IPSetChange{ch}}); len(issues) == 0 {
			t.Fatalf("accepted %+v", ch)
		}
	}
	for _, line := range []string{"destroy RWSET-host", "create external hash:net family inet", "add RWSET-missing 192.0.2.1", "create RWSET-x hash:net family inet6"} {
		if _, err := Parse(setMarker + line); err == nil {
			t.Errorf("parsed %q", line)
		}
	}
}
