package drift

import (
	"reflect"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

const (
	dockerRule = "-A DOCKER -d 192.0.2.10/32 -p tcp -m tcp --dport 8080 -j ACCEPT"
	f2bChain   = ":f2b-sshd - [0:0]\n"
)

func touch(table, chain string) []rules.ChainChange {
	return []rules.ChainChange{{Table: table, Chain: chain, Op: rules.OpReplace}}
}

func canon(t *testing.T, table, chain, line string) string {
	t.Helper()
	r := parse(t, "*"+table+"\n:"+chain+" - [0:0]\n"+line+"\nCOMMIT\n")
	return rules.RenderRule(r.Lookup(table, chain).Rules[0])
}

func TestExtractToolEditsAddedRule(t *testing.T) {
	before := parse(t, base)
	after := parse(t, edit(t, "-A DOCKER -i docker0 -j RETURN\nCOMMIT\n*filter", "-A DOCKER -i docker0 -j RETURN\n"+dockerRule+"\nCOMMIT\n*filter"))
	edits := ExtractToolEdits(before, after, touch("nat", "DOCKER"))
	if len(edits) != 1 {
		t.Fatalf("edits = %+v", edits)
	}
	e := edits[0]
	want := canon(t, "nat", "DOCKER", dockerRule)
	if e.Owner != "docker" || e.Table != "nat" || e.Chain != "DOCKER" {
		t.Errorf("edit = %+v", e)
	}
	if !reflect.DeepEqual(e.Added, []string{want}) || len(e.Removed) != 0 {
		t.Errorf("added %q removed %q, want %q", e.Added, e.Removed, want)
	}
	if len(e.Before) != 1 || len(e.After) != 2 || e.After[1] != want {
		t.Errorf("before %q after %q", e.Before, e.After)
	}
}

func TestExtractToolEditsIgnoresUnowned(t *testing.T) {
	before := parse(t, base)
	after := parse(t, edit(t, "--dport 22 -j ACCEPT", "--dport 22 -j DROP"))
	if edits := ExtractToolEdits(before, after, touch("filter", "INPUT")); len(edits) != 0 {
		t.Errorf("edits = %+v", edits)
	}
}

func TestExtractToolEditsSplitsOwners(t *testing.T) {
	b := strings.Replace(base, ":DOCKER-USER", f2bChain+":DOCKER-USER", 1)
	a := strings.Replace(b, "-A FORWARD -o docker0 -j DOCKER\n", "-A FORWARD -o docker0 -j DOCKER\n-A FORWARD -p tcp -j f2b-sshd\n", 1)
	a = strings.Replace(a, "-A FORWARD -j DOCKER-USER\n", "-A FORWARD -j DOCKER-USER\n-A FORWARD -i br0 -j DOCKER\n", 1)
	edits := ExtractToolEdits(parse(t, b), parse(t, a), touch("filter", "FORWARD"))
	if len(edits) != 2 || edits[0].Owner != "docker" || edits[1].Owner != "fail2ban" {
		t.Fatalf("edits = %+v", edits)
	}
	for _, e := range edits {
		if len(e.Added) != 1 || len(e.Removed) != 0 {
			t.Errorf("%s: %+v", e.Owner, e)
		}
	}
}

func overwriteFixture(t *testing.T) (ToolEdit, string) {
	t.Helper()
	before := parse(t, base)
	after := parse(t, edit(t, "-A DOCKER -i docker0 -j RETURN\nCOMMIT\n*filter", "-A DOCKER -i docker0 -j RETURN\n"+dockerRule+"\nCOMMIT\n*filter"))
	return ExtractToolEdits(before, after, touch("nat", "DOCKER"))[0], dockerRule
}

func TestCheckOverwriteMissing(t *testing.T) {
	e, line := overwriteFixture(t)
	c := CheckOverwrite(e, parse(t, base))
	if !c.Overwritten() || !reflect.DeepEqual(c.Missing, e.Added) || len(c.Back) != 0 || c.ChainGone {
		t.Errorf("check = %+v (%s)", c, line)
	}
}

func TestCheckOverwriteHolds(t *testing.T) {
	e, _ := overwriteFixture(t)
	live := parse(t, edit(t, "-A DOCKER -i docker0 -j RETURN\nCOMMIT\n*filter", "-A DOCKER -i docker0 -j RETURN\n"+dockerRule+"\nCOMMIT\n*filter"))
	if c := CheckOverwrite(e, live); c.Overwritten() {
		t.Errorf("check = %+v", c)
	}
}

func TestCheckOverwriteBack(t *testing.T) {
	before := parse(t, base)
	after := parse(t, edit(t, "-A DOCKER -i docker0 -j RETURN\n", ""))
	e := ExtractToolEdits(before, after, touch("nat", "DOCKER"))[0]
	if len(e.Removed) != 1 {
		t.Fatalf("edit = %+v", e)
	}
	c := CheckOverwrite(e, parse(t, base))
	if !reflect.DeepEqual(c.Back, e.Removed) || !c.Overwritten() {
		t.Errorf("check = %+v", c)
	}
}

func TestCheckOverwriteCountsDuplicates(t *testing.T) {
	two := "-A DOCKER -i docker0 -j RETURN\n" + dockerRule + "\n" + dockerRule + "\nCOMMIT\n*filter"
	one := "-A DOCKER -i docker0 -j RETURN\n" + dockerRule + "\nCOMMIT\n*filter"
	const orig = "-A DOCKER -i docker0 -j RETURN\nCOMMIT\n*filter"
	e := ExtractToolEdits(parse(t, base), parse(t, edit(t, orig, two)), touch("nat", "DOCKER"))[0]
	if len(e.Added) != 2 {
		t.Fatalf("added = %q", e.Added)
	}
	c := CheckOverwrite(e, parse(t, edit(t, orig, one)))
	if len(c.Missing) != 1 || !c.Overwritten() {
		t.Errorf("check = %+v", c)
	}
}

func TestCheckOverwriteChainGone(t *testing.T) {
	e, _ := overwriteFixture(t)
	live := parse(t, "*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n")
	if live.Lookup("nat", "DOCKER") != nil {
		t.Fatal("fixture still has chain")
	}
	if c := CheckOverwrite(e, live); !c.ChainGone || !c.Overwritten() {
		t.Errorf("check = %+v", c)
	}
}

// natDockerGone is base without nat/DOCKER (the chain and the jump to it).
func natDockerGone(t *testing.T) string {
	t.Helper()
	out := edit(t, ":DOCKER - [0:0]\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n", "")
	return strings.Replace(out, "-A DOCKER -i docker0 -j RETURN\n", "", 1)
}

// deletedChainEdit is an edit that deleted nat/DOCKER.
func deletedChainEdit(t *testing.T) ToolEdit {
	t.Helper()
	edits := ExtractToolEdits(parse(t, base), parse(t, natDockerGone(t)), []rules.ChainChange{{Table: "nat", Chain: "DOCKER", Op: rules.OpDelete}})
	if len(edits) != 1 || len(edits[0].After) != 0 || len(edits[0].Removed) != 1 || !edits[0].Deleted {
		t.Fatalf("edits = %+v", edits)
	}
	return edits[0]
}

// An edit that emptied nat/DOCKER (the chain stays) is not a deletion: if the chain goes,
// the edit's empty chain is gone.
func TestCheckOverwriteEmptiedChainGone(t *testing.T) {
	emptied := strings.Replace(base, "-A DOCKER -i docker0 -j RETURN\n", "", 1)
	edits := ExtractToolEdits(parse(t, base), parse(t, emptied), touch("nat", "DOCKER"))
	if len(edits) != 1 || len(edits[0].After) != 0 || edits[0].Deleted {
		t.Fatalf("edits = %+v", edits)
	}
	if c := CheckOverwrite(edits[0], parse(t, emptied)); c.Overwritten() {
		t.Errorf("emptied chain live: check = %+v", c)
	}
	if c := CheckOverwrite(edits[0], parse(t, natDockerGone(t))); !c.ChainGone || !c.Overwritten() {
		t.Errorf("chain gone: check = %+v", c)
	}
}

func TestCheckOverwriteDeletedChainStaysGone(t *testing.T) {
	e := deletedChainEdit(t)
	if c := CheckOverwrite(e, parse(t, natDockerGone(t))); c.Overwritten() {
		t.Errorf("check = %+v", c)
	}
}

func TestCheckOverwriteDeletedChainRecreated(t *testing.T) {
	e := deletedChainEdit(t)
	c := CheckOverwrite(e, parse(t, base))
	if c.ChainGone || !reflect.DeepEqual(c.Back, e.Removed) || len(c.Missing) != 0 || !c.Overwritten() {
		t.Errorf("check = %+v", c)
	}
}

func TestCheckOverwriteIgnoresOtherChurn(t *testing.T) {
	e, _ := overwriteFixture(t)
	live := parse(t, edit(t, "-A DOCKER -i docker0 -j RETURN\nCOMMIT\n*filter", "-A DOCKER -i br1 -j RETURN\n"+dockerRule+"\nCOMMIT\n*filter"))
	if c := CheckOverwrite(e, live); c.Overwritten() {
		t.Errorf("check = %+v", c)
	}
}

func TestOverwriteItemNotActionable(t *testing.T) {
	if (Item{Class: ClassOverwrite}).Actionable() {
		t.Error("overwrite item must not be actionable")
	}
}

// A newer version that removes a rule the older edit added, or adds it again (and so watches
// it itself), takes it away from the older edit; one that adds back a rule the older edit
// removed, or removes it again, takes that away too. Counts matter, and After follows.
func TestReduceToolEdit(t *testing.T) {
	a, b, r, x, o := "-s 192.0.2.1/32 -j DROP", "-s 192.0.2.2/32 -j DROP", "-d 198.51.100.2/32 -j ACCEPT",
		"-d 198.51.100.9/32 -j ACCEPT", "-j RETURN"
	older := ToolEdit{Owner: "docker", Table: "filter", Chain: "DOCKER-USER",
		Before: []string{r, x, o}, After: []string{a, b, o}, Added: []string{a, b}, Removed: []string{r, x}}

	// Unrelated newer rules leave it alone.
	if got, changed := ReduceToolEdit(older, []string{"-s 203.0.113.0/24 -j DROP"}, nil); changed || !reflect.DeepEqual(got, older) {
		t.Fatalf("unrelated: %+v, changed %v", got, changed)
	}
	// The newer version removes a and adds r back.
	got, changed := ReduceToolEdit(older, []string{r}, []string{a})
	if !changed || !reflect.DeepEqual(got.Added, []string{b}) || !reflect.DeepEqual(got.Removed, []string{x}) || got.Empty() {
		t.Fatalf("reduced = %+v, changed %v", got, changed)
	}
	if want := []string{r, b, o}; !reflect.DeepEqual(got.After, want) {
		t.Fatalf("after = %q, want %q", got.After, want)
	}
	if !reflect.DeepEqual(older.Added, []string{a, b}) || !reflect.DeepEqual(older.After, []string{a, b, o}) {
		t.Fatal("the older edit was changed in place")
	}
	// A re-apply that adds b again and removes x again takes the rest: nothing is left.
	if got, _ = ReduceToolEdit(got, []string{b}, []string{x}); !got.Empty() {
		t.Fatalf("after the re-apply: %+v", got)
	}

	// Duplicates: two copies added, the newer version removes one.
	dup := ToolEdit{Table: "filter", Chain: "DOCKER-USER", Before: []string{o}, After: []string{a, a, o}, Added: []string{a, a}}
	got, _ = ReduceToolEdit(dup, nil, []string{a})
	if !reflect.DeepEqual(got.Added, []string{a}) || !reflect.DeepEqual(got.After, []string{a, o}) {
		t.Fatalf("duplicate = %+v", got)
	}
	live := parse(t, "*filter\n:DOCKER-USER - [0:0]\n-A DOCKER-USER "+a+"\n-A DOCKER-USER "+o+"\nCOMMIT\n")
	if c := CheckOverwrite(got, live); c.Overwritten() {
		t.Fatalf("one copy left live, as the newer version wants: %+v", c)
	}
}

// ReapplyBase is After with only the edit's own delta undone: unowned rules and other
// changes in After stay, so a Re-apply replays nothing but the edit.
func TestReapplyBase(t *testing.T) {
	a, u, r, o := "-s 192.0.2.1/32 -j DROP", "-s 203.0.113.0/24 -j DROP", "-d 198.51.100.2/32 -j ACCEPT", "-j RETURN"
	// u came with the same version but is not the tool's: it stays in the base.
	e := ToolEdit{Before: []string{o}, After: []string{a, u, o}, Added: []string{a}}
	if got, want := ReapplyBase(e), []string{u, o}; !reflect.DeepEqual(got, want) {
		t.Fatalf("base = %q, want %q", got, want)
	}
	// A removed rule goes back after the rule in front of it in Before.
	e = ToolEdit{Before: []string{u, r, o}, After: []string{a, u, o}, Added: []string{a}, Removed: []string{r}}
	if got, want := ReapplyBase(e), []string{u, r, o}; !reflect.DeepEqual(got, want) {
		t.Fatalf("base = %q, want %q", got, want)
	}
	// A removed rule with no rule of Before in front of it goes to the top.
	e = ToolEdit{Before: []string{r}, After: []string{a}, Added: []string{a}, Removed: []string{r}}
	if got, want := ReapplyBase(e), []string{r}; !reflect.DeepEqual(got, want) {
		t.Fatalf("base = %q, want %q", got, want)
	}
	if !reflect.DeepEqual(e.After, []string{a}) {
		t.Fatal("After was changed in place")
	}
}
