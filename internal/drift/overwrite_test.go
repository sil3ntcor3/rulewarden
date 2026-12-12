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
