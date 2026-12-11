package rules

import (
	"errors"
	"strings"
	"testing"
)

func TestApplyChangeSet(t *testing.T) {
	base := rsFrom(t, baseText(t))
	if iss := ValidateRuleset(base); !hasIssue(iss, "filter/RW-MISC/rules[1].matches[0].options[0]", "contains") {
		t.Fatalf("expected the strict schema to reject the base comment, got %v", iss)
	}
	before := Render(base)
	cs := testChangeSet(t, base)
	out, iss := ApplyChangeSet(base, cs)
	if len(iss) > 0 {
		t.Fatalf("issues: %v", iss)
	}
	if Render(base) != before {
		t.Fatal("ApplyChangeSet modified base")
	}
	in := out.Lookup("filter", "INPUT")
	if in.Policy != "DROP" || !in.Builtin || len(in.Rules) != 4 {
		t.Errorf("INPUT = %+v", in)
	}
	if out.Lookup("filter", "RW-OLD") != nil {
		t.Error("RW-OLD not deleted")
	}
	if c := out.Lookup("filter", "RW-WEB"); c == nil || c.Builtin || c.Policy != "" {
		t.Errorf("RW-WEB = %+v", c)
	}
	if out.Lookup("filter", "FORWARD").Policy != "ACCEPT" {
		t.Error("FORWARD policy not set")
	}
	if pre := out.Lookup("nat", "PREROUTING"); pre.Policy != "ACCEPT" {
		t.Errorf("empty desired policy must keep the base policy, got %q", pre.Policy)
	}
	wantWeb := ":RW-WEB -\n-A RW-WEB -s 203.0.113.0/24 -j ACCEPT\n" +
		"-A RW-WEB -m limit --limit 6/min -j LOG --log-prefix \"rw-web: \"\n" +
		"-A RW-WEB -j REJECT --reject-with icmp-port-unreachable\n"
	if got := ChainText("filter", out.Lookup("filter", "RW-WEB")); got != wantWeb {
		t.Errorf("RW-WEB text:\n%s", got)
	}
	// Untouched chains are identical.
	for _, name := range []string{"DOCKER", "DOCKER-FORWARD", "RW-MISC"} {
		if ChainText("filter", out.Lookup("filter", name)) != ChainText("filter", base.Lookup("filter", name)) {
			t.Errorf("%s changed", name)
		}
	}
}

func TestApplyChangeSetIssues(t *testing.T) {
	base := rsFrom(t, baseText(t))
	h := func(table, chain string) string { return ChainHash(table, base.Lookup(table, chain)) }
	user := func(name string, specs ...string) *Chain { return chainOf(t, name, "", specs...) }
	cases := []struct {
		name    string
		changes []ChainChange
		family  Family
		path    string
		msg     string
	}{
		{"conflict", []ChainChange{{Table: "filter", Chain: "INPUT", Op: OpReplace, BaseHash: strings.Repeat("0", 64), Desired: chainOf(t, "INPUT", "ACCEPT")}},
			"", "conflict:filter/INPUT", "changed since"},
		{"missing base hash", []ChainChange{{Table: "filter", Chain: "FORWARD", Op: OpSetPolicy, Policy: "DROP"}},
			"", "filter/FORWARD", "base_hash is required"},
		{"family", nil, "ipv6", "family", "not supported"},
		{"duplicate", []ChainChange{
			{Table: "filter", Chain: "FORWARD", Op: OpSetPolicy, BaseHash: h("filter", "FORWARD"), Policy: "DROP"},
			{Table: "filter", Chain: "FORWARD", Op: OpSetPolicy, BaseHash: h("filter", "FORWARD"), Policy: "ACCEPT"}},
			"", "filter/FORWARD", "more than once"},
		{"unknown table", []ChainChange{{Table: "broute", Chain: "X", Op: OpCreate, Desired: user("X")}}, "", "broute/X", "unknown table"},
		{"empty chain name", []ChainChange{{Table: "filter", Chain: "", Op: OpCreate, Desired: user("")}}, "", "filter/", "invalid"},
		{"newline chain name", []ChainChange{{Table: "filter", Chain: "A\nB", Op: OpCreate, Desired: user("")}}, "", "filter/A\nB", "invalid"},
		{"create existing", []ChainChange{{Table: "filter", Chain: "DOCKER", Op: OpCreate, Desired: user("DOCKER")}}, "", "filter/DOCKER", "already exists"},
		{"create builtin", []ChainChange{{Table: "mangle", Chain: "INPUT", Op: OpCreate, Desired: user("INPUT")}}, "", "mangle/INPUT", "built-in"},
		{"create without desired", []ChainChange{{Table: "filter", Chain: "RW-X", Op: OpCreate}}, "", "filter/RW-X", "desired chain contents"},
		{"create with policy", []ChainChange{{Table: "filter", Chain: "RW-X", Op: OpCreate, Desired: chainOf(t, "RW-X", "DROP")}}, "", "filter/RW-X.policy", "no policy"},
		{"desired name mismatch", []ChainChange{{Table: "filter", Chain: "RW-X", Op: OpCreate, Desired: user("RW-Y")}}, "", "filter/RW-X", "named"},
		{"nil rule", []ChainChange{{Table: "filter", Chain: "RW-X", Op: OpCreate, Desired: &Chain{Rules: []*Rule{nil}}}}, "", "filter/RW-X/rules[0]", "missing"},
		{"bad new chain name", []ChainChange{{Table: "filter", Chain: "RW X", Op: OpCreate, Desired: user("")}}, "", "filter/RW X", "contains"},
		{"replace missing", []ChainChange{{Table: "filter", Chain: "RW-NOPE", Op: OpReplace, Desired: user("RW-NOPE")}}, "", "filter/RW-NOPE", "does not exist"},
		{"replace user with policy", []ChainChange{{Table: "filter", Chain: "DOCKER-USER", Op: OpReplace, BaseHash: h("filter", "DOCKER-USER"), Desired: chainOf(t, "DOCKER-USER", "ACCEPT")}},
			"", "filter/DOCKER-USER.policy", "no policy"},
		{"replace builtin bad policy", []ChainChange{{Table: "filter", Chain: "OUTPUT", Op: OpReplace, BaseHash: h("filter", "OUTPUT"), Desired: chainOf(t, "OUTPUT", "QUEUE")}},
			"", "filter/OUTPUT.policy", "ACCEPT or DROP"},
		{"replace without desired", []ChainChange{{Table: "filter", Chain: "OUTPUT", Op: OpReplace, BaseHash: h("filter", "OUTPUT")}}, "", "filter/OUTPUT", "desired chain contents"},
		{"delete builtin", []ChainChange{{Table: "filter", Chain: "OUTPUT", Op: OpDelete, BaseHash: h("filter", "OUTPUT")}}, "", "filter/OUTPUT", "cannot be deleted"},
		{"delete missing", []ChainChange{{Table: "filter", Chain: "RW-NOPE", Op: OpDelete, BaseHash: "x"}}, "", "filter/RW-NOPE", "does not exist"},
		{"delete referenced", []ChainChange{{Table: "filter", Chain: "RW-OLD", Op: OpDelete, BaseHash: h("filter", "RW-OLD")}}, "", "filter/RW-OLD", "INPUT rule 1 still jumps"},
		{"delete referenced reported at rule", []ChainChange{{Table: "filter", Chain: "RW-OLD", Op: OpDelete, BaseHash: h("filter", "RW-OLD")}}, "", "filter/INPUT/rules[0].target", "does not exist"},
		{"set-policy user", []ChainChange{{Table: "filter", Chain: "DOCKER", Op: OpSetPolicy, BaseHash: h("filter", "DOCKER"), Policy: "DROP"}}, "", "filter/DOCKER", "only built-in"},
		{"set-policy missing", []ChainChange{{Table: "mangle", Chain: "INPUT", Op: OpSetPolicy, Policy: "DROP"}}, "", "mangle/INPUT", "does not exist"},
		{"set-policy bad", []ChainChange{{Table: "filter", Chain: "OUTPUT", Op: OpSetPolicy, BaseHash: h("filter", "OUTPUT"), Policy: "REJECT"}}, "", "filter/OUTPUT.policy", "ACCEPT or DROP"},
		{"unknown op", []ChainChange{{Table: "filter", Chain: "OUTPUT", Op: "rename", BaseHash: h("filter", "OUTPUT")}}, "", "filter/OUTPUT", "unknown operation"},
		{"strict rule check", []ChainChange{{Table: "filter", Chain: "RW-X", Op: OpCreate, Desired: user("RW-X", "-s 192.0.2.300 -j ACCEPT")}}, "", "filter/RW-X/rules[0].source", "IPv4"},
		{"new comment with quote", []ChainChange{{Table: "filter", Chain: "RW-X", Op: OpCreate, Desired: user("RW-X", `-m comment --comment "a'b" -j ACCEPT`)}}, "", "filter/RW-X/rules[0].matches[0].options[0]", "contains"},
		{"new unmodelled rule", []ChainChange{{Table: "filter", Chain: "RW-X", Op: OpCreate, Desired: user("RW-X", "-m recent --set -j ACCEPT")}}, "", "filter/RW-X/rules[0]", "cannot model"},
		{"forged unmodelled jump", []ChainChange{{Table: "filter", Chain: "RW-X", Op: OpCreate, Desired: &Chain{Rules: []*Rule{{Raw: "-m recent --set -j RW-NOPE", Target: &Target{Name: "ACCEPT"}}}}}},
			"", "filter/RW-X/rules[0].target", "RW-NOPE does not exist"},
		{"missing jump target", []ChainChange{{Table: "filter", Chain: "RW-X", Op: OpCreate, Desired: user("RW-X", "-j RW-NOPE")}}, "", "filter/RW-X/rules[0].target", "does not exist"},
		{"loop", []ChainChange{
			{Table: "filter", Chain: "RW-X", Op: OpCreate, Desired: user("RW-X", "-j RW-Y")},
			{Table: "filter", Chain: "RW-Y", Op: OpCreate, Desired: user("RW-Y", "-j RW-X")}},
			"", "filter/RW-X", "jump loop"},
		{"DNAT chain hooked from POSTROUTING", []ChainChange{
			{Table: "nat", Chain: "RW-X", Op: OpCreate, Desired: user("RW-X", "-j DNAT --to-destination 192.0.2.1")},
			{Table: "nat", Chain: "POSTROUTING", Op: OpReplace, BaseHash: h("nat", "POSTROUTING"), Desired: chainOf(t, "POSTROUTING", "ACCEPT", "-j RW-X")}},
			"", "nat/RW-X/rules[0].target", "reached from POSTROUTING"},
		{"untouched docker chain newly reached from wrong hook", []ChainChange{
			{Table: "nat", Chain: "POSTROUTING", Op: OpReplace, BaseHash: h("nat", "POSTROUTING"), Desired: chainOf(t, "POSTROUTING", "ACCEPT", "-j DOCKER")}},
			"", "nat/DOCKER/rules[0].target", "reached from POSTROUTING"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, iss := ApplyChangeSet(base, ChangeSet{Family: tc.family, Changes: tc.changes})
			if !hasIssue(iss, tc.path, tc.msg) {
				t.Errorf("got %v, want %s: %s", iss, tc.path, tc.msg)
			}
		})
	}
	if out, iss := ApplyChangeSet(nil, ChangeSet{}); out != nil || len(iss) != 1 {
		t.Error("nil base")
	}
}

func TestApplyChangeSetPreservedRules(t *testing.T) {
	base := rsFrom(t, baseText(t))
	misc := base.Lookup("filter", "RW-MISC")
	// Move both live rules (the unmodelled one and the odd comment) into a new chain and
	// keep RW-MISC with an extra rule: allowed, because they already exist live.
	newMisc := misc.Clone()
	newMisc.Rules = append(newMisc.Rules, mustRule(t, "-j ACCEPT"))
	moved := &Chain{Name: "RW-MOVED", Rules: []*Rule{misc.Rules[1].Clone(), misc.Rules[0].Clone()}}
	cs := ChangeSet{Changes: []ChainChange{
		{Table: "filter", Chain: "RW-MISC", Op: OpReplace, BaseHash: ChainHash("filter", misc), Desired: newMisc},
		{Table: "filter", Chain: "RW-MOVED", Op: OpCreate, Desired: moved},
	}}
	out, iss := ApplyChangeSet(base, cs)
	if len(iss) > 0 {
		t.Fatalf("issues: %v", iss)
	}
	if got := ChainText("filter", out.Lookup("filter", "RW-MOVED")); !strings.Contains(got, `--comment "it\'s"`) || !strings.Contains(got, "-m recent") {
		t.Errorf("moved chain: %s", got)
	}
	// An unmodelled rule from another table is not "present".
	cs = ChangeSet{Changes: []ChainChange{{Table: "mangle", Chain: "RW-X", Op: OpCreate, Desired: &Chain{Rules: []*Rule{misc.Rules[0].Clone()}}}}}
	out, iss = ApplyChangeSet(base, cs)
	if !hasIssue(iss, "mangle/RW-X/rules[0]", "cannot model") {
		t.Errorf("got %v", iss)
	}
	// Creating in a table missing from base adds the table with its built-in chains.
	if mt := out.Table("mangle"); mt == nil || len(mt.Chains) != 6 || mt.Chains[0].Policy != "ACCEPT" {
		t.Errorf("mangle table = %+v", mt)
	}
}

func TestBuildRestore(t *testing.T) {
	base := rsFrom(t, baseText(t))
	p1, p2, err := BuildRestore(base, testChangeSet(t, base))
	if err != nil {
		t.Fatal(err)
	}
	wantP1 := `*filter
:INPUT DROP [0:0]
:RW-INPUT - [0:0]
:RW-WEB - [0:0]
:RW-OLD - [0:0]
:FORWARD ACCEPT [0:0]
-F INPUT
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -j RW-INPUT
-A INPUT -s 198.51.100.7/32 -j DROP
-A RW-INPUT -p tcp -m tcp --dport 443 -j RW-WEB
-A RW-INPUT -p tcp -m tcp --dport 22 -m comment --comment "ssh access" -j ACCEPT
-A RW-INPUT -p icmp -m icmp --icmp-type 8 -m limit --limit 1/sec -j ACCEPT
-A RW-WEB -s 203.0.113.0/24 -j ACCEPT
-A RW-WEB -m limit --limit 6/min -j LOG --log-prefix "rw-web: "
-A RW-WEB -j REJECT --reject-with icmp-port-unreachable
COMMIT
*nat
:RW-PRE - [0:0]
:PREROUTING ACCEPT [0:0]
-F PREROUTING
-A RW-PRE -d 192.0.2.10/32 -p tcp -m tcp --dport 8443 -j DNAT --to-destination 172.17.0.2:443
-A PREROUTING -j RW-PRE
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
COMMIT
`
	if p1 != wantP1 {
		t.Errorf("phase1:\n%s\nwant:\n%s", p1, wantP1)
	}
	if want := "*filter\n-X RW-OLD\nCOMMIT\n"; p2 != want {
		t.Errorf("phase2 = %q", p2)
	}

	// Invalid change sets produce an IssuesError and no payload.
	bad := ChangeSet{Changes: []ChainChange{{Table: "filter", Chain: "RW-X", Op: OpCreate, Desired: chainOf(t, "RW-X", "", "-j RW-NOPE")}}}
	p1, p2, err = BuildRestore(base, bad)
	var ie *IssuesError
	if !errors.As(err, &ie) || p1 != "" || p2 != "" {
		t.Fatalf("err = %v", err)
	}

	// No deletes, no phase 2.
	cs := ChangeSet{Changes: []ChainChange{{Table: "filter", Chain: "OUTPUT", Op: OpSetPolicy, BaseHash: ChainHash("filter", base.Lookup("filter", "OUTPUT")), Policy: "DROP"}}}
	p1, p2, err = BuildRestore(base, cs)
	if err != nil || p1 != "*filter\n:OUTPUT DROP [0:0]\nCOMMIT\n" || p2 != "" {
		t.Errorf("set-policy payload %q %q %v", p1, p2, err)
	}
}

func TestBuildRollback(t *testing.T) {
	base := rsFrom(t, baseText(t))
	cs := testChangeSet(t, base)
	rb, err := BuildRollback(base, cs)
	if err != nil {
		t.Fatal(err)
	}
	want := `*filter
:INPUT ACCEPT [0:0]
:RW-INPUT - [0:0]
:RW-WEB - [0:0]
:RW-OLD - [0:0]
:FORWARD DROP [0:0]
-F INPUT
-A INPUT -j RW-OLD
-A RW-OLD -s 203.0.113.0/24 -j DROP
COMMIT
*nat
:RW-PRE - [0:0]
:PREROUTING ACCEPT [0:0]
-F PREROUTING
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
COMMIT
`
	if rb != want {
		t.Errorf("rollback:\n%s\nwant:\n%s", rb, want)
	}
	p2, err := BuildRollbackPhase2(base, cs)
	if err != nil || p2 != "*filter\n-X RW-INPUT\n-X RW-WEB\nCOMMIT\n*nat\n-X RW-PRE\nCOMMIT\n" {
		t.Errorf("rollback phase 2 = %q, %v", p2, err)
	}
	// Rollback of a replaced chain with unmodelled and quirky rules is byte-for-byte.
	misc := base.Lookup("filter", "RW-MISC")
	rb, err = BuildRollback(base, ChangeSet{Changes: []ChainChange{{Table: "filter", Chain: "RW-MISC", Op: OpReplace}}})
	if err != nil || !strings.Contains(rb, "-A RW-MISC "+misc.Rules[0].Raw+"\n") || !strings.Contains(rb, `-A RW-MISC -m comment --comment "it\'s" -j RETURN`) {
		t.Errorf("rollback of RW-MISC: %q %v", rb, err)
	}

	errCases := []struct {
		name string
		base *Ruleset
		ch   ChainChange
	}{
		{"nil base", nil, ChainChange{}},
		{"unknown table", base, ChainChange{Table: "broute", Chain: "X", Op: OpCreate}},
		{"bad chain name", base, ChainChange{Table: "filter", Chain: "A\nB", Op: OpCreate}},
		{"create existing", base, ChainChange{Table: "filter", Chain: "DOCKER", Op: OpCreate}},
		{"replace missing", base, ChainChange{Table: "filter", Chain: "RW-NOPE", Op: OpReplace}},
		{"set-policy user", base, ChainChange{Table: "filter", Chain: "DOCKER", Op: OpSetPolicy}},
		{"unknown op", base, ChainChange{Table: "filter", Chain: "DOCKER", Op: "x"}},
		{"unsafe base rule", rsWithRule(&Rule{Raw: "-j ACCEPT\n-j DROP"}), ChainChange{Table: "filter", Chain: "INPUT", Op: OpReplace}},
		{"bad base policy", rsWithPolicy("QUEUE"), ChainChange{Table: "filter", Chain: "INPUT", Op: OpSetPolicy}},
		{"bad base policy replace", rsWithPolicy(""), ChainChange{Table: "filter", Chain: "INPUT", Op: OpReplace}},
	}
	for _, tc := range errCases {
		if _, err := BuildRollback(tc.base, ChangeSet{Changes: []ChainChange{tc.ch}}); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
		if _, err := BuildRollbackPhase2(tc.base, ChangeSet{Changes: []ChainChange{tc.ch}}); err == nil {
			t.Errorf("%s: expected phase 2 error", tc.name)
		}
	}
	dup := ChainChange{Table: "filter", Chain: "RW-X", Op: OpCreate}
	if _, err := BuildRollback(base, ChangeSet{Changes: []ChainChange{dup, dup}}); err == nil {
		t.Error("duplicate change: expected error")
	}
}

func rsWithRule(r *Rule) *Ruleset {
	return &Ruleset{Tables: []*Table{{Name: "filter", Chains: []*Chain{{Name: "INPUT", Builtin: true, Policy: "ACCEPT", Rules: []*Rule{r}}}}}}
}

func rsWithPolicy(p string) *Ruleset {
	return &Ruleset{Tables: []*Table{{Name: "filter", Chains: []*Chain{{Name: "INPUT", Builtin: true, Policy: p}}}}}
}

func TestCheckPayload(t *testing.T) {
	for _, ok := range []string{"", "*filter\n:INPUT ACCEPT [0:0]\n-F INPUT\n-A INPUT -j ACCEPT\nCOMMIT\n", "*filter\n-X RW-A\nCOMMIT\n"} {
		if err := checkPayload(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"*filter\n-D INPUT 1\nCOMMIT\n", "*filter\n\nCOMMIT\n", "*filter\n-A INPUT \x01\nCOMMIT\n"} {
		if err := checkPayload(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestClone(t *testing.T) {
	base := rsFrom(t, baseText(t))
	r := mustRule(t, "! -s 192.0.2.1 -d 192.0.2.2 -i a -o b -p tcp -f -m tcp --dport 1 -j LOG --log-prefix x")
	base.Tables[0].Chains[0].Rules = append(base.Tables[0].Chains[0].Rules, r)
	c := base.Clone()
	if Render(c) != Render(base) {
		t.Fatal("clone renders differently")
	}
	cr := c.Tables[0].Chains[0].Rules[len(c.Tables[0].Chains[0].Rules)-1]
	cr.Source.Value = "x"
	cr.Matches[0].Options[0].Args[0] = "2"
	cr.Target.Options[0].Args[0] = "y"
	cr.Fragment.Negated = true
	if r.Source.Value != "192.0.2.1" || r.Matches[0].Options[0].Args[0] != "1" || r.Target.Options[0].Args[0] != "x" || r.Fragment.Negated {
		t.Error("clone shares memory with the original")
	}
	var nrs *Ruleset
	var nt *Table
	var nc *Chain
	var nr *Rule
	if nrs.Clone() != nil || nt.Clone() != nil || nc.Clone() != nil || nr.Clone() != nil {
		t.Error("nil clones")
	}
	if cloneOptions(nil) != nil {
		t.Error("nil options")
	}
}

// A live LOG rule whose prefix the strict schema now rejects (a single quote) stays
// valid when it is preserved, and renders exactly as iptables-save printed it; a new
// rule with the same prefix is rejected.
func TestApplyChangeSetPreservesLiveLogPrefixWithQuote(t *testing.T) {
	const live = `-A RW-LOG -j LOG --log-prefix "it\'s: "`
	base := rsFrom(t, "*filter\n:INPUT ACCEPT [0:0]\n:RW-LOG - [0:0]\n"+live+"\nCOMMIT\n")
	c := base.Lookup("filter", "RW-LOG")
	desired := c.Clone()
	desired.Rules = append(desired.Rules, mustRule(t, "-j RETURN"))
	out, iss := ApplyChangeSet(base, ChangeSet{Changes: []ChainChange{
		{Table: "filter", Chain: "RW-LOG", Op: OpReplace, BaseHash: ChainHash("filter", c), Desired: desired},
	}})
	if len(iss) > 0 {
		t.Fatalf("preserved live rule rejected: %v", iss)
	}
	if got := ChainText("filter", out.Lookup("filter", "RW-LOG")); !strings.Contains(got, live+"\n") {
		t.Errorf("preserved rule renders differently:\n%s", got)
	}
	desired = c.Clone()
	desired.Rules = append(desired.Rules, mustRule(t, `-j LOG --log-prefix "bob's: "`))
	_, iss = ApplyChangeSet(base, ChangeSet{Changes: []ChainChange{
		{Table: "filter", Chain: "RW-LOG", Op: OpReplace, BaseHash: ChainHash("filter", c), Desired: desired},
	}})
	if !hasIssue(iss, "filter/RW-LOG/rules[1].target.options[0]", "no quotes or backslashes") {
		t.Errorf("new rule with a quote in its log prefix: issues %v", iss)
	}
}
