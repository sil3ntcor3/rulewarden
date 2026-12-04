package web

import (
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

const baseDoc = `*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:RW-INPUT - [0:0]
:OLD - [0:0]
-A INPUT -j RW-INPUT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A RW-INPUT -p tcp -m tcp --dport 443 -j ACCEPT
COMMIT
`

func mustParse(t *testing.T, doc string) *rules.Ruleset {
	t.Helper()
	rs, err := rules.Parse(doc)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func mustRule(t *testing.T, spec string) *rules.Rule {
	t.Helper()
	r, err := rules.ParseRule(spec)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func chainLines(c *rules.Chain) string {
	var b []string
	for _, r := range c.Rules {
		b = append(b, rules.RenderRule(r))
	}
	return strings.Join(b, "|")
}

func TestDraftOps(t *testing.T) {
	base := mustParse(t, baseDoc)
	var cs rules.ChangeSet

	if err := InsertRule(base, &cs, "filter", "RW-INPUT", 0, mustRule(t, "-p tcp -m tcp --dport 80 -j ACCEPT")); err != nil {
		t.Fatal(err)
	}
	if len(cs.Changes) != 1 || cs.Changes[0].Op != rules.OpReplace || cs.Changes[0].BaseHash == "" {
		t.Fatalf("changes = %+v", cs.Changes)
	}
	if got := chainLines(DraftChain(base, &cs, "filter", "RW-INPUT")); !strings.HasPrefix(got, "-p tcp -m tcp --dport 80") {
		t.Fatalf("draft = %s", got)
	}
	if err := MoveRule(base, &cs, "filter", "RW-INPUT", 0, 1); err != nil {
		t.Fatal(err)
	}
	if got := chainLines(DraftChain(base, &cs, "filter", "RW-INPUT")); !strings.HasSuffix(got, "--dport 80 -j ACCEPT") {
		t.Fatalf("after move = %s", got)
	}
	if err := DeleteRule(base, &cs, "filter", "RW-INPUT", 1); err != nil {
		t.Fatal(err)
	}
	if len(cs.Changes) != 0 {
		t.Fatalf("back to base should drop the change: %+v", cs.Changes)
	}

	// Policy only → set-policy; then a rule edit → replace keeping the policy.
	if err := SetPolicy(base, &cs, "filter", "INPUT", "DROP"); err != nil {
		t.Fatal(err)
	}
	if cs.Changes[0].Op != rules.OpSetPolicy || cs.Changes[0].Policy != "DROP" {
		t.Fatalf("%+v", cs.Changes[0])
	}
	if err := ReplaceRule(base, &cs, "filter", "INPUT", 1, mustRule(t, "-p tcp -m tcp --dport 2222 -j ACCEPT")); err != nil {
		t.Fatal(err)
	}
	if ch := cs.Changes[0]; ch.Op != rules.OpReplace || ch.Desired.Policy != "DROP" {
		t.Fatalf("%+v", ch)
	}
	if err := SetPolicy(base, &cs, "filter", "RW-INPUT", "DROP"); err == nil {
		t.Fatal("policy on user chain accepted")
	}
	if err := SetPolicy(base, &cs, "filter", "INPUT", "REJECT"); err == nil {
		t.Fatal("REJECT policy accepted")
	}

	// Chains.
	if err := CreateChain(base, &cs, "filter", "RW-WEB"); err != nil {
		t.Fatal(err)
	}
	if err := InsertRule(base, &cs, "filter", "RW-WEB", -1, mustRule(t, "-j RETURN")); err != nil {
		t.Fatal(err)
	}
	if i := findChange(&cs, "filter", "RW-WEB"); cs.Changes[i].Op != rules.OpCreate || len(cs.Changes[i].Desired.Rules) != 1 {
		t.Fatalf("%+v", cs.Changes[i])
	}
	for _, bad := range []string{"INPUT", "", "has space", strings.Repeat("A", 29), "ACCEPT", "OLD", "RW-WEB"} {
		if err := CreateChain(base, &cs, "filter", bad); err == nil {
			t.Errorf("CreateChain(%q) accepted", bad)
		}
	}
	if err := DeleteChain(base, &cs, "filter", "RW-WEB"); err != nil || findChange(&cs, "filter", "RW-WEB") >= 0 {
		t.Fatalf("deleting a created chain should drop it: %v", err)
	}
	if err := DeleteChain(base, &cs, "filter", "OLD"); err != nil {
		t.Fatal(err)
	}
	if err := InsertRule(base, &cs, "filter", "OLD", 0, mustRule(t, "-j RETURN")); err != errChainDeleted {
		t.Fatalf("edit of deleted chain: %v", err)
	}
	if err := CreateChain(base, &cs, "filter", "OLD"); err != nil || findChange(&cs, "filter", "OLD") >= 0 {
		t.Fatalf("re-create should undo the delete: %v", err)
	}
	if err := DeleteChain(base, &cs, "filter", "INPUT"); err == nil {
		t.Fatal("deleting a built-in accepted")
	}
	if err := DeleteChain(base, &cs, "filter", "NOPE"); err == nil {
		t.Fatal("deleting a missing chain accepted")
	}
	if err := ReplaceRule(base, &cs, "filter", "INPUT", 9, mustRule(t, "-j ACCEPT")); err == nil {
		t.Fatal("out of range replace accepted")
	}
	if err := MoveRule(base, &cs, "filter", "INPUT", 0, 5); err == nil {
		t.Fatal("out of range move accepted")
	}
	if err := InsertRule(base, &cs, "filter", "NOPE", 0, mustRule(t, "-j ACCEPT")); err == nil {
		t.Fatal("insert into missing chain accepted")
	}

	// The draft must be valid against base.
	if _, issues := rules.ApplyChangeSet(base, cs); len(issues) != 0 {
		t.Fatalf("issues: %v", issues)
	}
	if got := TouchedKeys(cs); len(got) != 1 || got[0] != "filter/INPUT" {
		t.Fatalf("touched = %v", got)
	}
}

func TestRebaseDraft(t *testing.T) {
	base := mustParse(t, baseDoc)
	var cs rules.ChangeSet
	_ = InsertRule(base, &cs, "filter", "RW-INPUT", -1, mustRule(t, "-j RETURN"))
	_ = CreateChain(base, &cs, "filter", "NEW")
	_ = DeleteChain(base, &cs, "filter", "OLD")

	// Live moved on: INPUT changed (not touched), RW-INPUT changed (touched), OLD gone.
	live := mustParse(t, strings.Replace(strings.Replace(baseDoc, "--dport 443", "--dport 8443", 1), ":OLD - [0:0]\n", "", 1))
	out, conflicts := RebaseDraft(live, cs)
	if len(conflicts) != 1 || conflicts[0] != "filter/RW-INPUT" {
		t.Fatalf("conflicts = %v", conflicts)
	}
	if len(out.Changes) != 2 { // RW-INPUT (refreshed) and NEW; OLD dropped
		t.Fatalf("changes = %+v", out.Changes)
	}
	if _, issues := rules.ApplyChangeSet(live, out); len(issues) != 0 {
		t.Fatalf("rebased draft does not apply: %v", issues)
	}
}

func TestLoadConfig(t *testing.T) {
	env := map[string]string{
		"RULEWARDEN_LISTEN":          "192.0.2.10:9443",
		"RULEWARDEN_TRUSTED_PROXIES": "192.0.2.1, 198.51.100.0/24",
		"RULEWARDEN_SSH_PORTS":       "22,2222",
	}
	c, err := LoadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if c.UIPort() != 9443 || len(c.TrustedProxies) != 2 || len(c.SSHPorts) != 2 || c.DataDir != "/data" {
		t.Fatalf("%+v", c)
	}
	for k, v := range map[string]string{
		"RULEWARDEN_LISTEN":          "nope",
		"RULEWARDEN_TRUSTED_PROXIES": "not-an-ip",
		"RULEWARDEN_SSH_PORTS":       "0",
		"RULEWARDEN_TLS_CERT":        "/x.pem",
	} {
		if _, err := LoadConfig(func(key string) string {
			if key == k {
				return v
			}
			return ""
		}); err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
}
