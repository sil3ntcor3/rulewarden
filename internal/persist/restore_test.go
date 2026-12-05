package persist_test

import (
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/owners"
	"github.com/sil3ntcor3/rulewarden/internal/persist"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

const restoreBase = `*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER - [0:0]
:DOCKER-USER - [0:0]
:RW-FORWARD - [0:0]
-A FORWARD -j DOCKER-USER
-A FORWARD -o docker0 -j DOCKER
-A DOCKER-USER -j RW-FORWARD
-A DOCKER-USER -j RETURN
-A RW-FORWARD -s 203.0.113.0/24 -j DROP
COMMIT
`

func classified(t *testing.T, text string) *rules.Ruleset {
	t.Helper()
	rs, err := rules.ParseLive(text)
	if err != nil {
		t.Fatal(err)
	}
	owners.Classifier{}.Classify(rs)
	return rs
}

func TestRevertRestoresHookInDockerUserWithoutAck(t *testing.T) {
	target := classified(t, restoreBase)
	// Docker restarted: our hook is gone, Docker added a rule and a chain of its own.
	liveText := strings.NewReplacer(
		"-A DOCKER-USER -j RW-FORWARD\n", "-A DOCKER-USER -i docker0 -j RETURN\n",
		":DOCKER-USER - [0:0]\n", ":DOCKER-USER - [0:0]\n:DOCKER-ISOLATION-STAGE-1 - [0:0]\n",
	).Replace(restoreBase)
	live := classified(t, liveText)

	cs := persist.RestoreChangeSet(live, target)
	if keys := touched(cs); strings.Join(keys, ",") != "filter/DOCKER-USER" {
		t.Fatalf("touched %v; want only filter/DOCKER-USER", keys)
	}
	got := rulesText(cs.Changes[0].Desired)
	want := []string{"-j RW-FORWARD", "-i docker0 -j RETURN", "-j RETURN"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("DOCKER-USER = %q; want %q", got, want)
	}
	next, issues := rules.ApplyChangeSet(live, cs)
	if len(issues) > 0 {
		t.Fatalf("issues: %v", issues)
	}
	owners.Classifier{}.Classify(next)
	if acks := executor.RequiredAcks(live, next, cs); len(acks) != 0 {
		t.Fatalf("restoring a hook should need no acknowledgement, got %v", acks)
	}
}

func TestRevertCreatesAndDeletesManagedChains(t *testing.T) {
	target := classified(t, restoreBase)
	live := classified(t, strings.NewReplacer(
		":RW-FORWARD - [0:0]\n", ":LOGDROP - [0:0]\n",
		"-A DOCKER-USER -j RW-FORWARD\n", "",
		"-A RW-FORWARD -s 203.0.113.0/24 -j DROP\n", "",
	).Replace(restoreBase))
	cs := persist.RestoreChangeSet(live, target)
	var ops []string
	for _, ch := range cs.Changes {
		ops = append(ops, string(ch.Op)+" "+ch.Table+"/"+ch.Chain)
	}
	want := "replace filter/DOCKER-USER,create filter/RW-FORWARD,delete filter/LOGDROP"
	if strings.Join(ops, ",") != want {
		t.Fatalf("ops = %v; want %s", ops, want)
	}
	if _, issues := rules.ApplyChangeSet(live, cs); len(issues) > 0 {
		t.Fatalf("issues: %v", issues)
	}
	if cs := persist.RestoreChangeSet(target, target); len(cs.Changes) != 0 {
		t.Fatalf("no-op revert = %+v", cs.Changes)
	}
}

func touched(cs rules.ChangeSet) []string {
	var out []string
	for _, ch := range cs.Changes {
		out = append(out, ch.Table+"/"+ch.Chain)
	}
	return out
}

func rulesText(c *rules.Chain) []string {
	var out []string
	for _, r := range c.Rules {
		out = append(out, rules.RenderRule(r))
	}
	return out
}
