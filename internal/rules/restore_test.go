package rules

import (
	"strings"
	"testing"
)

func TestPayloadHookWithMatches(t *testing.T) {
	hook := mustRule(t, `-i eth0 -m comment --comment "rw hook" -j RW-INPUT`)
	got, err := BuildHookRepair([]HookMove{{Table: "filter", DeleteFrom: []string{"INPUT"}, InsertInto: "INPUT", Rule: hook}})
	if err != nil {
		t.Fatal(err)
	}
	want := "*filter\n" +
		`-D INPUT -i eth0 -m comment --comment "rw hook" -j RW-INPUT` + "\n" +
		`-I INPUT 1 -i eth0 -m comment --comment "rw hook" -j RW-INPUT` + "\n" +
		"COMMIT\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestPayloadHookTablesAndOrder(t *testing.T) {
	got, err := BuildHookRepair([]HookMove{
		{Table: "nat", InsertInto: "PREROUTING", Rule: mustRule(t, "-j RW-PRE")},
		{Table: "filter", DeleteFrom: []string{"FORWARD"}, InsertInto: "DOCKER-USER", Rule: mustRule(t, "-j RW-FORWARD")},
		{Table: "filter", DeleteFrom: []string{"INPUT", "INPUT"}, InsertInto: "INPUT", Rule: mustRule(t, "-j RW-INPUT")},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "*filter\n" +
		"-D FORWARD -j RW-FORWARD\n" +
		"-D INPUT -j RW-INPUT\n" +
		"-D INPUT -j RW-INPUT\n" +
		"-I DOCKER-USER 1 -j RW-FORWARD\n" +
		"-I INPUT 1 -j RW-INPUT\n" +
		"COMMIT\n" +
		"*nat\n" +
		"-I PREROUTING 1 -j RW-PRE\n" +
		"COMMIT\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestPayloadRefusesNonHook(t *testing.T) {
	hook := func() *Rule { return mustRule(t, "-j RW-INPUT") }
	noTarget := mustRule(t, "-s 192.0.2.1")
	cases := map[string][]HookMove{
		"no moves":         nil,
		"target not RW":    {{Table: "filter", DeleteFrom: []string{"INPUT"}, InsertInto: "INPUT", Rule: mustRule(t, "-j ACCEPT")}},
		"no target":        {{Table: "filter", InsertInto: "INPUT", Rule: noTarget}},
		"nil rule":         {{Table: "filter", InsertInto: "INPUT"}},
		"unknown table":    {{Table: "security", InsertInto: "INPUT", Rule: hook()}},
		"insert into RW":   {{Table: "filter", InsertInto: "RW-OTHER", Rule: hook()}},
		"delete from RW":   {{Table: "filter", DeleteFrom: []string{"RW-OTHER"}, InsertInto: "INPUT", Rule: hook()}},
		"bad insert chain": {{Table: "filter", InsertInto: "IN PUT", Rule: hook()}},
		"bad delete chain": {{Table: "filter", DeleteFrom: []string{"-F"}, InsertInto: "INPUT", Rule: hook()}},
		"empty chain":      {{Table: "filter", InsertInto: "", Rule: hook()}},
		"wrong direction":  {{Table: "filter", InsertInto: "INPUT", Rule: mustRule(t, "-o eth0 -j RW-INPUT")}},
		"control char":     {{Table: "filter", InsertInto: "INPUT", Rule: &Rule{Modelled: true, Target: &Target{Name: "RW-INPUT"}, InIface: &Value{Value: "eth0\x01"}}}},
	}
	for name, moves := range cases {
		if got, err := BuildHookRepair(moves); err == nil {
			t.Errorf("%s: expected error, got %q", name, got)
		}
	}
	// A user chain parent is fine.
	if _, err := BuildHookRepair([]HookMove{{Table: "filter", DeleteFrom: []string{"LOCAL-IN"}, InsertInto: "LOCAL-IN", Rule: hook()}}); err != nil {
		t.Errorf("user chain parent: %v", err)
	}
}

func TestCheckRepairPayload(t *testing.T) {
	if err := checkRepairPayload("*filter\n-D INPUT -j RW-A\n-I INPUT 1 -j RW-A\nCOMMIT\n"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n",
		"*filter\n-A INPUT -j RW-A\nCOMMIT\n",
		"*filter\n-F INPUT\nCOMMIT\n",
		"*filter\n-X RW-A\nCOMMIT\n",
		"*filter\n-P INPUT DROP\nCOMMIT\n",
		"*filter\n-R INPUT 1 -j RW-A\nCOMMIT\n",
		"*filter\n-I INPUT 1 -j RW-A \x01\nCOMMIT\n",
		"",
	} {
		if err := checkRepairPayload(bad); err == nil {
			t.Errorf("%q: expected error", strings.TrimSpace(bad))
		}
	}
}
