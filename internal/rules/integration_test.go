//go:build integration

// Integration tests against the real iptables binaries. They change the firewall of the
// network namespace they run in, so they refuse to run unless that namespace has no
// interface other than lo (scripts/dev.sh --priv runs them with --network none).
//
//	scripts/dev.sh --priv go test -tags integration ./internal/rules/...
package rules

import (
	"bytes"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

// requireThrowawayNetns skips unless we are root in a namespace whose only interface is lo.
func requireThrowawayNetns(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("integration tests need root (run with scripts/dev.sh --priv)")
	}
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		t.Skipf("cannot read /proc/net/dev: %v", err)
	}
	for _, l := range strings.Split(string(b), "\n")[2:] {
		name, _, ok := strings.Cut(strings.TrimSpace(l), ":")
		if ok && name != "lo" {
			t.Skipf("refusing to touch iptables: interface %q present, this is not a throwaway netns", name)
		}
	}
	if _, err := exec.LookPath("iptables-restore"); err != nil {
		t.Skip("iptables-restore not installed")
	}
}

// ipt runs an iptables tool with stdin, never through a shell.
func ipt(t *testing.T, stdin string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %v: %v\n%s\ninput:\n%s", name, args, err, errb.String(), stdin)
	}
	return out.String()
}

func save(t *testing.T) string { return ipt(t, "", "iptables-save") }

// chainLines splits iptables-save output into table -> chain -> lines (the declaration,
// with counters, then the chain's -A lines in order).
func chainLines(text string) map[string]map[string][]string {
	out := map[string]map[string][]string{}
	var table string
	for _, l := range strings.Split(text, "\n") {
		switch {
		case strings.HasPrefix(l, "*"):
			table = l[1:]
			out[table] = map[string][]string{}
		case strings.HasPrefix(l, ":"):
			name, _, _ := strings.Cut(l[1:], " ")
			out[table][name] = []string{l}
		case strings.HasPrefix(l, "-A "):
			name, _, _ := strings.Cut(l[3:], " ")
			out[table][name] = append(out[table][name], l)
		}
	}
	return out
}

// withoutCounters drops " [p:b]" from a declaration line.
func withoutCounters(lines []string) []string {
	out := append([]string(nil), lines...)
	if len(out) > 0 {
		if i := strings.LastIndex(out[0], " ["); i > 0 {
			out[0] = out[0][:i]
		}
	}
	return out
}

func resetAllTables(t *testing.T) {
	t.Helper()
	var b strings.Builder
	for _, table := range []string{"raw", "mangle", "nat", "filter"} {
		b.WriteString("*" + table + "\n")
		for _, c := range BuiltinChains[table] {
			b.WriteString(":" + c + " ACCEPT [0:0]\n")
		}
		b.WriteString("COMMIT\n")
	}
	ipt(t, b.String(), "iptables-restore")
}

func TestIntegrationApplyAndRollback(t *testing.T) {
	requireThrowawayNetns(t)
	resetAllTables(t)

	// Load the Docker-like base and take the snapshot S0 from the kernel.
	ipt(t, baseText(t), "iptables-restore")
	s0 := save(t)
	base, err := Parse(s0)
	if err != nil {
		t.Fatalf("parse S0: %v", err)
	}
	before := chainLines(s0)
	wantBase := chainLines(baseText(t))
	for table, chains := range wantBase {
		for name, lines := range chains {
			if got := withoutCounters(before[table][name]); !reflect.DeepEqual(got, withoutCounters(lines)) {
				t.Errorf("base %s/%s not canonical:\n got %q\nwant %q", table, name, got, lines)
			}
		}
	}

	cs := testChangeSet(t, base)
	p1, p2, err := BuildRestore(base, cs)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := BuildRollback(base, cs)
	if err != nil {
		t.Fatal(err)
	}
	rb2, err := BuildRollbackPhase2(base, cs)
	if err != nil {
		t.Fatal(err)
	}
	// Both payloads pass iptables-restore --test before anything is applied.
	ipt(t, p1, "iptables-restore", "--test", "--noflush")
	ipt(t, rb, "iptables-restore", "--test", "--noflush")

	// Apply: phase 1, then phase 2.
	ipt(t, p1, "iptables-restore", "--noflush")
	ipt(t, p2, "iptables-restore", "--noflush")
	s1 := save(t)
	after := chainLines(s1)
	expected, iss := ApplyChangeSet(base, cs)
	if len(iss) > 0 {
		t.Fatal(iss)
	}
	live, err := Parse(s1)
	if err != nil {
		t.Fatalf("parse S1: %v", err)
	}
	touched := map[string]bool{}
	for _, ch := range cs.Changes {
		touched[ch.Table+"/"+ch.Chain] = true
		got := after[ch.Table][ch.Chain]
		if ch.Op == OpDelete {
			if got != nil {
				t.Errorf("%s/%s still exists after phase 2: %q", ch.Table, ch.Chain, got)
			}
			continue
		}
		want := strings.Split(strings.TrimSuffix(ChainText(ch.Table, expected.Lookup(ch.Table, ch.Chain)), "\n"), "\n")
		if !reflect.DeepEqual(withoutCounters(got), want) {
			t.Errorf("%s/%s after apply:\n got %q\nwant %q", ch.Table, ch.Chain, withoutCounters(got), want)
		}
		if a, b := ChainText(ch.Table, live.Lookup(ch.Table, ch.Chain)), ChainText(ch.Table, expected.Lookup(ch.Table, ch.Chain)); a != b {
			t.Errorf("%s/%s: parsed live text differs from expected:\n%s\n%s", ch.Table, ch.Chain, a, b)
		}
	}
	for table, chains := range before {
		for name, lines := range chains {
			if touched[table+"/"+name] {
				continue
			}
			if !reflect.DeepEqual(after[table][name], lines) {
				t.Errorf("untouched %s/%s changed:\n got %q\nwant %q", table, name, after[table][name], lines)
			}
		}
	}

	// Roll back: every touched chain returns to S0, created chains disappear.
	ipt(t, rb, "iptables-restore", "--noflush")
	ipt(t, rb2, "iptables-restore", "--noflush")
	s2 := save(t)
	if got := chainLines(s2); !reflect.DeepEqual(got, before) {
		t.Errorf("after rollback:\n%s\nwant:\n%s", s2, s0)
	}
	rolled, err := Parse(s2)
	if err != nil {
		t.Fatal(err)
	}
	if Render(rolled) != Render(base) {
		t.Error("rendered ruleset after rollback differs from base")
	}
}

// TestIntegrationCanonicalForms loads every canonCases input into the kernel and checks
// that iptables-save prints exactly what RenderRule predicts.
func TestIntegrationCanonicalForms(t *testing.T) {
	requireThrowawayNetns(t)
	resetAllTables(t)
	byTable := map[string][]int{}
	var order []string
	for i, tc := range canonCases {
		if _, ok := byTable[tc.table]; !ok {
			order = append(order, tc.table)
		}
		byTable[tc.table] = append(byTable[tc.table], i)
	}
	for _, table := range order {
		var b strings.Builder
		b.WriteString("*" + table + "\n")
		if table == "filter" {
			b.WriteString(":RW-A - [0:0]\n:RW-B - [0:0]\n")
		}
		want := map[string][]string{}
		for _, i := range byTable[table] {
			tc := canonCases[i]
			b.WriteString("-A " + tc.chain + " " + tc.in + "\n")
			want[tc.chain] = append(want[tc.chain], "-A "+tc.chain+" "+RenderRule(mustRule(t, tc.in)))
		}
		b.WriteString("COMMIT\n")
		ipt(t, b.String(), "iptables-restore", "--noflush")
		got := chainLines(ipt(t, "", "iptables-save", "-t", table))[table]
		for chain, lines := range want {
			if g := got[chain][1:]; !reflect.DeepEqual(g, lines) {
				for k := range lines {
					if k >= len(g) || g[k] != lines[k] {
						t.Errorf("%s/%s rule %d:\n kernel: %q\npredict: %q", table, chain, k, at(g, k), lines[k])
					}
				}
			}
		}
	}
}

func at(s []string, i int) string {
	if i < len(s) {
		return s[i]
	}
	return "<missing>"
}
