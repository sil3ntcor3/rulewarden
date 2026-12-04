package diff

import (
	"reflect"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

func kinds(ls []Line) string {
	var b []string
	for _, l := range ls {
		b = append(b, string(l.Kind))
	}
	return strings.Join(b, ",")
}

func TestLines(t *testing.T) {
	cases := []struct {
		name     string
		old, new []string
		want     string
	}{
		{"identical", []string{"a", "b"}, []string{"a", "b"}, "unchanged,unchanged"},
		{"append", []string{"a"}, []string{"a", "b"}, "unchanged,added"},
		{"remove", []string{"a", "b"}, []string{"a"}, "unchanged,removed"},
		{"modify", []string{"a", "b", "c"}, []string{"a", "x", "c"}, "unchanged,modified,unchanged"},
		{"move", []string{"a", "b", "c"}, []string{"b", "c", "a"}, "unchanged,unchanged,moved"},
		{"empty to some", nil, []string{"a"}, "added"},
		{"some to empty", []string{"a"}, nil, "removed"},
		{"both empty", nil, nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := kinds(Lines(c.old, c.new)); got != c.want {
				t.Errorf("Lines(%v,%v) = %s, want %s", c.old, c.new, got, c.want)
			}
		})
	}
}

func TestLinesIndexes(t *testing.T) {
	ls := Lines([]string{"a", "b"}, []string{"a", "x", "b"})
	want := []Line{
		{Kind: Unchanged, OldIndex: 1, NewIndex: 1, Old: "a", New: "a"},
		{Kind: Added, NewIndex: 2, New: "x"},
		{Kind: Unchanged, OldIndex: 2, NewIndex: 3, Old: "b", New: "b"},
	}
	if !reflect.DeepEqual(ls, want) {
		t.Fatalf("got %+v", ls)
	}
}

func TestPositionalFallback(t *testing.T) {
	a := make([]string, maxLCS+1)
	b := make([]string, maxLCS+1)
	for i := range a {
		a[i], b[i] = "r", "r"
	}
	b[5] = "changed"
	got := Lines(a, b)
	var mod int
	for _, l := range got {
		if l.Kind == Modified {
			mod++
		}
	}
	if mod != 1 {
		t.Fatalf("modified = %d, want 1", mod)
	}
}

const before = `*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:OLD - [0:0]
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 8080 -j ACCEPT
-A OLD -j RETURN
COMMIT
`

const after = `*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:RW-WEB - [0:0]
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT
-A RW-WEB -s 203.0.113.0/24 -j ACCEPT
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
COMMIT
`

func TestRulesets(t *testing.T) {
	a, err := rules.Parse(before)
	if err != nil {
		t.Fatal(err)
	}
	b, err := rules.Parse(after)
	if err != nil {
		t.Fatal(err)
	}
	got := Rulesets(a, b)
	summary := map[string]ChainStatus{}
	for _, c := range got {
		summary[c.Table+"/"+c.Chain] = c.Status
	}
	want := map[string]ChainStatus{
		"filter/INPUT":  ChainChanged,
		"filter/OLD":    ChainRemoved,
		"filter/RW-WEB": ChainAdded,
	}
	if !reflect.DeepEqual(summary, want) {
		t.Fatalf("summary = %v, want %v", summary, want)
	}
	for _, c := range got {
		if c.Chain == "INPUT" {
			if c.OldPolicy != "ACCEPT" || c.NewPolicy != "DROP" {
				t.Errorf("policies %q -> %q", c.OldPolicy, c.NewPolicy)
			}
			ad, rm, mod, mv := c.Counts()
			if ad != 0 || rm != 0 || mod != 1 || mv != 0 {
				t.Errorf("counts = %d %d %d %d", ad, rm, mod, mv)
			}
		}
	}
	// Policy-only change.
	pc := Chains("filter", &rules.Chain{Name: "INPUT", Policy: "ACCEPT"}, &rules.Chain{Name: "INPUT", Policy: "DROP"})
	if pc.Status != ChainChanged {
		t.Errorf("policy-only status %s", pc.Status)
	}
	if s := Chains("filter", nil, nil); s.Changed() {
		t.Error("nil/nil changed")
	}
	if len(Rulesets(a, a)) != 0 {
		t.Error("self-diff not empty")
	}
}
