package diff

import (
	"reflect"
	"testing"
)

func TestMergeRollback(t *testing.T) {
	cases := []struct {
		name               string
		ours, base, theirs []string
		want               []string
		wantConflicts      int
	}{
		{
			name: "no concurrent change returns ours",
			ours: []string{"a", "b"}, base: []string{"a", "b", "mine"}, theirs: []string{"a", "b", "mine"},
			want: []string{"a", "b"},
		},
		{
			name: "docker appends after our rule: anchor falls back to a common rule",
			ours: []string{"a", "b"}, base: []string{"a", "b", "mine"}, theirs: []string{"a", "b", "mine", "docker"},
			want: []string{"a", "b", "docker"},
		},
		{
			name: "docker inserts at top",
			ours: []string{"a", "b"}, base: []string{"mine", "a", "b"}, theirs: []string{"docker", "mine", "a", "b"},
			want: []string{"docker", "a", "b"},
		},
		{
			name: "docker inserts in the middle after a common rule",
			ours: []string{"a", "b", "c"}, base: []string{"a", "b", "c"}, theirs: []string{"a", "docker", "b", "c"},
			want: []string{"a", "docker", "b", "c"},
		},
		{
			name: "other tool removes a rule that exists in ours",
			ours: []string{"a", "stale", "b"}, base: []string{"a", "stale", "b", "mine"}, theirs: []string{"a", "b", "mine"},
			want: []string{"a", "b"},
		},
		{
			name: "other tool removes our own added rule: conflict, ours wins",
			ours: []string{"a"}, base: []string{"a", "mine"}, theirs: []string{"a"},
			want: []string{"a"}, wantConflicts: 1,
		},
		{
			name: "several additions keep their relative order",
			ours: []string{"a"}, base: []string{"a", "mine"}, theirs: []string{"x", "a", "y", "mine", "z"},
			want: []string{"x", "a", "y", "z"},
		},
		{
			name: "replacement by the other tool",
			ours: []string{"a", "old"}, base: []string{"a", "old"}, theirs: []string{"a", "new"},
			want: []string{"a", "new"},
		},
		{
			name: "empty ours",
			ours: nil, base: []string{"mine"}, theirs: []string{"mine", "docker"},
			want: []string{"docker"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, conf := MergeRollback(c.ours, c.base, c.theirs)
			if len(got) == 0 {
				got = nil
			}
			want := c.want
			if len(want) == 0 {
				want = nil
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("merged = %v, want %v", got, want)
			}
			if len(conf) != c.wantConflicts {
				t.Errorf("conflicts = %v, want %d", conf, c.wantConflicts)
			}
		})
	}
}

func TestMergeRollbackDoesNotAliasInput(t *testing.T) {
	ours := []string{"a", "b"}
	got, _ := MergeRollback(ours, []string{"a"}, []string{"x", "a"})
	got[0] = "mutated"
	if ours[0] != "a" {
		t.Fatal("ours was mutated")
	}
}

// FuzzMergeRollback checks invariants: no panic; when theirs == base the result is ours;
// every rule the other tool added appears in the result.
func FuzzMergeRollback(f *testing.F) {
	f.Add("a,b", "a,b,m", "a,b,m,d")
	f.Add("", "m", "d,m")
	f.Fuzz(func(t *testing.T, o, b, th string) {
		split := func(s string) []string {
			if s == "" {
				return nil
			}
			var out []string
			cur := ""
			for _, r := range s {
				if r == ',' {
					out = append(out, cur)
					cur = ""
					continue
				}
				cur += string(r)
			}
			return append(out, cur)
		}
		ours, base, theirs := split(o), split(b), split(th)
		if len(ours) > 50 || len(base) > 50 || len(theirs) > 50 {
			return
		}
		got, _ := MergeRollback(ours, base, base)
		if !reflect.DeepEqual(append([]string{}, got...), append([]string{}, ours...)) {
			t.Fatalf("theirs==base: got %v want %v", got, ours)
		}
		got, _ = MergeRollback(ours, base, theirs)
		for _, op := range lcsOps(base, theirs) {
			if op.kind == Added && index(got, op.text) < 0 {
				t.Fatalf("added %q missing from %v", op.text, got)
			}
		}
	})
}

func TestMergeReapply(t *testing.T) {
	cases := []struct {
		name                string
		ours, base, theirs  []string
		want                []string
		conflicts           int
		rollbackWouldDiffer bool // MergeRollback gives another answer
	}{
		{name: "theirs unchanged", ours: []string{"Y", "own"}, base: []string{"own"}, theirs: []string{"own"}, want: []string{"Y", "own"}},
		{name: "common add is kept once and anchors", ours: []string{"Y1", "Y2", "own"}, base: []string{"own"},
			theirs: []string{"Y2", "Z", "own"}, want: []string{"Y1", "Y2", "Z", "own"}, rollbackWouldDiffer: true},
		{name: "fully live again", ours: []string{"Y", "own"}, base: []string{"own"}, theirs: []string{"Y", "own"},
			want: []string{"Y", "own"}, rollbackWouldDiffer: true},
		{name: "extra copy in theirs is kept", ours: []string{"X"}, base: nil, theirs: []string{"X", "A", "X"},
			want: []string{"X", "A", "X"}, rollbackWouldDiffer: true},
		{name: "both removed", ours: []string{"Y", "own"}, base: []string{"own", "X"}, theirs: []string{"own"},
			want: []string{"Y", "own"}, conflicts: 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, conflicts := MergeReapply(c.ours, c.base, c.theirs)
			if !reflect.DeepEqual(got, c.want) || len(conflicts) != c.conflicts {
				t.Fatalf("got %q, conflicts %+v; want %q, %d conflicts", got, conflicts, c.want, c.conflicts)
			}
			if rb, _ := MergeRollback(c.ours, c.base, c.theirs); reflect.DeepEqual(rb, got) == c.rollbackWouldDiffer {
				t.Fatalf("MergeRollback = %q; differs from MergeReapply: want %v", rb, c.rollbackWouldDiffer)
			}
		})
	}
}
