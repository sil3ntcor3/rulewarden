package drift

import (
	"reflect"
	"testing"
)

func nstate(family, name, text string) NativeState {
	return NativeState{Family: family, Name: name, Fingerprint: nativeFingerprint(text), Text: text}
}

func TestCompareNativeAddedRemovedChanged(t *testing.T) {
	prev := []NativeState{
		nstate("inet", "gone", "table inet gone {\n}\n"),
		nstate("inet", "vpn", "table inet vpn {\n\tchain a {\n\t\taccept\n\t}\n}\n"),
		nstate("ip", "same", "table ip same {\n}\n"),
	}
	cur := map[string]string{
		"inet vpn":       "table inet vpn {\n\tchain a {\n\t\tdrop\n\t}\n}\n",
		"ip same":        "table ip same {\n}\n",
		"inet firewalld": "table inet firewalld {\n}\n",
	}
	next, changes := CompareNative(prev, cur)
	want := []NativeChange{
		{Family: "inet", Name: "firewalld", Kind: "added"},
		{Family: "inet", Name: "gone", Kind: "removed"},
		{Family: "inet", Name: "vpn", Kind: "changed", Diff: "- \t\taccept\n+ \t\tdrop\n"},
	}
	if !reflect.DeepEqual(changes, want) {
		t.Fatalf("changes = %+v, want %+v", changes, want)
	}
	if len(next) != 3 || next[0].Name != "firewalld" || next[1].Name != "vpn" || next[2].Name != "same" {
		t.Fatalf("next = %+v", next)
	}
	if next[1].Fingerprint != nativeFingerprint(cur["inet vpn"]) {
		t.Errorf("fingerprint not updated: %+v", next[1])
	}
}

func TestCompareNativeUnchanged(t *testing.T) {
	prev := []NativeState{nstate("inet", "vpn", "table inet vpn {\n}\n")}
	next, changes := CompareNative(prev, map[string]string{"inet vpn": "table inet vpn {\n}\n"})
	if len(changes) != 0 || !reflect.DeepEqual(next, prev) {
		t.Fatalf("next = %+v, changes = %+v", next, changes)
	}
	if next, changes := CompareNative(nil, map[string]string{}); len(next) != 0 || len(changes) != 0 {
		t.Fatalf("empty: %+v %+v", next, changes)
	}
}

func TestCompareNativeDiffFormat(t *testing.T) {
	old := "a\nb\nc\nb\n"
	cur := "c\nd\nb\ne\n"
	// multiset difference: old-only lines in old order (a, one b), then new-only in new order (d, e)
	got := nativeDiff(old, cur)
	if want := "- a\n- b\n+ d\n+ e\n"; got != want {
		t.Fatalf("diff = %q, want %q", got, want)
	}
}
