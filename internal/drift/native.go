package drift

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// NativeState is the recorded stateless text of one native nftables table.
type NativeState struct {
	Family, Name string
	Fingerprint  string // hex SHA-256 of Text
	Text         string
}

// NativeChange is a native table that appeared, vanished or changed. Kind is "added",
// "removed" or "changed"; Diff is set for "changed" only.
type NativeChange struct {
	Family, Name, Kind, Diff string
}

func nativeKey(family, name string) string { return family + " " + name }

// nativeFingerprint is the hex SHA-256 of text.
func nativeFingerprint(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

// CompareNative compares the recorded tables with stateless, the current stateless text keyed
// "family name". A recorded table missing from stateless is removed. It returns the new
// recorded set and the changes, both ordered by family and name. The caller must put
// previous text into stateless for tables that exist but could not be listed.
func CompareNative(prev []NativeState, stateless map[string]string) (next []NativeState, changes []NativeChange) {
	old := map[string]NativeState{}
	for _, p := range prev {
		old[nativeKey(p.Family, p.Name)] = p
	}
	for key, text := range stateless {
		family, name, _ := strings.Cut(key, " ")
		st := NativeState{Family: family, Name: name, Fingerprint: nativeFingerprint(text), Text: text}
		next = append(next, st)
		switch p, ok := old[key]; {
		case !ok:
			changes = append(changes, NativeChange{Family: family, Name: name, Kind: "added"})
		case p.Fingerprint != st.Fingerprint:
			changes = append(changes, NativeChange{Family: family, Name: name, Kind: "changed", Diff: nativeDiff(p.Text, text)})
		}
	}
	for _, p := range prev {
		if _, ok := stateless[nativeKey(p.Family, p.Name)]; !ok {
			changes = append(changes, NativeChange{Family: p.Family, Name: p.Name, Kind: "removed"})
		}
	}
	sort.Slice(next, func(i, j int) bool {
		return nativeKey(next[i].Family, next[i].Name) < nativeKey(next[j].Family, next[j].Name)
	})
	sort.Slice(changes, func(i, j int) bool {
		return nativeKey(changes[i].Family, changes[i].Name) < nativeKey(changes[j].Family, changes[j].Name)
	})
	return next, changes
}

// nativeDiff lists the lines only in oldText ("- ", in old order), then those only in newText
// ("+ ", in new order), as multisets.
func nativeDiff(oldText, newText string) string {
	o, n := nativeLines(oldText), nativeLines(newText)
	var b strings.Builder
	for _, l := range multisetSub(o, n) {
		b.WriteString("- " + l + "\n")
	}
	for _, l := range multisetSub(n, o) {
		b.WriteString("+ " + l + "\n")
	}
	return b.String()
}

func nativeLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}
