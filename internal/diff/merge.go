package diff

// Conflict records a concurrent change by another tool that could not be replayed exactly
// during a rollback merge.
type Conflict struct {
	Kind string `json:"kind"` // "remove-missing": the other tool removed a rule our restore target doesn't have
	Text string `json:"text"`
}

// MergeRollback computes the rule list to restore for one chain when rolling back an apply
// (ADR-0003, "Rollback with a three-way merge").
//
//	ours   = the chain's rules before our apply (S0): what the rollback restores.
//	base   = the chain's rules right after our apply (B).
//	theirs = the chain's rules now (L), possibly changed by another tool since B.
//
// The changes from base to theirs (the other tool's edits) are replayed onto ours:
//   - a rule the other tool added is inserted into ours right after the nearest preceding
//     rule (in theirs) that also exists in ours, or at the top if there is none. This matches
//     both "iptables -I" (top) and "iptables -A" (after the last rule) behaviour;
//   - a rule the other tool removed is removed from ours if present (one occurrence);
//     otherwise it is reported as a conflict and ignored (ours wins).
//
// If theirs equals base, ours is returned unchanged.
func MergeRollback(ours, base, theirs []string) (merged []string, conflicts []Conflict) {
	return merge(ours, base, theirs, false)
}

// MergeReapply replays an edit onto a chain that changed since it was made:
//
//	ours   = the chain right after the edit;
//	base   = the chain right before the edit;
//	theirs = the chain now.
//
// It works like MergeRollback, except that a rule both ours and theirs added to base (one of
// the edit's rules that is still there) counts once: its copies in theirs, the first ones,
// stay anchors for the other additions but are not inserted a second time. Further copies
// theirs added are kept like any other addition.
func MergeReapply(ours, base, theirs []string) (merged []string, conflicts []Conflict) {
	return merge(ours, base, theirs, true)
}

// merge is MergeRollback, and MergeReapply when commonOnce is set.
func merge(ours, base, theirs []string, commonOnce bool) (merged []string, conflicts []Conflict) {
	if equal(base, theirs) {
		return append([]string(nil), ours...), nil
	}
	ops := lcsOps(base, theirs)
	common := map[string]int{} // rules both sides added, as anchors only
	if commonOnce {
		b, o, t := counts(base), counts(ours), counts(theirs)
		for l, n := range t {
			if o[l] > b[l] && n > b[l] {
				common[l] = min(o[l]-b[l], n-b[l])
			}
		}
	}

	merged = append([]string(nil), ours...)

	// 1. Removals.
	for _, o := range ops {
		if o.kind != Removed {
			continue
		}
		if i := index(merged, o.text); i >= 0 {
			merged = append(merged[:i], merged[i+1:]...)
		} else {
			conflicts = append(conflicts, Conflict{Kind: "remove-missing", Text: o.text})
		}
	}

	// 2. Additions, in theirs order, anchored on the nearest preceding rule of theirs that is
	// present in merged.
	theirsLines := make([]string, 0, len(ops))
	added := make([]bool, 0, len(ops))
	for _, o := range ops {
		switch o.kind {
		case Unchanged:
			theirsLines = append(theirsLines, o.text)
			added = append(added, false)
		case Added:
			theirsLines = append(theirsLines, o.text)
			if common[o.text] > 0 {
				common[o.text]--
				added = append(added, false)
			} else {
				added = append(added, true)
			}
		}
	}
	for k, isAdd := range added {
		if !isAdd {
			continue
		}
		pos := 0 // insert at top unless an anchor is found
		for p := k - 1; p >= 0; p-- {
			if i := lastIndex(merged, theirsLines[p]); i >= 0 {
				pos = i + 1
				break
			}
		}
		merged = append(merged, "")
		copy(merged[pos+1:], merged[pos:])
		merged[pos] = theirsLines[k]
	}
	return merged, conflicts
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func counts(lines []string) map[string]int {
	m := map[string]int{}
	for _, l := range lines {
		m[l]++
	}
	return m
}

func index(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}

func lastIndex(s []string, v string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == v {
			return i
		}
	}
	return -1
}
