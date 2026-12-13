package rules

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Only static IPv4 sets in this namespace are owned by rulewarden. Groups
// contain address sets, never other groups (the kernel's list:set restriction).
const (
	IPSetPrefix     = "RWSET-"
	AddressSet      = "hash:net"
	SetList         = "list:set"
	MaxIPSets       = 128
	MaxIPSetMembers = 8192 // total, to bound snapshots, requests and rollback work
	setMarker       = "# rulewarden-ipset "
)

var setName = regexp.MustCompile(`^RWSET-[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,24}$`)

func ManagedSet(name string) bool { return setName.MatchString(name) }

type IPSet struct {
	Type    string   `json:"type"`
	Members []string `json:"members"`
}

type IPSets map[string]IPSet

// IPSetChange replaces a set (absent base hash = create, nil desired = delete).
type IPSetChange struct {
	Name     string `json:"name"`
	BaseHash string `json:"base_hash,omitempty"`
	Desired  *IPSet `json:"desired,omitempty"`
}

func (cs ChangeSet) Count() int { return len(cs.Changes) + len(cs.IPSets) }

func (sets IPSets) Clone() IPSets {
	out := make(IPSets, len(sets))
	for name, s := range sets {
		s.Members = slices.Clone(s.Members)
		out[name] = s
	}
	return out
}

// Names puts leaves before lists so that creates and restores resolve dependencies.
func (sets IPSets) Names() []string {
	names := slices.Sorted(maps.Keys(sets))
	slices.SortStableFunc(names, func(a, b string) int { return strings.Compare(sets[a].Type, sets[b].Type) })
	return names
}

func (sets IPSets) Hash(name string) string {
	s, ok := sets[name]
	if !ok {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(name+"\n"+s.Type+"\n"+strings.Join(s.Members, "\n"))))
}

// NewIPSet canonicalises host addresses and prefixes. Reject host bits rather
// than silently widening a host into a network. Entry order has no significance
// for a plain address match, including a union of address sets.
func NewIPSet(kind string, entries []string) (IPSet, error) {
	s := IPSet{Type: kind}
	if kind != AddressSet && kind != SetList {
		return s, fmt.Errorf("choose an address set or a group of sets")
	}
	if len(entries) > MaxIPSetMembers {
		return s, fmt.Errorf("at most %d entries are allowed", MaxIPSetMembers)
	}
	for i, v := range entries {
		switch kind {
		case SetList:
			if !ManagedSet(v) {
				return s, fmt.Errorf("entry %d needs a managed set name", i+1)
			}
		case AddressSet:
			if !strings.Contains(v, "/") {
				v += "/32"
			}
			p, err := netip.ParsePrefix(v)
			if err != nil || !p.Addr().Is4() || p.Bits() == 0 {
				return s, fmt.Errorf("entry %d needs an IPv4 address or a network with prefix /1 to /32", i+1)
			}
			if p != p.Masked() {
				return s, fmt.Errorf("entry %d has host bits set. Use %s for the network or omit the prefix for a host", i+1, p.Masked())
			}
			v = p.String()
			if p.Bits() == 32 {
				v = p.Addr().String()
			}
		}
		s.Members = append(s.Members, v)
	}
	slices.Sort(s.Members)
	for i := 1; i < len(s.Members); i++ {
		if s.Members[i] == s.Members[i-1] {
			return s, fmt.Errorf("duplicate member %s", s.Members[i])
		}
	}
	return s, nil
}

func (sets IPSets) Validate() error {
	if len(sets) > MaxIPSets {
		return fmt.Errorf("at most %d managed sets are allowed", MaxIPSets)
	}
	total := 0
	for name, s := range sets {
		if !ManagedSet(name) {
			return fmt.Errorf("invalid managed IP set name %q", name)
		}
		total += len(s.Members)
		if total > MaxIPSetMembers {
			return fmt.Errorf("at most %d entries across all sets are allowed", MaxIPSetMembers)
		}
		normalized, err := NewIPSet(s.Type, s.Members)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if !slices.Equal(s.Members, normalized.Members) {
			return fmt.Errorf("%s has noncanonical entries", name)
		}
		if s.Type == SetList {
			for _, v := range s.Members {
				if sets[v].Type != AddressSet {
					return fmt.Errorf("%s needs address set %s. Groups cannot contain other groups", name, v)
				}
			}
		}
	}
	return nil
}

func (from IPSets) ChangesTo(to IPSets) []IPSetChange {
	var out []IPSetChange
	for _, name := range to.Names() {
		if from.Hash(name) != to.Hash(name) {
			s := to[name]
			out = append(out, IPSetChange{Name: name, BaseHash: from.Hash(name), Desired: &s})
		}
	}
	for _, name := range from.Names() {
		if _, ok := to[name]; !ok {
			out = append(out, IPSetChange{Name: name, BaseHash: from.Hash(name)})
		}
	}
	return out
}

func (sets IPSets) apply(changes []IPSetChange) []Issue {
	var issues []Issue
	seen := map[string]bool{}
	for _, ch := range changes {
		key := "ipset/" + ch.Name
		hash := sets.Hash(ch.Name)
		switch {
		case !ManagedSet(ch.Name), seen[ch.Name]:
			issues = append(issues, Issue{key, "invalid or duplicate managed IP set name"})
		case ch.BaseHash != hash:
			issues = append(issues, Issue{"conflict:" + key, "IP set changed since this draft was started"})
		case ch.Desired == nil && hash == "":
			issues = append(issues, Issue{key, "cannot delete a missing IP set"})
		case ch.Desired == nil:
			delete(sets, ch.Name)
		case hash != "" && sets[ch.Name].Type != ch.Desired.Type:
			issues = append(issues, Issue{key, "cannot change the type of an existing IP set"})
		default:
			s, err := NewIPSet(ch.Desired.Type, ch.Desired.Members)
			if err != nil {
				issues = append(issues, Issue{key, err.Error()})
			} else {
				sets[ch.Name] = s
			}
		}
		seen[ch.Name] = true
	}
	return issues
}

// SetReferences also sees preserved raw rules and the unmodelled SET target.
func SetReferences(r *Rule) []string {
	var names []string
	if r == nil {
		return nil
	}
	for _, m := range r.Matches {
		if m.Module == "set" {
			for _, o := range m.Options {
				if (o.Name == "--match-set" || o.Name == "--set") && len(o.Args) > 0 {
					names = append(names, o.Args[0])
				}
			}
		}
	}
	if t := r.Target; t != nil && t.Name == "SET" {
		for _, o := range t.Options {
			if len(o.Args) > 0 && strings.HasSuffix(o.Name, "-set") {
				names = append(names, o.Args[0])
			}
		}
	}
	return names
}

func checkSetMatch(_ *ruleCtx, opts []Option) []string {
	for _, o := range opts {
		if o.Name == "--match-set" && len(o.Args) == 2 {
			if !ManagedSet(o.Args[0]) || (o.Args[1] != "src" && o.Args[1] != "dst") {
				return []string{"--match-set requires a managed RWSET- name and src or dst"}
			}
		}
	}
	return requireOpt(opts, "set", "--match-set")
}

// RenderIPSets stores typed metadata as comments in snapshots, exports and
// rules.v4. The boot loader extracts just these records before iptables starts.
func RenderIPSets(sets IPSets) string {
	var b strings.Builder
	for _, name := range sets.Names() {
		s := sets[name]
		b.WriteString(s.Restore(name, setMarker))
	}
	return b.String()
}

// Restore renders one validated set under its own name or an executor staging name.
func (s IPSet) Restore(name, marker string) string {
	var b strings.Builder
	opts := "hash:net family inet"
	if s.Type == SetList {
		opts = fmt.Sprintf("list:set size %d", MaxIPSets)
	}
	fmt.Fprintf(&b, "%screate %s %s\n", marker, sanitize(name), opts)
	for _, v := range s.Members {
		fmt.Fprintf(&b, "%sadd %s %s\n", marker, sanitize(name), sanitize(v))
	}
	return b.String()
}

func (sets IPSets) parseLine(line string) error {
	f := strings.Fields(line)
	if len(f) < 3 || !ManagedSet(f[1]) {
		return fmt.Errorf("invalid IP set record")
	}
	name := f[1]
	s, exists := sets[name]
	switch {
	case f[0] == "create" && !exists && len(f) == 5 && ((f[2] == AddressSet && f[3] == "family" && f[4] == "inet") || (f[2] == SetList && f[3] == "size" && f[4] == fmt.Sprint(MaxIPSets))):
		sets[name] = IPSet{Type: f[2]}
	case f[0] == "add" && exists && len(f) == 3:
		s.Members = append(s.Members, f[2])
		sets[name] = s
	default:
		return fmt.Errorf("invalid IP set record for %s", name)
	}
	return nil
}
