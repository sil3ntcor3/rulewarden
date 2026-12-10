package owners

import (
	"bufio"
	"strings"
)

// NativeTable is an nftables table not created by the iptables-nft compatibility layer, for
// example a VPN client's "inet <vendor>" table, "inet firewalld" or Docker's nftables backend.
// rulewarden shows these read-only: their drops apply independently of iptables.
type NativeTable struct {
	Family string `json:"family"`
	Name   string `json:"name"`
	Owner  string `json:"owner"` // best guess: "docker", "firewalld", or the table name
}

// compatTables are the tables iptables-nft, ip6tables-nft, arptables-nft and ebtables-nft use.
var compatTables = map[string]map[string]bool{
	"ip":     {"filter": true, "nat": true, "mangle": true, "raw": true, "security": true},
	"ip6":    {"filter": true, "nat": true, "mangle": true, "raw": true, "security": true},
	"arp":    {"filter": true},
	"bridge": {"filter": true, "nat": true, "broute": true},
}

// ParseNftTables parses `nft list tables` output and returns the native (non-compat) tables.
// Unknown lines are ignored.
func ParseNftTables(out string) []NativeTable {
	var res []NativeTable
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 || f[0] != "table" {
			continue
		}
		fam, name := f[1], f[2]
		if compatTables[fam][name] {
			continue
		}
		res = append(res, NativeTable{Family: fam, Name: name, Owner: guessNftOwner(name)})
	}
	return res
}

func guessNftOwner(name string) string {
	l := strings.ToLower(name)
	switch {
	case strings.Contains(l, "docker"):
		return "docker"
	case strings.Contains(l, "firewalld"):
		return "firewalld"
	default:
		return name
	}
}

// BaseChain is an nftables base chain (one with a hook) of a native table.
type BaseChain struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Hook     string `json:"hook"`
	Priority string `json:"priority"`
	Policy   string `json:"policy"` // "" means accept
}

// Drops reports whether the chain's default policy drops packets on the input or forward hook.
func (b BaseChain) Drops() bool {
	return b.Policy == "drop" && (b.Hook == "input" || b.Hook == "forward")
}

// Line limits for ParseNftBaseChains: a table's listing can hold long lines (a set's
// elements are printed on one line).
const (
	nftLineStart = 64 * 1024
	nftLineMax   = 4 * 1024 * 1024
)

// ParseNftBaseChains parses the output of `nft list table <family> <name>` for one table and
// returns its base chains. Regular chains, rules and unknown lines are ignored. A line longer
// than nftLineMax ends the parse: the base chains found before it are returned.
func ParseNftBaseChains(text string) []BaseChain {
	var res []BaseChain
	cur := ""
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, nftLineStart), nftLineMax)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		if f[0] == "chain" && len(f) >= 3 && f[len(f)-1] == "{" {
			cur = f[1]
			continue
		}
		if f[0] == "}" {
			cur = ""
			continue
		}
		if cur == "" || f[0] != "type" {
			continue
		}
		bc := BaseChain{Name: cur}
		hasHook := false
		for i := 0; i < len(f); i++ {
			word := strings.TrimSuffix(f[i], ";")
			next := ""
			if i+1 < len(f) {
				next = strings.TrimSuffix(f[i+1], ";")
			}
			switch word {
			case "type":
				bc.Type = next
			case "hook":
				bc.Hook, hasHook = next, true
			case "priority":
				bc.Priority = next
			case "policy":
				bc.Policy = next
			}
		}
		if hasHook {
			res = append(res, bc)
		}
		cur = ""
	}
	if err := sc.Err(); err != nil {
		// Only bufio.ErrTooLong is possible on a string reader: the base chains found before
		// the long line are still worth showing.
		return res
	}
	return res
}
