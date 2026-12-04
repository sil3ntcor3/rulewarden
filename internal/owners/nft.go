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
