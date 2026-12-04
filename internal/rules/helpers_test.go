package rules

import (
	"strings"
	"testing"
)

// baseText is the Docker 29 fixture plus a few hand-made chains: RW-OLD (hooked from
// INPUT, deleted by the test change set) and RW-MISC, which holds an unmodelled rule
// and a comment the strict schema would reject.
func baseText(t testing.TB) string {
	t.Helper()
	text := readFixture(t)
	filter := strings.Index(text, "*filter")
	commit := filter + strings.Index(text[filter:], "COMMIT")
	text = text[:commit] +
		"-A INPUT -j RW-OLD\n" +
		"-A RW-MISC -m recent --rcheck --seconds 60 --name foo --mask 255.255.255.255 --rsource -j DROP\n" +
		"-A RW-MISC -m comment --comment \"it\\'s\" -j RETURN\n" +
		"-A RW-OLD -s 203.0.113.0/24 -j DROP\n" +
		text[commit:]
	text = strings.Replace(text, ":DOCKER-USER - [0:0]\n", ":DOCKER-USER - [0:0]\n:RW-MISC - [0:0]\n:RW-OLD - [0:0]\n", 1)
	return text
}

func chainOf(t testing.TB, name, policy string, specs ...string) *Chain {
	t.Helper()
	c := &Chain{Name: name, Policy: policy, Rules: []*Rule{}}
	for _, s := range specs {
		c.Rules = append(c.Rules, mustRule(t, s))
	}
	return c
}

// testChangeSet replaces filter INPUT (new policy and rules), creates RW-INPUT and
// RW-WEB, deletes RW-OLD, sets the FORWARD policy, and in nat creates RW-PRE and
// replaces PREROUTING (keeping Docker's rule).
func testChangeSet(t testing.TB, base *Ruleset) ChangeSet {
	t.Helper()
	hash := func(table, chain string) string { return ChainHash(table, base.Lookup(table, chain)) }
	return ChangeSet{
		Family: FamilyIPv4,
		Changes: []ChainChange{
			{Table: "filter", Chain: "INPUT", Op: OpReplace, BaseHash: hash("filter", "INPUT"),
				Desired: chainOf(t, "INPUT", "DROP",
					"-i lo -j ACCEPT",
					"-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
					"-j RW-INPUT",
					"-s 198.51.100.7 -j DROP",
				)},
			{Table: "filter", Chain: "RW-INPUT", Op: OpCreate,
				Desired: chainOf(t, "RW-INPUT", "",
					"-p tcp -m tcp --dport 443 -j RW-WEB",
					`-p tcp --dport 22 -m comment --comment "ssh access" -j ACCEPT`,
					"-p icmp --icmp-type echo-request -m limit --limit 60/minute -j ACCEPT",
				)},
			{Table: "filter", Chain: "RW-WEB", Op: OpCreate,
				Desired: chainOf(t, "RW-WEB", "",
					"-s 203.0.113.0/24 -j ACCEPT",
					`-m limit --limit 6/min -j LOG --log-prefix "rw-web: " --log-level warning`,
					"-j REJECT",
				)},
			{Table: "filter", Chain: "RW-OLD", Op: OpDelete, BaseHash: hash("filter", "RW-OLD")},
			{Table: "filter", Chain: "FORWARD", Op: OpSetPolicy, BaseHash: hash("filter", "FORWARD"), Policy: "ACCEPT"},
			{Table: "nat", Chain: "RW-PRE", Op: OpCreate,
				Desired: chainOf(t, "RW-PRE", "",
					"-d 192.0.2.10 -p tcp --dport 8443 -j DNAT --to-destination 172.17.0.2:443",
				)},
			{Table: "nat", Chain: "PREROUTING", Op: OpReplace, BaseHash: hash("nat", "PREROUTING"),
				Desired: chainOf(t, "PREROUTING", "",
					"-j RW-PRE",
					"-m addrtype --dst-type LOCAL -j DOCKER",
				)},
		},
	}
}
