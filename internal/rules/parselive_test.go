package rules

import "testing"

func TestParseLive(t *testing.T) {
	// A fresh nf_tables host: only nat exists, and only one of its base chains.
	rs, err := ParseLive("*nat\n:POSTROUTING ACCEPT [0:0]\n:RW-NAT - [0:0]\n-A POSTROUTING -j RW-NAT\nCOMMIT\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, tn := range LiveTables {
		for _, cn := range BuiltinChains[tn] {
			c := rs.Lookup(tn, cn)
			if c == nil || !c.Builtin || c.Policy != "ACCEPT" {
				t.Fatalf("%s/%s = %+v", tn, cn, c)
			}
		}
	}
	if got := len(rs.Lookup("nat", "POSTROUTING").Rules); got != 1 {
		t.Fatalf("existing chain lost its rules: %d", got)
	}
	nat := rs.Table("nat")
	if last := nat.Chains[len(nat.Chains)-1]; last.Name != "RW-NAT" {
		t.Fatalf("user chain should stay after the built-ins, last = %s", last.Name)
	}
	// Idempotent, and a synthesized chain hashes like an explicit empty one.
	EnsureBuiltins(rs)
	if n := len(rs.Table("filter").Chains); n != 3 {
		t.Fatalf("filter has %d chains", n)
	}
	explicit, err := Parse("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n")
	if err != nil {
		t.Fatal(err)
	}
	if ChainHash("filter", rs.Lookup("filter", "INPUT")) != ChainHash("filter", explicit.Lookup("filter", "INPUT")) {
		t.Fatal("hash differs from an explicit empty chain")
	}
	if _, err := ParseLive("*filter\n-A NOPE -j ACCEPT\nCOMMIT\n"); err == nil {
		t.Fatal("parse errors must still be reported")
	}
}
