package lockout

import (
	"net/netip"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

func TestIPSetLockout(t *testing.T) {
	live, _ := rules.ParseLive("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -m set --match-set RWSET-sites src -m set ! --match-set RWSET-exempt dst -j DROP\nCOMMIT\n")
	live.IPSets = rules.IPSets{"RWSET-sites": {Type: rules.SetList, Members: []string{"RWSET-office"}}, "RWSET-office": {Type: rules.AddressSet}, "RWSET-exempt": {Type: rules.AddressSet, Members: []string{"198.51.100.1"}}}
	draft := live.Clone()
	draft.IPSets["RWSET-office"] = rules.IPSet{Type: rules.AddressSet, Members: []string{"192.0.2.0/24"}}
	env := Env{ClientIP: netip.MustParseAddr("192.0.2.8"), LocalIP: netip.MustParseAddr("198.51.100.2")}
	report := Analyze(live, draft, env, []string{"ipset/RWSET-office"})
	if !report.Risky || report.Lockout[0].After.Verdict != Drop {
		t.Fatal(report)
	}
	env.LocalIP = netip.MustParseAddr("198.51.100.1")
	if Analyze(live, draft, env, nil).Risky {
		t.Fatal("exempt destination dropped")
	}
	env.LocalIP = netip.Addr{}
	if Analyze(live, draft, env, nil).Lockout[0].After.Verdict != Unknown {
		t.Fatal("unknown destination must remain unknown")
	}
	delete(draft.IPSets, "RWSET-sites")
	if Analyze(live, draft, env, nil).Lockout[0].After.Verdict != Unknown {
		t.Fatal("missing set is not empty")
	}
}
