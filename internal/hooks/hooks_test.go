package hooks

import (
	"reflect"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// filter builds an iptables-save document with one filter table: the built-in chains, the
// given ":NAME" declarations (user chains) and the given "-A" lines, in order.
func filter(lines ...string) string {
	var decls, rs []string
	for _, l := range lines {
		if strings.HasPrefix(l, ":") {
			decls = append(decls, l+" - [0:0]")
		} else {
			rs = append(rs, l)
		}
	}
	out := []string{"*filter", ":INPUT DROP [0:0]", ":FORWARD DROP [0:0]", ":OUTPUT ACCEPT [0:0]"}
	out = append(out, decls...)
	out = append(out, rs...)
	return strings.Join(append(out, "COMMIT"), "\n") + "\n"
}

func parse(t *testing.T, text string) *rules.Ruleset {
	t.Helper()
	rs, err := rules.ParseLive(text)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, text)
	}
	return rs
}

// input is a confirmed INPUT with its hook first.
var input = []string{
	":RW-INPUT",
	"-A INPUT -j RW-INPUT",
	"-A INPUT -i lo -j ACCEPT",
	"-A RW-INPUT -s 203.0.113.0/24 -j DROP",
}

// docker is a confirmed Docker host: the FORWARD hook is first in DOCKER-USER.
var docker = []string{
	":DOCKER", ":DOCKER-USER", ":RW-FORWARD",
	"-A FORWARD -j DOCKER-USER",
	"-A FORWARD -o docker0 -j DOCKER",
	"-A DOCKER-USER -j RW-FORWARD",
	"-A RW-FORWARD -s 198.51.100.0/24 -j DROP",
}

func with(base []string, extra ...string) []string {
	return append(append([]string{}, base...), extra...)
}

func replace(base []string, old string, news ...string) []string {
	var out []string
	found := false
	for _, l := range base {
		if l == old && !found {
			found = true
			out = append(out, news...)
			continue
		}
		out = append(out, l)
	}
	if !found {
		panic("fixture has no " + old)
	}
	return out
}

// checkOne runs Check and expects exactly one problem and nothing declined.
func checkOne(t *testing.T, confirmed, live *rules.Ruleset) Problem {
	t.Helper()
	ps, ds := Check(confirmed, live)
	if len(ps) != 1 || len(ds) != 0 {
		t.Fatalf("problems %+v, declined %+v", ps, ds)
	}
	return ps[0]
}

func TestRefStringAndParse(t *testing.T) {
	r := Ref{Table: "filter", Parent: "INPUT", Target: "RW-INPUT"}
	if r.String() != "filter/INPUT→RW-INPUT" {
		t.Fatalf("String() = %q", r.String())
	}
	if got, ok := ParseRef(r.String()); !ok || got != r {
		t.Fatalf("ParseRef = %+v, %v", got, ok)
	}
	if got, ok := ParseRef("filter/DOCKER-USER→RW-FORWARD"); !ok || got.Parent != "DOCKER-USER" {
		t.Fatalf("ParseRef DOCKER-USER = %+v, %v", got, ok)
	}
	for _, bad := range []string{"", "filter", "filter/INPUT", "filter/INPUT→", "/INPUT→RW-INPUT",
		"filter/→RW-INPUT", "filter/INPUT→ACCEPT", "filter/INPUT→RW-", "filter/RW-A→RW-B",
		"security/INPUT→RW-INPUT", "filter/INPUT→RW-A→RW-B", "filter/IN PUT→RW-INPUT", "filter/INPUT→RW-IN\nPUT"} {
		if got, ok := ParseRef(bad); ok {
			t.Errorf("ParseRef(%q) = %+v, want failure", bad, got)
		}
	}
}

func TestCheckMoved(t *testing.T) {
	confirmed := parse(t, filter(input...))
	live := parse(t, filter(replace(input, "-A INPUT -j RW-INPUT", "-A INPUT -s 192.0.2.1/32 -j ACCEPT", "-A INPUT -j RW-INPUT")...))
	p := checkOne(t, confirmed, live)
	want := Ref{Table: "filter", Parent: "INPUT", Target: "RW-INPUT"}
	if p.Ref != want || p.Effective != "INPUT" || p.Missing || p.Below != 1 ||
		p.Front != "-s 192.0.2.1/32 -j ACCEPT" || !reflect.DeepEqual(p.Copies, []string{"INPUT"}) {
		t.Fatalf("problem %+v", p)
	}
	if rules.RenderRule(p.Rule) != "-j RW-INPUT" {
		t.Fatalf("rule %q", rules.RenderRule(p.Rule))
	}
	if p.Rule == confirmed.Lookup("filter", "INPUT").Rules[0] || p.Rule == live.Lookup("filter", "INPUT").Rules[1] {
		t.Error("Rule must be a copy, not shared with either ruleset")
	}
}

func TestCheckMissing(t *testing.T) {
	confirmed := parse(t, filter(input...))
	live := parse(t, filter(replace(input, "-A INPUT -j RW-INPUT")...))
	p := checkOne(t, confirmed, live)
	if !p.Missing || len(p.Copies) != 0 || p.Below != 0 || p.Effective != "INPUT" || p.Front != "-i lo -j ACCEPT" {
		t.Fatalf("problem %+v", p)
	}
	// An empty parent has nothing in front.
	live = parse(t, filter(":RW-INPUT", "-A RW-INPUT -s 203.0.113.0/24 -j DROP"))
	if p := checkOne(t, confirmed, live); !p.Missing || p.Front != "" {
		t.Fatalf("empty parent: %+v", p)
	}
}

func TestCheckDuplicates(t *testing.T) {
	confirmed := parse(t, filter(input...))
	live := parse(t, filter(with(input, "-A INPUT -j RW-INPUT")...))
	p := checkOne(t, confirmed, live)
	if p.Missing || p.Below != 0 || p.Front != "" || !reflect.DeepEqual(p.Copies, []string{"INPUT", "INPUT"}) {
		t.Fatalf("problem %+v", p)
	}
}

func TestCheckHealthy(t *testing.T) {
	confirmed := parse(t, filter(input...))
	// Rules below the hook may change freely; that is not a hook problem.
	live := parse(t, filter(with(input, "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT")...))
	if ps, ds := Check(confirmed, live); len(ps) != 0 || len(ds) != 0 {
		t.Fatalf("problems %+v, declined %+v", ps, ds)
	}
}

func TestCheckRebootStray(t *testing.T) {
	confirmed := parse(t, filter(docker...))
	// Boot file put the hook first in FORWARD; Docker then created DOCKER-USER (empty) and
	// inserted its jumps above ours.
	live := parse(t, filter(
		":DOCKER", ":DOCKER-USER", ":RW-FORWARD",
		"-A FORWARD -j DOCKER-USER",
		"-A FORWARD -o docker0 -j DOCKER",
		"-A FORWARD -j RW-FORWARD",
		"-A RW-FORWARD -s 198.51.100.0/24 -j DROP",
	))
	p := checkOne(t, confirmed, live)
	if p.Parent != "DOCKER-USER" || p.Effective != "DOCKER-USER" || !p.Missing || p.Below != 0 || p.Front != "" ||
		!reflect.DeepEqual(p.Copies, []string{"FORWARD"}) {
		t.Fatalf("problem %+v", p)
	}
}

func TestCheckStrayAlongsideFirstCopy(t *testing.T) {
	confirmed := parse(t, filter(docker...))
	live := parse(t, filter(replace(docker, "-A FORWARD -j DOCKER-USER", "-A FORWARD -j DOCKER-USER", "-A FORWARD -j RW-FORWARD")...))
	p := checkOne(t, confirmed, live)
	if p.Missing || p.Below != 0 || !reflect.DeepEqual(p.Copies, []string{"DOCKER-USER", "FORWARD"}) {
		t.Fatalf("problem %+v", p)
	}
}

func TestCheckNoDockerUser(t *testing.T) {
	confirmed := parse(t, filter(docker...))
	fallback := []string{":RW-FORWARD", "-A FORWARD -j RW-FORWARD", "-A RW-FORWARD -s 198.51.100.0/24 -j DROP"}
	if ps, ds := Check(confirmed, parse(t, filter(fallback...))); len(ps) != 0 || len(ds) != 0 {
		t.Fatalf("fallback in FORWARD: problems %+v, declined %+v", ps, ds)
	}
	p := checkOne(t, confirmed, parse(t, filter(replace(fallback, "-A FORWARD -j RW-FORWARD")...)))
	if p.Effective != "FORWARD" || !p.Missing || p.Parent != "DOCKER-USER" || len(p.Copies) != 0 {
		t.Fatalf("problem %+v", p)
	}
	p = checkOne(t, confirmed, parse(t, filter(with(fallback[:1], "-A FORWARD -i eth0 -j ACCEPT", "-A FORWARD -j RW-FORWARD")...)))
	if p.Effective != "FORWARD" || p.Missing || p.Below != 1 || p.Front != "-i eth0 -j ACCEPT" ||
		!reflect.DeepEqual(p.Copies, []string{"FORWARD"}) {
		t.Fatalf("problem %+v", p)
	}
}

// A hook confirmed first in FORWARD stays in FORWARD even on a Docker host: only a hook
// confirmed in DOCKER-USER falls back to FORWARD, and only it looks for strays in FORWARD.
func TestCheckForwardHookStaysInForward(t *testing.T) {
	both := []string{
		":DOCKER", ":DOCKER-USER", ":RW-FORWARD", ":RW-FWD",
		"-A FORWARD -j RW-FWD",
		"-A FORWARD -j DOCKER-USER",
		"-A FORWARD -o docker0 -j DOCKER",
		"-A DOCKER-USER -j RW-FORWARD",
		"-A RW-FORWARD -s 198.51.100.0/24 -j DROP",
		"-A RW-FWD -s 203.0.113.0/24 -j DROP",
	}
	forwardOnly := replace(both, "-A DOCKER-USER -j RW-FORWARD")
	forwardOnly = replace(forwardOnly, ":RW-FORWARD")
	forwardOnly = replace(forwardOnly, "-A RW-FORWARD -s 198.51.100.0/24 -j DROP")
	// (a) Confirmed at FORWARD 1, DOCKER-USER present live, hook still first in FORWARD.
	if ps, ds := Check(parse(t, filter(forwardOnly...)), parse(t, filter(forwardOnly...))); len(ps) != 0 || len(ds) != 0 {
		t.Fatalf("FORWARD hook in place: problems %+v, declined %+v", ps, ds)
	}
	// (b) Position-1 hooks in both FORWARD and DOCKER-USER, both in place live.
	confirmed := parse(t, filter(both...))
	if ps, ds := Check(confirmed, parse(t, filter(both...))); len(ps) != 0 || len(ds) != 0 {
		t.Fatalf("both hooks in place: problems %+v, declined %+v", ps, ds)
	}
	// The FORWARD hook moved below Docker's jump is repaired in FORWARD, not DOCKER-USER.
	moved := replace(both, "-A FORWARD -j RW-FWD")
	moved = replace(moved, "-A FORWARD -j DOCKER-USER", "-A FORWARD -j DOCKER-USER", "-A FORWARD -j RW-FWD")
	p := checkOne(t, confirmed, parse(t, filter(moved...)))
	if p.Ref != (Ref{Table: "filter", Parent: "FORWARD", Target: "RW-FWD"}) || p.Effective != "FORWARD" ||
		p.Below != 1 || p.Front != "-j DOCKER-USER" || !reflect.DeepEqual(p.Copies, []string{"FORWARD"}) {
		t.Fatalf("problem %+v", p)
	}
}

func TestCheckIgnoresLowerHooks(t *testing.T) {
	confirmed := parse(t, filter(":RW-INPUT",
		"-A INPUT -i lo -j ACCEPT",
		"-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A INPUT -j RW-INPUT",
		"-A RW-INPUT -s 203.0.113.0/24 -j DROP"))
	live := parse(t, filter(":RW-INPUT", "-A INPUT -i lo -j ACCEPT", "-A RW-INPUT -s 203.0.113.0/24 -j DROP"))
	if ps, ds := Check(confirmed, live); len(ps) != 0 || len(ds) != 0 {
		t.Fatalf("problems %+v, declined %+v", ps, ds)
	}
}

func TestCheckIgnoresRulewardenChains(t *testing.T) {
	// A jump from one RW chain to another is not a hook.
	confirmed := parse(t, filter(":RW-INPUT", ":RW-WEB", "-A RW-INPUT -j RW-WEB", "-A RW-WEB -j ACCEPT"))
	live := parse(t, filter(":RW-INPUT", ":RW-WEB", "-A RW-INPUT -j ACCEPT", "-A RW-INPUT -j RW-WEB", "-A RW-WEB -j ACCEPT"))
	if ps, ds := Check(confirmed, live); len(ps) != 0 || len(ds) != 0 {
		t.Fatalf("problems %+v, declined %+v", ps, ds)
	}
}

func TestCheckTargetMissing(t *testing.T) {
	confirmed := parse(t, filter(input...))
	live := parse(t, filter("-A INPUT -i lo -j ACCEPT"))
	ps, ds := Check(confirmed, live)
	if len(ps) != 0 || len(ds) != 1 {
		t.Fatalf("problems %+v, declined %+v", ps, ds)
	}
	if ds[0].Ref != (Ref{Table: "filter", Parent: "INPUT", Target: "RW-INPUT"}) || !strings.Contains(ds[0].Reason, "RW-INPUT") {
		t.Fatalf("declined %+v", ds[0])
	}
}

func TestCheckParentMissing(t *testing.T) {
	confirmed := parse(t, filter(":LOCAL-IN", ":RW-LOCAL",
		"-A INPUT -j LOCAL-IN",
		"-A LOCAL-IN -j RW-LOCAL",
		"-A RW-LOCAL -s 203.0.113.0/24 -j DROP"))
	live := parse(t, filter(":RW-LOCAL", "-A RW-LOCAL -s 203.0.113.0/24 -j DROP"))
	ps, ds := Check(confirmed, live)
	if len(ps) != 0 || len(ds) != 1 || ds[0].Parent != "LOCAL-IN" || !strings.Contains(ds[0].Reason, "LOCAL-IN") {
		t.Fatalf("problems %+v, declined %+v", ps, ds)
	}
}

func TestCheckSortedAcrossTables(t *testing.T) {
	text := filter(with(input, ":RW-OUT", "-A OUTPUT -j RW-OUT", "-A RW-OUT -j ACCEPT")...) +
		"*nat\n:PREROUTING ACCEPT [0:0]\n:RW-PRE - [0:0]\n-A PREROUTING -j RW-PRE\nCOMMIT\n"
	confirmed := parse(t, text)
	live := parse(t, filter(":RW-INPUT", ":RW-OUT", "-A INPUT -i lo -j ACCEPT")+"*nat\n:RW-PRE - [0:0]\nCOMMIT\n")
	ps, ds := Check(confirmed, live)
	var got []string
	for _, p := range ps {
		got = append(got, p.String())
	}
	want := []string{"filter/INPUT→RW-INPUT", "filter/OUTPUT→RW-OUT", "nat/PREROUTING→RW-PRE"}
	if !reflect.DeepEqual(got, want) || len(ds) != 0 {
		t.Fatalf("got %v (declined %+v), want %v", got, ds, want)
	}
}

func TestCheckNil(t *testing.T) {
	rs := parse(t, filter(input...))
	for _, pair := range [][2]*rules.Ruleset{{nil, rs}, {rs, nil}, {nil, nil}} {
		if ps, ds := Check(pair[0], pair[1]); ps != nil || ds != nil {
			t.Fatalf("got %+v %+v", ps, ds)
		}
	}
}

func TestEffectiveParent(t *testing.T) {
	withDU := parse(t, filter(":DOCKER-USER"))
	without := parse(t, filter())
	cases := []struct {
		ref  Ref
		live *rules.Ruleset
		want string
	}{
		{Ref{"filter", "INPUT", "RW-INPUT"}, withDU, "INPUT"},
		{Ref{"filter", "DOCKER-USER", "RW-FORWARD"}, withDU, "DOCKER-USER"},
		{Ref{"filter", "DOCKER-USER", "RW-FORWARD"}, without, "FORWARD"},
		{Ref{"filter", "FORWARD", "RW-FORWARD"}, without, "FORWARD"},
		{Ref{"filter", "FORWARD", "RW-FORWARD"}, withDU, "FORWARD"},
		{Ref{"mangle", "FORWARD", "RW-MARK"}, withDU, "FORWARD"},
		{Ref{"filter", "DOCKER-USER", "RW-FORWARD"}, nil, "FORWARD"},
	}
	for _, tc := range cases {
		if got := EffectiveParent(tc.ref, tc.live); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.ref, got, tc.want)
		}
	}
}

func TestExpectedFallback(t *testing.T) {
	confirmed := parse(t, filter(docker...))
	if got := Expected(confirmed, parse(t, filter(docker...))); got != confirmed {
		t.Fatal("DOCKER-USER exists live: Expected must return confirmed itself")
	}
	noDocker := parse(t, filter(":RW-FORWARD", "-A FORWARD -j RW-FORWARD"))
	got := Expected(confirmed, noDocker)
	if got == confirmed {
		t.Fatal("DOCKER-USER gone live: Expected must return a changed clone")
	}
	fwd := got.Lookup("filter", "FORWARD")
	if len(fwd.Rules) != 3 || rules.RenderRule(fwd.Rules[0]) != "-j RW-FORWARD" || rules.RenderRule(fwd.Rules[1]) != "-j DOCKER-USER" {
		t.Fatalf("FORWARD = %q", rules.ChainText("filter", fwd))
	}
	if du := got.Lookup("filter", "DOCKER-USER"); du == nil || len(du.Rules) != 0 {
		t.Fatalf("DOCKER-USER = %+v", du)
	}
	if len(confirmed.Lookup("filter", "DOCKER-USER").Rules) != 1 || len(confirmed.Lookup("filter", "FORWARD").Rules) != 2 {
		t.Fatal("Expected modified confirmed")
	}
	// No position-1 hook in DOCKER-USER, or no DOCKER-USER in confirmed: nothing to move.
	lower := parse(t, filter(replace(docker, "-A DOCKER-USER -j RW-FORWARD", "-A DOCKER-USER -i docker0 -j RETURN", "-A DOCKER-USER -j RW-FORWARD")...))
	if Expected(lower, noDocker) != lower {
		t.Fatal("lower hook: Expected must return confirmed itself")
	}
	plain := parse(t, filter(input...))
	if Expected(plain, noDocker) != plain {
		t.Fatal("no DOCKER-USER: Expected must return confirmed itself")
	}
	if Expected(nil, noDocker) != nil || Expected(confirmed, nil) != confirmed {
		t.Fatal("nil handling")
	}
}

func TestVerify(t *testing.T) {
	confirmed := parse(t, filter(input...))
	before := parse(t, filter(replace(input, "-A INPUT -j RW-INPUT", "-A INPUT -s 192.0.2.1/32 -j ACCEPT", "-A INPUT -j RW-INPUT")...))
	ps, _ := Check(confirmed, before)
	if len(ps) != 1 {
		t.Fatalf("problems %+v", ps)
	}
	good := parse(t, filter(replace(input, "-A INPUT -j RW-INPUT", "-A INPUT -j RW-INPUT", "-A INPUT -s 192.0.2.1/32 -j ACCEPT")...))
	if err := Verify(good, before, ps); err != nil {
		t.Fatalf("good: %v", err)
	}
	bad := map[string]*rules.Ruleset{
		"rule lost": parse(t, filter(":RW-INPUT", "-A INPUT -j RW-INPUT", "-A INPUT -i lo -j ACCEPT")),
		"reordered": parse(t, filter(":RW-INPUT", "-A INPUT -j RW-INPUT", "-A INPUT -i lo -j ACCEPT", "-A INPUT -s 192.0.2.1/32 -j ACCEPT")),
		"two copies": parse(t, filter(":RW-INPUT", "-A INPUT -j RW-INPUT", "-A INPUT -s 192.0.2.1/32 -j ACCEPT",
			"-A INPUT -j RW-INPUT", "-A INPUT -i lo -j ACCEPT")),
		"not first": before,
	}
	for name, after := range bad {
		err := Verify(after, before, ps)
		if err == nil || !strings.Contains(err.Error(), "filter/INPUT") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if err := Verify(nil, before, ps); err == nil {
		t.Error("nil after: expected error")
	}
	if err := Verify(good, before, nil); err != nil {
		t.Errorf("no problems: %v", err)
	}
}

func TestVerifyReboot(t *testing.T) {
	confirmed := parse(t, filter(docker...))
	before := parse(t, filter(":DOCKER", ":DOCKER-USER", ":RW-FORWARD",
		"-A FORWARD -j DOCKER-USER", "-A FORWARD -o docker0 -j DOCKER", "-A FORWARD -j RW-FORWARD"))
	ps, _ := Check(confirmed, before)
	if len(ps) != 1 {
		t.Fatalf("problems %+v", ps)
	}
	good := parse(t, filter(":DOCKER", ":DOCKER-USER", ":RW-FORWARD",
		"-A FORWARD -j DOCKER-USER", "-A FORWARD -o docker0 -j DOCKER", "-A DOCKER-USER -j RW-FORWARD"))
	if err := Verify(good, before, ps); err != nil {
		t.Fatalf("good: %v", err)
	}
	stray := parse(t, filter(":DOCKER", ":DOCKER-USER", ":RW-FORWARD",
		"-A FORWARD -j DOCKER-USER", "-A FORWARD -o docker0 -j DOCKER", "-A FORWARD -j RW-FORWARD", "-A DOCKER-USER -j RW-FORWARD"))
	if err := Verify(stray, before, ps); err == nil || !strings.Contains(err.Error(), "filter/FORWARD") {
		t.Fatalf("stray copy left: err = %v", err)
	}
	gone := parse(t, filter(":DOCKER", ":RW-FORWARD", "-A FORWARD -j DOCKER-USER", "-A FORWARD -o docker0 -j DOCKER"))
	if err := Verify(gone, before, ps); err == nil || !strings.Contains(err.Error(), "filter/DOCKER-USER") {
		t.Fatalf("parent gone: err = %v", err)
	}
}
