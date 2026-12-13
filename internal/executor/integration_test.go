//go:build integration

// Kernel integration tests. They need root and MUST run in a throwaway network namespace:
//
//	scripts/dev.sh --priv go test -tags integration ./internal/executor/...
//
// (the dev container runs with --network none, so its netfilter state is its own).
package executor

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/owners"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

const dockerBase = `*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER - [0:0]
:DOCKER-FORWARD - [0:0]
:DOCKER-USER - [0:0]
:RW-OLD - [0:0]
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A FORWARD -j DOCKER-USER
-A FORWARD -j DOCKER-FORWARD
-A DOCKER -d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT
-A DOCKER-FORWARD -o docker0 -j DOCKER
-A DOCKER-FORWARD -i docker0 -j ACCEPT
-A RW-OLD -j RETURN
COMMIT
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE
-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80
COMMIT
`

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root in a throwaway network namespace (scripts/dev.sh --priv)")
	}
}

// reset replaces the whole netns ruleset with doc (a full restore, without --noflush).
func reset(t *testing.T, doc string) {
	t.Helper()
	for _, tbl := range []string{"filter", "nat", "mangle", "raw"} {
		_ = exec.Command("iptables-nft", "-t", tbl, "-F").Run()
		_ = exec.Command("iptables-nft", "-t", tbl, "-X").Run()
	}
	cmd := exec.Command("iptables-nft-restore")
	cmd.Stdin = strings.NewReader(doc)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("reset: %v: %s", err, out)
	}
}

func ipt(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("iptables-nft", args...).CombinedOutput(); err != nil {
		t.Fatalf("iptables %v: %v: %s", args, err, out)
	}
}

func live(t *testing.T) *rules.Ruleset {
	t.Helper()
	out, err := exec.Command("iptables-nft-save").Output()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Parse(string(out))
	if err != nil {
		t.Fatal(err)
	}
	owners.Classifier{}.Classify(rs)
	return rs
}

func newEngine(t *testing.T, dir string, foreign bool) *Engine {
	t.Helper()
	return NewEngine(Config{
		StateDir: dir, ForeignEdits: foreign, MinTimer: time.Second, MaxTimer: time.Minute,
		Backend: BackendNFT, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, ExecRunner{Backend: BackendNFT})
}

func rule(t *testing.T, table, spec string) *rules.Rule {
	t.Helper()
	r, err := parseRuleText(table, spec)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// replace builds a replace change for an existing chain with the given rule specs.
func replace(t *testing.T, rs *rules.Ruleset, table, chain string, specs ...string) rules.ChainChange {
	t.Helper()
	c := rs.Lookup(table, chain)
	if c == nil {
		t.Fatalf("no chain %s/%s", table, chain)
	}
	d := c.Clone()
	d.Rules = nil
	for _, s := range specs {
		d.Rules = append(d.Rules, rule(t, table, s))
	}
	return rules.ChainChange{Table: table, Chain: chain, Op: rules.OpReplace, BaseHash: rules.ChainHash(table, c), Desired: d}
}

func create(t *testing.T, table, chain string, specs ...string) rules.ChainChange {
	t.Helper()
	d := &rules.Chain{Name: chain}
	for _, s := range specs {
		d.Rules = append(d.Rules, rule(t, table, s))
	}
	return rules.ChainChange{Table: table, Chain: chain, Op: rules.OpCreate, Desired: d}
}

func chainText(rs *rules.Ruleset, table, chain string) string {
	c := rs.Lookup(table, chain)
	if c == nil {
		return "<absent>"
	}
	return rules.ChainText(table, c)
}

// assertUntouched checks that every chain not in touched is byte-identical between a and b.
func assertUntouched(t *testing.T, a, b *rules.Ruleset, touched ...string) {
	t.Helper()
	skip := map[string]bool{}
	for _, x := range touched {
		skip[x] = true
	}
	for _, tb := range a.Tables {
		for _, c := range tb.Chains {
			k := tb.Name + "/" + c.Name
			if skip[k] {
				continue
			}
			if got, want := chainText(b, tb.Name, c.Name), rules.ChainText(tb.Name, c); got != want {
				t.Errorf("untouched chain %s changed:\nwant %s\ngot  %s", k, want, got)
			}
		}
	}
}

func waitNoPending(t *testing.T, e *Engine, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if e.Status(context.Background()).Pending == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("apply still pending")
}

func hookChange(t *testing.T) rules.ChangeSet {
	base := live(t)
	return rules.ChangeSet{Family: rules.FamilyIPv4, Changes: []rules.ChainChange{
		create(t, "filter", "RW-INPUT", "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", "-p tcp -m tcp --dport 443 -j ACCEPT"),
		replace(t, base, "filter", "INPUT", "-j RW-INPUT", "-p tcp -m tcp --dport 22 -j ACCEPT"),
	}}
}

func TestApplyConfirm(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	ctx := context.Background()
	dir := t.TempDir()
	e := newEngine(t, dir, true)
	before := live(t)

	res, err := e.Apply(ctx, "apply-0001", "alice", hookChange(t), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.Deadline.Before(time.Now()) {
		t.Fatal("deadline in the past")
	}
	after := live(t)
	if got := chainText(after, "filter", "INPUT"); !strings.Contains(got, "-A INPUT -j RW-INPUT") {
		t.Fatalf("hook missing: %s", got)
	}
	assertUntouched(t, before, after, "filter/INPUT", "filter/RW-INPUT")

	if _, err := e.Confirm(ctx, "apply-0001", "alice"); err != nil {
		t.Fatal(err)
	}
	if e.Status(ctx).Pending != nil {
		t.Fatal("still pending after confirm")
	}
	if _, err := os.Stat(filepath.Join(dir, "pending.json")); !os.IsNotExist(err) {
		t.Fatal("journal not removed")
	}
	if _, err := os.Stat(filepath.Join(dir, "last-confirmed.rules")); err != nil {
		t.Fatal("last-confirmed.rules not written")
	}
	// Still applied after confirm.
	if chainText(live(t), "filter", "RW-INPUT") == "<absent>" {
		t.Fatal("RW-INPUT gone after confirm")
	}
}

func TestTimeoutRollsBack(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	e := newEngine(t, t.TempDir(), true)
	before := live(t)
	if _, err := e.Apply(context.Background(), "apply-timeout", "alice", hookChange(t), time.Second); err != nil {
		t.Fatal(err)
	}
	waitNoPending(t, e, 10*time.Second)
	after := live(t)
	assertUntouched(t, before, after) // everything back, including INPUT
	if chainText(after, "filter", "RW-INPUT") != "<absent>" {
		t.Fatal("RW-INPUT should be deleted by rollback")
	}
	if st := e.Status(context.Background()); len(st.Recent) == 0 || st.Recent[0].Result != "rolled_back" || st.Recent[0].Reason != "timeout" {
		t.Fatalf("outcome = %+v", st.Recent)
	}
}

// TestMoveIntoManagedIntegration applies the change set the web "move into rulewarden's chain"
// draft produces: the hook goes first in INPUT, an unmodelled -m recent rule stays byte-for-byte,
// and the moved rule lands in RW-INPUT. The minimum timer then expires and INPUT is restored.
func TestMoveIntoManagedIntegration(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	moved := "-s 198.51.100.7/32 -p tcp -m tcp --dport 8080 -j ACCEPT"
	ipt(t, "-F", "INPUT") // the fixture's own INPUT rules are not part of this scenario
	ipt(t, "-A", "INPUT", "-s", "198.51.100.7/32", "-p", "tcp", "-m", "tcp", "--dport", "8080", "-j", "ACCEPT")
	ipt(t, "-A", "INPUT", "-m", "recent", "--name", "bad", "--rcheck", "--seconds", "60", "-j", "DROP")

	before := live(t)
	origInput := chainText(before, "filter", "INPUT")
	var recentLine string
	for _, l := range strings.Split(origInput, "\n") {
		if strings.Contains(l, "-m recent") {
			recentLine = l
		}
	}
	if recentLine == "" {
		t.Fatalf("seeded -m recent rule missing from iptables-save: %s", origInput)
	}
	recentSpec := strings.TrimPrefix(recentLine, "-A INPUT ")

	e := newEngine(t, t.TempDir(), true)
	cs := rules.ChangeSet{Family: rules.FamilyIPv4, Changes: []rules.ChainChange{
		create(t, "filter", "RW-INPUT", moved),
		replace(t, before, "filter", "INPUT", "-j RW-INPUT", recentSpec),
	}}
	if _, err := e.Apply(context.Background(), "apply-move", "alice", cs, time.Second); err != nil {
		t.Fatal(err)
	}

	after := live(t)
	if got, want := chainText(after, "filter", "INPUT"), strings.Replace(origInput, "-A INPUT -s 198.51.100.7/32 -p tcp -m tcp --dport 8080 -j ACCEPT\n", "-A INPUT -j RW-INPUT\n", 1); got != want {
		t.Errorf("INPUT after apply:\nwant %q\ngot  %q", want, got)
	}
	var lines []string
	for _, l := range strings.Split(chainText(after, "filter", "INPUT"), "\n") {
		if strings.HasPrefix(l, "-A INPUT ") {
			lines = append(lines, l)
		}
	}
	if len(lines) != 2 || lines[0] != "-A INPUT -j RW-INPUT" || lines[1] != recentLine {
		t.Errorf("INPUT rules = %q, want the hook then %q byte-identical", lines, recentLine)
	}
	if got := chainText(after, "filter", "RW-INPUT"); !strings.Contains(got, "-A RW-INPUT "+moved+"\n") {
		t.Errorf("RW-INPUT lacks the moved rule: %q", got)
	}
	assertUntouched(t, before, after, "filter/INPUT", "filter/RW-INPUT")

	waitNoPending(t, e, 10*time.Second)
	back := live(t)
	if got := chainText(back, "filter", "INPUT"); got != origInput {
		t.Errorf("INPUT not restored:\nwant %q\ngot  %q", origInput, got)
	}
	if got := chainText(back, "filter", "RW-INPUT"); got != "<absent>" {
		t.Errorf("RW-INPUT should be gone after rollback: %q", got)
	}
	if st := e.Status(context.Background()); len(st.Recent) == 0 || st.Recent[0].Result != "rolled_back" || st.Recent[0].Reason != "timeout" {
		t.Errorf("outcome = %+v", st.Recent)
	}
}

func TestShutdownRollsBack(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	e := newEngine(t, t.TempDir(), true)
	before := live(t)
	if _, err := e.Apply(context.Background(), "apply-sigterm", "alice", hookChange(t), 30*time.Second); err != nil {
		t.Fatal(err)
	}
	e.Shutdown(context.Background())
	assertUntouched(t, before, live(t))
}

func TestRestartRollsBack(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	dir := t.TempDir()
	e1 := newEngine(t, dir, true)
	before := live(t)
	if _, err := e1.Apply(context.Background(), "apply-crash", "alice", hookChange(t), 30*time.Second); err != nil {
		t.Fatal(err)
	}
	e1.timer.Stop() // simulate the process dying: its timer never fires
	e2 := newEngine(t, dir, true)
	if err := e2.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertUntouched(t, before, live(t))
	if e2.Status(context.Background()).Pending != nil {
		t.Fatal("pending after recover")
	}
}

func TestRecoverWithoutAfterText(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	dir := t.TempDir()
	e1 := newEngine(t, dir, true)
	before := live(t)
	if _, err := e1.Apply(context.Background(), "apply-crash2", "alice", hookChange(t), 30*time.Second); err != nil {
		t.Fatal(err)
	}
	e1.timer.Stop()
	// Simulate a crash right after the kernel commit but before the journal was updated.
	p, _ := Journal{Dir: dir}.Read()
	p.AfterText = ""
	if err := (Journal{Dir: dir}).Write(p); err != nil {
		t.Fatal(err)
	}
	e2 := newEngine(t, dir, true)
	if err := e2.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertUntouched(t, before, live(t))
}

func TestValidationErrorChangesNothing(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	e := newEngine(t, t.TempDir(), true)
	before := live(t)
	cs := rules.ChangeSet{Family: rules.FamilyIPv4, Changes: []rules.ChainChange{
		replace(t, before, "filter", "INPUT", "-j NOPE"),
	}}
	_, err := e.Apply(context.Background(), "apply-bad1", "alice", cs, 30*time.Second)
	if ee, ok := err.(*Error); !ok || ee.Code != CodeValidation {
		t.Fatalf("err = %v, want validation", err)
	}
	assertUntouched(t, before, live(t))
	if e.Status(context.Background()).Pending != nil {
		t.Fatal("pending after failed apply")
	}
}

func TestDeleteReferencedChainTwoPhase(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	ipt(t, "-N", "RW-INPUT")
	ipt(t, "-A", "RW-INPUT", "-j", "RW-OLD")
	ipt(t, "-I", "INPUT", "1", "-j", "RW-INPUT")
	base := live(t)
	e := newEngine(t, t.TempDir(), true)
	cs := rules.ChangeSet{Family: rules.FamilyIPv4, Changes: []rules.ChainChange{
		replace(t, base, "filter", "RW-INPUT", "-p tcp -m tcp --dport 443 -j ACCEPT"),
		{Table: "filter", Chain: "RW-OLD", Op: rules.OpDelete, BaseHash: rules.ChainHash("filter", base.Lookup("filter", "RW-OLD"))},
	}}
	if _, err := e.Apply(context.Background(), "apply-del1", "alice", cs, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Confirm(context.Background(), "apply-del1", "alice"); err != nil {
		t.Fatal(err)
	}
	if chainText(live(t), "filter", "RW-OLD") != "<absent>" {
		t.Fatal("RW-OLD should be deleted in phase 2")
	}
}

func TestRollbackMergeKeepsDockerChanges(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	base := live(t)
	e := newEngine(t, t.TempDir(), true)
	cs := rules.ChangeSet{Family: rules.FamilyIPv4, Changes: []rules.ChainChange{
		replace(t, base, "nat", "POSTROUTING",
			"-s 172.17.0.0/16 ! -o docker0 -j MASQUERADE",
			"-s 10.8.0.0/24 -o eth0 -j MASQUERADE"),
	}}
	if _, err := e.Apply(context.Background(), "apply-merge", "alice", cs, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	// Docker creates a network mid-window.
	ipt(t, "-t", "nat", "-A", "POSTROUTING", "-s", "172.18.0.0/16", "!", "-o", "br-0123456789ab", "-j", "MASQUERADE")
	// And touches an untouched chain.
	ipt(t, "-t", "nat", "-A", "DOCKER", "!", "-i", "br-0123456789ab", "-p", "tcp", "--dport", "9090", "-j", "DNAT", "--to-destination", "172.18.0.2:9090")

	o, err := e.Rollback(context.Background(), "apply-merge", "alice", "test")
	if err != nil {
		t.Fatal(err)
	}
	if o.Fallback != "" {
		t.Fatalf("fallback used: %+v", o)
	}
	got := chainText(live(t), "nat", "POSTROUTING")
	if strings.Contains(got, "10.8.0.0/24") {
		t.Errorf("our rule not rolled back: %s", got)
	}
	if !strings.Contains(got, "172.18.0.0/16") || !strings.Contains(got, "172.17.0.0/16") {
		t.Errorf("Docker's rules lost: %s", got)
	}
	if !strings.Contains(chainText(live(t), "nat", "DOCKER"), "9090") {
		t.Error("untouched chain change lost")
	}
}

func TestFreshnessConflict(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	base := live(t)
	cs := rules.ChangeSet{Family: rules.FamilyIPv4, Changes: []rules.ChainChange{
		replace(t, base, "filter", "INPUT", "-p tcp -m tcp --dport 22 -j ACCEPT", "-p tcp -m tcp --dport 443 -j ACCEPT"),
	}}
	ipt(t, "-A", "INPUT", "-s", "198.51.100.9", "-j", "DROP") // someone else changes INPUT
	e := newEngine(t, t.TempDir(), true)
	_, err := e.Apply(context.Background(), "apply-stale", "alice", cs, 30*time.Second)
	if ee, ok := err.(*Error); !ok || ee.Code != CodeConflict {
		t.Fatalf("err = %v, want conflict", err)
	}
	if !strings.Contains(chainText(live(t), "filter", "INPUT"), "198.51.100.9") {
		t.Fatal("concurrent change was overwritten")
	}
}

func TestProtectionPolicy(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	base := live(t)
	mk := func(acks ...string) rules.ChangeSet {
		return rules.ChangeSet{Family: rules.FamilyIPv4, OwnerAcks: acks, Changes: []rules.ChainChange{
			replace(t, base, "filter", "DOCKER",
				"-d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT",
				"-d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 443 -j ACCEPT"),
		}}
	}
	ctx := context.Background()
	e := newEngine(t, t.TempDir(), true)
	if _, err := e.Apply(ctx, "apply-prot1", "alice", mk(), 30*time.Second); err == nil || err.(*Error).Code != CodeForbiddenOwner {
		t.Fatalf("no ack: err = %v", err)
	}
	deny := newEngine(t, t.TempDir(), false)
	if _, err := deny.Apply(ctx, "apply-prot2", "alice", mk("docker"), 30*time.Second); err == nil || err.(*Error).Code != CodeForbiddenOwner {
		t.Fatalf("deny host: err = %v", err)
	}
	if _, err := e.Apply(ctx, "apply-prot3", "alice", mk("docker"), 30*time.Second); err != nil {
		t.Fatalf("acked: %v", err)
	}
	if !strings.Contains(chainText(live(t), "filter", "DOCKER"), "--dport 443") {
		t.Fatal("docker edit not applied")
	}
	if _, err := e.Rollback(ctx, "apply-prot3", "alice", "test"); err != nil {
		t.Fatal(err)
	}
	assertUntouched(t, base, live(t))

	// A rulewarden hook inside DOCKER-USER needs no Docker acknowledgement.
	base = live(t)
	hook := rules.ChangeSet{Family: rules.FamilyIPv4, Changes: []rules.ChainChange{
		create(t, "filter", "RW-FORWARD", "-s 203.0.113.0/24 -j DROP"),
		replace(t, base, "filter", "DOCKER-USER", "-j RW-FORWARD"),
	}}
	if _, err := e.Apply(ctx, "apply-prot4", "alice", hook, 30*time.Second); err != nil {
		t.Fatalf("hook in DOCKER-USER: %v", err)
	}
	e.Shutdown(ctx)
}

func TestSinglePendingAndPolicy(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	base := live(t)
	ctx := context.Background()
	e := newEngine(t, t.TempDir(), true)
	cs := rules.ChangeSet{Family: rules.FamilyIPv4, Changes: []rules.ChainChange{
		{Table: "filter", Chain: "INPUT", Op: rules.OpSetPolicy, Policy: "DROP", BaseHash: rules.ChainHash("filter", base.Lookup("filter", "INPUT"))},
	}}
	if _, err := e.Apply(ctx, "apply-pol1", "alice", cs, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	in := live(t).Lookup("filter", "INPUT")
	if in.Policy != "DROP" || len(in.Rules) != 1 {
		t.Fatalf("INPUT = %s", rules.ChainText("filter", in))
	}
	if _, err := e.Apply(ctx, "apply-pol2", "bob", cs, 30*time.Second); err == nil || err.(*Error).Code != CodePending {
		t.Fatalf("second apply: %v", err)
	}
	if _, err := e.Rollback(ctx, "apply-pol1", "alice", "test"); err != nil {
		t.Fatal(err)
	}
	if live(t).Lookup("filter", "INPUT").Policy != "ACCEPT" {
		t.Fatal("policy not rolled back")
	}
}

func TestSocketRoundTrip(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	e := newEngine(t, t.TempDir(), true)
	sock := filepath.Join(t.TempDir(), "run", "x.sock")
	srv := &Server{Engine: e, Path: sock, PeerUID: os.Getuid(), SockGID: os.Getgid(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	l, err := srv.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Serve(ctx, l)
	c := Client{Path: sock}
	st, err := c.Status(ctx)
	if err != nil || st.Backend != "nft" {
		t.Fatalf("status %+v %v", st, err)
	}
	snap, err := c.Snapshot(ctx, true)
	if err != nil || !strings.Contains(snap.SaveText, "*filter") {
		t.Fatalf("snapshot %v", err)
	}
	res, err := c.Apply(ctx, "apply-sock1", "alice", hookChange(t), 30)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Confirm(ctx, res.ApplyID, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Confirm(ctx, res.ApplyID, "alice"); err == nil {
		t.Fatal("double confirm accepted")
	}
	o, err := c.RepairHooks(ctx, "drift-scan", []string{"filter/INPUT→RW-INPUT"})
	if err != nil || o.Result != "hooks-repaired" || len(o.Repairs) != 0 || len(o.Notes) != 1 {
		t.Fatalf("repair-hooks %+v %v", o, err)
	}
	if _, err := c.RepairHooks(ctx, "drift-scan", nil); err == nil {
		t.Fatal("empty repair-hooks accepted")
	}
	if _, err := c.do(ctx, Request{Op: "bogus"}); err == nil {
		t.Fatal("bogus op accepted")
	}
}

// TestApplyToAbsentTable covers a fresh nf_tables host where the filter table does not exist
// yet: the apply must create it, and rollback must leave INPUT empty with policy ACCEPT.
func TestApplyToAbsentTable(t *testing.T) {
	requireRoot(t)
	if out, err := exec.Command("nft", "flush", "ruleset").CombinedOutput(); err != nil {
		t.Fatalf("nft flush ruleset: %v: %s", err, out)
	}
	out, err := exec.Command("iptables-nft-save").Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "*filter") {
		t.Skip("iptables-save created the filter table on listing; nothing to test")
	}
	base, err := rules.ParseLive(string(out))
	if err != nil {
		t.Fatal(err)
	}
	cs := rules.ChangeSet{Family: rules.FamilyIPv4, Changes: []rules.ChainChange{
		replace(t, base, "filter", "INPUT", "-p tcp -m tcp --dport 8443 -j ACCEPT"),
	}}
	e := newEngine(t, t.TempDir(), true)
	if _, err := e.Apply(context.Background(), "apply-absent", "alice", cs, time.Second); err != nil {
		t.Fatal(err)
	}
	if got := chainText(live(t), "filter", "INPUT"); !strings.Contains(got, "--dport 8443") {
		t.Fatalf("rule not applied: %s", got)
	}
	waitNoPending(t, e, 10*time.Second)
	after := live(t)
	if c := after.Lookup("filter", "INPUT"); c != nil && (len(c.Rules) != 0 || c.Policy != "ACCEPT") {
		t.Fatalf("rollback left INPUT = %s", rules.ChainText("filter", c))
	}
	if st := e.Status(context.Background()); len(st.Recent) == 0 || st.Recent[0].Result != "rolled_back" || st.Recent[0].Fallback != "" {
		t.Fatalf("outcome = %+v", st.Recent)
	}
}

// persistEngine is newEngine with netfilter-persistent "installed" in temp paths.
func persistEngine(t *testing.T, dir string) *Engine {
	t.Helper()
	e := newEngine(t, dir, true)
	withPersist(t)(&e.cfg)
	return e
}

// managedChange adds RW-INPUT and RW-FORWARD, hooked from INPUT and from Docker's DOCKER-USER.
func managedChange(t *testing.T) rules.ChangeSet {
	base := live(t)
	return rules.ChangeSet{Family: rules.FamilyIPv4, Changes: []rules.ChainChange{
		create(t, "filter", "RW-INPUT", "-s 198.51.100.7/32 -j ACCEPT"),
		create(t, "filter", "RW-FORWARD", "-s 203.0.113.0/24 -j DROP"),
		replace(t, base, "filter", "INPUT", "-j RW-INPUT", "-p tcp -m tcp --dport 22 -j ACCEPT"),
		replace(t, base, "filter", "DOCKER-USER", "-j RW-FORWARD"),
	}}
}

func TestBootFileRestoresAtBoot(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	ctx := context.Background()
	e := persistEngine(t, t.TempDir())
	cs := managedChange(t)
	cs.OwnerAcks = []string{"docker"}
	if _, err := e.Apply(ctx, "apply-p001", "alice", cs, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	o, err := e.Confirm(ctx, "apply-p001", "alice")
	if err != nil || !o.Persisted || len(o.Notes) != 0 {
		t.Fatalf("confirm = %+v, %v", o, err)
	}
	b, err := os.ReadFile(e.cfg.PersistFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "DOCKER") || strings.Contains(string(b), "*nat") {
		t.Fatalf("the boot file must hold no tool-owned state:\n%s", b)
	}

	// Boot: empty kernel, then netfilter-persistent's plain iptables-restore (no --noflush).
	reset(t, "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n")
	cmd := exec.Command("iptables-nft-restore")
	cmd.Stdin = strings.NewReader(string(b))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("boot restore: %v: %s", err, out)
	}
	booted := live(t)
	if got := chainText(booted, "filter", "FORWARD"); got != ":FORWARD DROP\n-A FORWARD -j RW-FORWARD\n" {
		t.Fatalf("FORWARD at boot:\n%s", got)
	}
	if got := chainText(booted, "filter", "INPUT"); !strings.HasPrefix(got, ":INPUT ACCEPT\n-A INPUT -j RW-INPUT\n") {
		t.Fatalf("INPUT at boot:\n%s", got)
	}
	if chainText(booted, "filter", "RW-INPUT") == "<absent>" || chainText(booted, "filter", "DOCKER-USER") != "<absent>" {
		t.Fatal("boot state")
	}
	if st := e.Status(ctx); st.PersistFile != "intact" {
		t.Fatalf("file state %s", st.PersistFile)
	}
}

func TestStartupRestore(t *testing.T) {
	requireRoot(t)
	reset(t, dockerBase)
	ctx := context.Background()
	dir := t.TempDir()
	e := persistEngine(t, dir)
	cs := managedChange(t)
	cs.OwnerAcks = []string{"docker"}
	if _, err := e.Apply(ctx, "apply-p002", "alice", cs, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Confirm(ctx, "apply-p002", "alice"); err != nil {
		t.Fatal(err)
	}
	confirmed := live(t)

	// Reboot without netfilter-persistent: Docker recreated its chains, ours are gone.
	reset(t, strings.NewReplacer(":RW-OLD - [0:0]\n", "", "-A RW-OLD -j RETURN\n", "").Replace(dockerBase))
	before := live(t)
	e2 := persistEngine(t, dir)
	if err := e2.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	restored := live(t)
	for _, k := range []string{"INPUT", "RW-INPUT", "RW-FORWARD", "DOCKER-USER"} {
		if chainText(restored, "filter", k) != chainText(confirmed, "filter", k) {
			t.Fatalf("%s not restored:\n%s", k, chainText(restored, "filter", k))
		}
	}
	assertUntouched(t, before, restored, "filter/INPUT", "filter/DOCKER-USER", "filter/RW-INPUT", "filter/RW-FORWARD", "filter/RW-OLD")
	if st := e2.Status(ctx); len(st.Recent) == 0 || st.Recent[0].Result != "restored" {
		t.Fatalf("recent = %+v", st.Recent)
	}

	// A hand edit while rulewarden was stopped is left for drift detection.
	ipt(t, "-A", "RW-INPUT", "-s", "192.0.2.10/32", "-j", "ACCEPT")
	edited := live(t)
	if err := persistEngine(t, dir).Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if chainText(live(t), "filter", "RW-INPUT") != chainText(edited, "filter", "RW-INPUT") {
		t.Fatal("start-up restore undid a hand edit")
	}

	// Docker not started yet: the FORWARD hook goes into FORWARD.
	reset(t, "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n")
	if err := persistEngine(t, dir).Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if got := chainText(live(t), "filter", "FORWARD"); got != ":FORWARD DROP\n-A FORWARD -j RW-FORWARD\n" {
		t.Fatalf("FORWARD without Docker:\n%s", got)
	}
}

const (
	repInput   = "filter/INPUT→RW-INPUT"
	repForward = "filter/DOCKER-USER→RW-FORWARD"
)

func saveText(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("iptables-nft-save").Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// repairSetup builds dockerBase with RW-INPUT hooked first in INPUT and RW-FORWARD hooked
// first in DOCKER-USER, and records that as the confirmed state. hook is the INPUT hook's
// spec. The engine denies tool-owned edits: repair must not need them.
func repairSetup(t *testing.T, run Runner, hook ...string) (*Engine, string) {
	t.Helper()
	requireRoot(t)
	reset(t, dockerBase)
	if len(hook) == 0 {
		hook = []string{"-j", "RW-INPUT"}
	}
	ipt(t, "-N", "RW-INPUT")
	ipt(t, "-A", "RW-INPUT", "-s", "198.51.100.7/32", "-j", "ACCEPT")
	ipt(t, "-N", "RW-FORWARD")
	ipt(t, "-A", "RW-FORWARD", "-s", "203.0.113.0/24", "-j", "DROP")
	ipt(t, append([]string{"-I", "INPUT", "1"}, hook...)...)
	ipt(t, "-I", "DOCKER-USER", "1", "-j", "RW-FORWARD")
	dir := t.TempDir()
	confirmed := saveText(t)
	if err := os.WriteFile(filepath.Join(dir, "last-confirmed.rules"), []byte(confirmed), 0o600); err != nil {
		t.Fatal(err)
	}
	if run == nil {
		run = ExecRunner{Backend: BackendNFT}
	}
	e := NewEngine(Config{StateDir: dir, ForeignEdits: false, MinTimer: time.Second, MaxTimer: time.Minute,
		Backend: BackendNFT, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, run)
	return e, confirmed
}

// checkRepaired asserts a hooks-repaired outcome with exactly want, each verified, the
// confirmed state left as it was and no repair journal left behind.
func checkRepaired(t *testing.T, e *Engine, confirmed string, o *Outcome, err error, want ...Repair) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if o.Result != "hooks-repaired" || len(o.Repairs) != len(want) {
		t.Fatalf("outcome = %+v", o)
	}
	for i := range want {
		want[i].Verified = true
		if o.Repairs[i] != want[i] {
			t.Errorf("repair %d = %+v, want %+v", i, o.Repairs[i], want[i])
		}
	}
	if b, _ := os.ReadFile(e.lastConfirmedPath()); string(b) != confirmed {
		t.Error("last-confirmed.rules changed")
	}
	if _, err := os.Stat(filepath.Join(e.cfg.StateDir, "repair.json")); !os.IsNotExist(err) {
		t.Error("repair.json left behind")
	}
}

func TestRepairMovedIntegration(t *testing.T) {
	e, confirmed := repairSetup(t, nil)
	ipt(t, "-I", "INPUT", "1", "-s", "192.0.2.1/32", "-j", "ACCEPT")
	ipt(t, "-I", "DOCKER-USER", "1", "-s", "192.0.2.5/32", "-j", "RETURN")
	ipt(t, "-I", "DOCKER-USER", "1", "-s", "192.0.2.6/32", "-j", "RETURN")
	before := live(t)
	o, err := e.RepairHooks(context.Background(), "drift-scan", []string{repInput, repForward})
	checkRepaired(t, e, confirmed, o, err,
		Repair{Hook: repForward, Parent: "DOCKER-USER", Wrong: "moved below 2 rules", Front: "-s 192.0.2.6/32 -j RETURN"},
		Repair{Hook: repInput, Parent: "INPUT", Wrong: "moved below 1 rule", Front: "-s 192.0.2.1/32 -j ACCEPT"})
	after := live(t)
	if got, want := chainText(after, "filter", "INPUT"), ":INPUT ACCEPT\n-A INPUT -j RW-INPUT\n-A INPUT -s 192.0.2.1/32 -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n"; got != want {
		t.Fatalf("INPUT:\n%s", got)
	}
	if got, want := chainText(after, "filter", "DOCKER-USER"), ":DOCKER-USER -\n-A DOCKER-USER -j RW-FORWARD\n-A DOCKER-USER -s 192.0.2.6/32 -j RETURN\n-A DOCKER-USER -s 192.0.2.5/32 -j RETURN\n"; got != want {
		t.Fatalf("DOCKER-USER:\n%s", got)
	}
	assertUntouched(t, before, after, "filter/INPUT", "filter/DOCKER-USER")
}

func TestRepairHookWithMatches(t *testing.T) {
	hook := []string{"-i", "eth0", "-s", "198.51.100.0/24", "-p", "tcp", "-m", "tcp", "--dport", "443",
		"-m", "conntrack", "--ctstate", "NEW", "-m", "comment", "--comment", "web hook", "-j", "RW-INPUT"}
	e, confirmed := repairSetup(t, nil, hook...)
	spec := rules.RenderRule(live(t).Lookup("filter", "INPUT").Rules[0])
	// A copy of the hook without its matches is a different rule and must stay.
	ipt(t, "-I", "INPUT", "1", "-j", "RW-INPUT")
	before := live(t)
	o, err := e.RepairHooks(context.Background(), "drift-scan", []string{repInput})
	checkRepaired(t, e, confirmed, o, err,
		Repair{Hook: repInput, Parent: "INPUT", Wrong: "moved below 1 rule", Front: "-j RW-INPUT"})
	after := live(t)
	in := after.Lookup("filter", "INPUT")
	if len(in.Rules) != 3 || rules.RenderRule(in.Rules[0]) != spec || rules.RenderRule(in.Rules[1]) != "-j RW-INPUT" {
		t.Fatalf("INPUT:\n%s", chainText(after, "filter", "INPUT"))
	}
	assertUntouched(t, before, after, "filter/INPUT")
}

func TestRepairDuplicates(t *testing.T) {
	e, confirmed := repairSetup(t, nil)
	ipt(t, "-I", "INPUT", "1", "-s", "192.0.2.1/32", "-j", "ACCEPT")
	ipt(t, "-A", "INPUT", "-j", "RW-INPUT")
	ipt(t, "-A", "DOCKER-USER", "-j", "RW-FORWARD")
	before := live(t)
	o, err := e.RepairHooks(context.Background(), "drift-scan", []string{repInput, repForward})
	checkRepaired(t, e, confirmed, o, err,
		Repair{Hook: repForward, Parent: "DOCKER-USER", Wrong: "duplicated (2 copies)"},
		Repair{Hook: repInput, Parent: "INPUT", Wrong: "moved below 1 rule", Front: "-s 192.0.2.1/32 -j ACCEPT"})
	after := live(t)
	if got, want := chainText(after, "filter", "INPUT"), ":INPUT ACCEPT\n-A INPUT -j RW-INPUT\n-A INPUT -s 192.0.2.1/32 -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n"; got != want {
		t.Fatalf("INPUT:\n%s", got)
	}
	if got, want := chainText(after, "filter", "DOCKER-USER"), ":DOCKER-USER -\n-A DOCKER-USER -j RW-FORWARD\n"; got != want {
		t.Fatalf("DOCKER-USER:\n%s", got)
	}
	assertUntouched(t, before, after, "filter/INPUT", "filter/DOCKER-USER")
}

// TestRepairRebootStray is the reboot case: the boot file put the hook first in FORWARD,
// then Docker created DOCKER-USER and inserted its jumps above ours.
func TestRepairRebootStray(t *testing.T) {
	e, confirmed := repairSetup(t, nil)
	ipt(t, "-D", "DOCKER-USER", "-j", "RW-FORWARD")
	ipt(t, "-A", "FORWARD", "-j", "RW-FORWARD")
	before := live(t)
	o, err := e.RepairHooks(context.Background(), "drift-scan", []string{repForward})
	checkRepaired(t, e, confirmed, o, err,
		Repair{Hook: repForward, Parent: "DOCKER-USER", Wrong: "in FORWARD instead of DOCKER-USER"})
	after := live(t)
	if got, want := chainText(after, "filter", "DOCKER-USER"), ":DOCKER-USER -\n-A DOCKER-USER -j RW-FORWARD\n"; got != want {
		t.Fatalf("DOCKER-USER:\n%s", got)
	}
	if got, want := chainText(after, "filter", "FORWARD"), ":FORWARD DROP\n-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n"; got != want {
		t.Fatalf("FORWARD (Docker's jumps must be unchanged):\n%s", got)
	}
	assertUntouched(t, before, after, "filter/FORWARD", "filter/DOCKER-USER")
}

func TestRepairNoDockerUser(t *testing.T) {
	e, confirmed := repairSetup(t, nil)
	ipt(t, "-D", "FORWARD", "-j", "DOCKER-USER")
	ipt(t, "-F", "DOCKER-USER")
	ipt(t, "-X", "DOCKER-USER")
	before := live(t)
	o, err := e.RepairHooks(context.Background(), "drift-scan", []string{repForward})
	checkRepaired(t, e, confirmed, o, err,
		Repair{Hook: repForward, Parent: "FORWARD", Wrong: "missing", Front: "-j DOCKER-FORWARD"})
	after := live(t)
	if got, want := chainText(after, "filter", "FORWARD"), ":FORWARD DROP\n-A FORWARD -j RW-FORWARD\n-A FORWARD -j DOCKER-FORWARD\n"; got != want {
		t.Fatalf("FORWARD:\n%s", got)
	}
	assertUntouched(t, before, after, "filter/FORWARD")
}

// deletingRunner removes the INPUT hook by hand right before the real restore, as if
// someone ran iptables between the executor's snapshot and its transaction.
type deletingRunner struct {
	ExecRunner
	t   *testing.T
	mid *rules.Ruleset
}

func (r *deletingRunner) Restore(ctx context.Context, payload string, test bool) error {
	if !test && r.mid == nil {
		ipt(r.t, "-D", "INPUT", "-j", "RW-INPUT")
		r.mid = live(r.t)
	}
	return r.ExecRunner.Restore(ctx, payload, test)
}

func TestRepairConcurrentDelete(t *testing.T) {
	run := &deletingRunner{ExecRunner: ExecRunner{Backend: BackendNFT}, t: t}
	e, _ := repairSetup(t, run)
	ipt(t, "-I", "INPUT", "1", "-s", "192.0.2.1/32", "-j", "ACCEPT")
	o, err := e.RepairHooks(context.Background(), "drift-scan", []string{repInput})
	if err != nil {
		t.Fatal(err)
	}
	if o.Result != "failed" || !strings.Contains(o.Reason, "kernel rejected") || len(o.Repairs) != 0 {
		t.Fatalf("outcome = %+v", o)
	}
	if run.mid == nil {
		t.Fatal("the runner never reached the real restore")
	}
	assertUntouched(t, run.mid, live(t))
	if _, err := os.Stat(filepath.Join(e.cfg.StateDir, "repair.json")); !os.IsNotExist(err) {
		t.Error("repair.json left behind")
	}
}

// TestIPSetIntegration runs only in the suite's throwaway network namespace.
func TestIPSetIntegration(t *testing.T) {
	requireRoot(t)
	ctx := t.Context()
	reset(t, unitBase)
	e := newEngine(t, t.TempDir(), true)
	e.cfg.PersistMode = PersistNone
	if _, err := e.run.SetNames(ctx); err != nil {
		t.Skipf("kernel lacks ipset support: %v", err)
	}
	sets := sampleSets()
	cs := rules.ChangeSet{IPSets: rules.IPSets{}.ChangesTo(sets), Changes: []rules.ChainChange{
		replace(t, live(t), "filter", "INPUT", "-m set --match-set RWSET-all src -m set ! --match-set RWSET-host dst -j DROP"),
	}}
	if !e.run.SetMatchReady() {
		// A default nft-only deployment can list sets but must reject
		// changes before staging any until the user opts into NET_RAW.
		if _, err := e.Apply(ctx, "", "alice", cs, time.Minute); code(err) != CodeValidation || !strings.Contains(err.Error(), "NET_RAW") {
			t.Fatalf("missing capability check: %v", err)
		}
		if names, err := e.run.SetNames(ctx); err != nil || strings.Contains(names, "RWSET-") || strings.Contains(names, "rwstage-") {
			t.Fatal("created sets without NET_RAW", names, err)
		}
		t.Log("verified refusal without NET_RAW")
		return
	}
	apply := func(ch rules.ChangeSet) *ApplyResult {
		t.Helper()
		res, err := e.Apply(ctx, "", "alice", ch, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	confirm := func(res *ApplyResult) {
		t.Helper()
		if _, err := e.Confirm(ctx, res.ApplyID, "alice"); err != nil {
			t.Fatal(err)
		}
	}
	confirm(apply(cs))
	next := sets.Clone()
	next["RWSET-host"] = rules.IPSet{Type: rules.AddressSet, Members: []string{"198.51.100.0/24"}}
	edit := apply(rules.ChangeSet{IPSets: sets.ChangesTo(next)})
	if o, err := e.Rollback(ctx, edit.ApplyID, "alice", "test"); err != nil || o.Result != "rolled_back" {
		t.Fatal(o, err)
	}
	after, _, err := e.snapshot(ctx)
	if err != nil || len(after.IPSets.ChangesTo(sets)) != 0 {
		t.Fatal("swap rollback failed", err)
	}
	confirm(apply(rules.ChangeSet{IPSets: sets.ChangesTo(nil), Changes: []rules.ChainChange{replace(t, after, "filter", "INPUT")}}))
	if names, err := e.run.SetNames(ctx); err != nil || strings.Contains(names, "RWSET-") || strings.Contains(names, "rwstage-") {
		t.Fatal("set leaked", names, err)
	}
}
