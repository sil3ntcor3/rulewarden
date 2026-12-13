package executor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/persist"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// setRunner models individual restore operations, including a failure halfway
// through a batch and the fact that groups hold references to their members.
type setRunner struct {
	*fakeRunner
	sets    rules.IPSets
	writes  []string
	failOn  string
	noRaw   bool
	listErr error
}

func (f *setRunner) SetMatchReady() bool { return !f.noRaw }

func (f *setRunner) SetNames(context.Context) (string, error) {
	return "external\n" + strings.Join(f.sets.Names(), "\n") + "\n", f.listErr
}

func (f *setRunner) SaveSet(_ context.Context, name string) (string, error) {
	if s, ok := f.sets[name]; ok {
		return s.Restore(name, ""), nil
	}
	return "", fmt.Errorf("unexpected read %q", name)
}
func (f *setRunner) RestoreSets(_ context.Context, payload string) error {
	for line := range strings.SplitSeq(strings.TrimSpace(payload), "\n") {
		f.writes = append(f.writes, line)
		x := strings.Fields(line)
		if len(x) < 2 || !(rules.ManagedSet(x[1]) || stageName.MatchString(x[1])) {
			panic("unsafe command: " + line)
		}
		if x[0] == f.failOn {
			return errors.New("simulated failure")
		}
		name := x[1]
		set, ok := f.sets[name]
		if !ok && x[0] != "create" {
			return errors.New("missing set " + name)
		}
		switch x[0] {
		case "create":
			if ok {
				return errors.New("exists")
			}
			f.sets[name] = rules.IPSet{Type: x[2]}
		case "add":
			if set.Type == rules.SetList && f.sets[x[2]].Type != rules.AddressSet {
				return errors.New("missing dependency")
			}
			set.Members = append(set.Members, x[2])
			f.sets[name] = set
		case "rename":
			if _, exists := f.sets[x[2]]; exists {
				return errors.New("exists")
			}
			f.sets[x[2]] = set
			delete(f.sets, name)
		case "swap":
			if set.Type != f.sets[x[2]].Type {
				return errors.New("type mismatch")
			}
			f.sets[name], f.sets[x[2]] = f.sets[x[2]], set
		case "destroy":
			for _, s := range f.sets {
				if slices.Contains(s.Members, name) {
					return errors.New("busy")
				}
			}
			delete(f.sets, name)
		default:
			panic("unexpected command: " + line)
		}
	}
	return nil
}

func setEngine(t *testing.T) (*Engine, *setRunner) {
	t.Helper()
	f := &setRunner{fakeRunner: &fakeRunner{saves: []string{unitBase}}, sets: rules.IPSets{}}
	e := NewEngine(Config{StateDir: t.TempDir(), Log: quietLog(), ForeignEdits: true, PersistMode: PersistNone}, f)
	t.Cleanup(func() {
		if e.timer != nil {
			e.timer.Stop()
		}
	})
	return e, f
}

func sampleSets() rules.IPSets {
	return rules.IPSets{"RWSET-host": {Type: rules.AddressSet, Members: []string{"192.0.2.7"}}, "RWSET-all": {Type: rules.SetList, Members: []string{"RWSET-host"}}}
}

func TestIPSetLifecycle(t *testing.T) {
	e, f := setEngine(t)
	ctx := t.Context()
	apply := func(target rules.IPSets) *ApplyResult {
		t.Helper()
		cs := rules.ChangeSet{IPSets: f.sets.ChangesTo(target)}
		result, err := e.Apply(ctx, "set-apply", "alice", cs, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	confirm := func() {
		t.Helper()
		o, err := e.Confirm(ctx, "set-apply", "alice")
		if err != nil || len(o.Notes) != 0 {
			t.Fatal(o, err)
		}
	}
	sets := sampleSets()
	res := apply(sets)
	if !strings.Contains(res.ObservedText, "add RWSET-all RWSET-host") {
		t.Fatal(res)
	}
	if _, err := os.Stat(e.lastConfirmedPath()); !os.IsNotExist(err) {
		t.Fatal("unconfirmed state persisted")
	}
	if _, err := e.Rollback(ctx, "set-apply", "alice", "test"); err != nil || len(f.sets) != 0 {
		t.Fatal(err, f.sets)
	}
	apply(sets)
	confirm()
	newSets := sets.Clone()
	newSets["RWSET-host"] = rules.IPSet{Type: rules.AddressSet, Members: []string{"192.0.2.0/24"}}
	apply(newSets)
	if f.sets.Hash("RWSET-host") != newSets.Hash("RWSET-host") {
		t.Fatal("swap missing")
	}
	e.timer.Stop()
	// Crash before the post-apply snapshot reached disk.
	p, err := e.journal.Read()
	if err != nil {
		t.Fatal(err)
	}
	p.AfterText = ""
	if err := e.journal.Write(p); err != nil {
		t.Fatal(err)
	}
	e = NewEngine(e.cfg, f)
	if err := e.Recover(ctx); err != nil || len(f.sets.ChangesTo(sets)) != 0 {
		t.Fatal(err, f.sets)
	}
	apply(newSets)
	confirm()
	if len(f.sets) != 2 {
		t.Fatal("old version leaked")
	}
	snap, err := e.Snapshot(ctx, false)
	if err != nil || !slices.Equal(snap.ForeignSets, []string{"external"}) {
		t.Fatal(err, snap)
	}
	f.sets = rules.IPSets{}
	e.restoreIfMissing(ctx)
	if len(f.sets.ChangesTo(newSets)) > 0 {
		t.Fatal("startup lost sets", f.sets)
	}
	res = apply(nil)
	if strings.Contains(res.ObservedText, "RWSET-") || len(f.sets) != 2 {
		t.Fatal("deletion should wait for confirm", res)
	}
	confirm()
	saved, _, err := e.readLastConfirmed()
	if err != nil || len(saved.IPSets) != 0 {
		t.Fatal("deleted sets still persisted", err)
	}
	if len(f.sets) != 0 || len(f.calls) != 0 {
		t.Fatal(f.sets, f.calls)
	}
}

func TestIPSetRejectAndCleanup(t *testing.T) {
	e, f := setEngine(t)
	ctx := t.Context()
	sets := sampleSets()
	cs := rules.ChangeSet{IPSets: f.sets.ChangesTo(sets)}
	apply := func() error { _, err := e.Apply(ctx, "set-test", "alice", cs, time.Minute); return err }
	f.noRaw = true
	if snap, err := e.Snapshot(ctx, false); err != nil || !strings.Contains(snap.IPSetError, "docker-compose.ipset.yml") {
		t.Fatal("missing setup hint", snap, err)
	}
	if code(apply()) != CodeValidation || len(f.writes) > 0 {
		t.Fatal("set writes without NET_RAW")
	}
	f.noRaw = false
	f.failOn = "add"
	if code(apply()) != CodeKernelRejected || len(f.sets) > 0 || e.pending != nil {
		t.Fatal("partial creation leaked", f.sets)
	}
	f.failOn = ""
	ch, _ := change(t)
	cs.Changes = ch.Changes
	f.fail = func(n int, _ string, _ bool) error {
		if n == 2 {
			return errors.New("test failed")
		}
		return nil
	}
	if code(apply()) != CodeValidation || len(f.sets) > 0 || e.pending != nil {
		t.Fatal(f.sets, f.calls)
	}
	cs.Changes = nil
	f.sets = sets
	if code(apply()) != CodeConflict {
		t.Fatal("stale create allowed")
	}
	f.saves = []string{strings.Replace(unitBase, "COMMIT", ":DOCKER - [0:0]\n-A DOCKER -m set --match-set RWSET-all src -j DROP\nCOMMIT", 1)}
	next := sets.Clone()
	next["RWSET-host"] = rules.IPSet{Type: rules.AddressSet}
	cs.IPSets = sets.ChangesTo(next)
	if code(apply()) != CodeForbiddenOwner {
		t.Fatal("missing indirect owner check")
	}
	cs.OwnerAcks = []string{"docker"}
	cs.Changes = ch.Changes
	if code(apply()) != CodeValidation {
		t.Fatal("combined active swap and rule write allowed")
	}
	cs.Changes = nil
	if err := apply(); err != nil {
		t.Fatal(err)
	}
	e.Shutdown(ctx)
	if len(sets.ChangesTo(f.sets)) != 0 {
		t.Fatal("shutdown failed")
	}
	f.listErr = errors.New("ipset unavailable")
	if _, err := e.Snapshot(ctx, false); err == nil {
		t.Fatal("lost inventory silently")
	}
	f.saves = []string{unitBase}
	snap, err := e.Snapshot(ctx, false)
	if err != nil || snap.IPSetError == "" {
		t.Fatal("ordinary iptables unavailable", err)
	}
	f.writes = nil
	cs.IPSets = rules.IPSets{}.ChangesTo(sets)
	if code(apply()) != CodeInternal || len(f.writes) != 0 {
		t.Fatal("must not stage sets with unavailable inventory")
	}
}

func TestIPSetSaveAndBoot(t *testing.T) {
	name := "RWSET-office"
	header := "create RWSET-office hash:net family inet hashsize 1024 maxelem 65536 bucketsize 12 initval 0xfeff\n"
	s, err := parseSetSave(name, header+"add RWSET-office 192.0.2.1/32\n")
	if err != nil || s.Members[0] != "192.0.2.1" {
		t.Fatal(s, err)
	}
	for _, bad := range []string{"", "create RWSET-office hash:net family inet6", "create RWSET-office hash:net timeout 15", header + "add RWSET-office 192.0.2.1 nomatch", header + "destroy", header + "add other 192.0.2.1"} {
		if _, err := parseSetSave(name, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	e, f := setEngine(t)
	e.cfg.PersistMode = PersistNetfilter
	e.cfg.PersistPlugin = filepath.Join(e.cfg.StateDir, "15-ip4tables")
	e.cfg.PersistFile = filepath.Join(e.cfg.StateDir, "rules.v4")
	if err := os.WriteFile(e.cfg.PersistPlugin, nil, 0700); err != nil {
		t.Fatal(err)
	}
	cs := rules.ChangeSet{IPSets: f.sets.ChangesTo(sampleSets())}
	apply := func() error { _, err := e.Apply(t.Context(), "boot-test", "alice", cs, time.Minute); return err }
	if code(apply()) != CodeValidation || len(f.writes) > 0 {
		t.Fatal("missing loader accepted")
	}
	if err := os.WriteFile(filepath.Join(e.cfg.StateDir, "12-rulewarden-ipset"), nil, 0700); err != nil {
		t.Fatal(err)
	}
	if err := apply(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Confirm(t.Context(), "boot-test", "alice"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(e.cfg.PersistFile)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := persist.Check(string(b)); st != persist.FileIntact {
		t.Fatal(st)
	}
	if st, _ := persist.Check(strings.Replace(string(b), "192.0.2.7", "192.0.2.8", 1)); st != persist.FileModified {
		t.Fatal("unhashed set metadata", st)
	}
}

func TestIPSetRollbackRetry(t *testing.T) {
	e, f := setEngine(t)
	ctx := t.Context()
	f.sets = sampleSets()
	next := f.sets.Clone()
	next["RWSET-host"] = rules.IPSet{Type: rules.AddressSet}
	cs := rules.ChangeSet{IPSets: f.sets.ChangesTo(next)}
	if _, err := e.Apply(ctx, "set-retry", "alice", cs, time.Minute); err != nil {
		t.Fatal(err)
	}
	temp := e.pending.SetStages["RWSET-host"]
	old := f.sets[temp]
	delete(f.sets, temp)
	o, err := e.Rollback(ctx, "set-retry", "alice", "test")
	if err != nil || o.Result != "failed" || e.pending == nil || !e.Status(ctx).Pending.RollbackOnly {
		t.Fatal(o, err)
	}
	if _, err := e.Confirm(ctx, "set-retry", "alice"); code(err) != CodeValidation {
		t.Fatal("confirmed a failed rollback", err)
	}
	f.sets[temp] = old
	o, err = e.Rollback(ctx, "set-retry", "alice", "retry")
	if err != nil || o.Result != "rolled_back" || e.pending != nil || len(f.sets.ChangesTo(sampleSets())) != 0 {
		t.Fatal(o, err, f.sets)
	}
}

// Exercise only the boot plugin's filter. No host files or kernel commands.
func TestIPSetBootRecords(t *testing.T) {
	b, err := os.ReadFile("../../scripts/12-rulewarden-ipset")
	if err != nil {
		t.Fatal(err)
	}
	_, script, start := strings.Cut(string(b), "sed -nE '")
	filter, _, end := strings.Cut(script, "' \"$file\"")
	if !start || !end {
		t.Fatal("boot helper filter missing")
	}
	sets := sampleSets()
	sets["RWSET-host"] = rules.IPSet{Type: rules.AddressSet, Members: []string{"192.0.2.7", "198.51.100.0/24"}}
	text, _ := persist.File(&rules.Ruleset{IPSets: sets}, time.Now())
	cmd := exec.CommandContext(t.Context(), "sed", "-nE", filter)
	cmd.Stdin = strings.NewReader(text + "# rulewarden-ipset destroy RWSET-host\n# rulewarden-ipset add external 192.0.2.7\n# rulewarden-ipset flush\n")
	got, err := cmd.CombinedOutput()
	want := sets["RWSET-host"].Restore("RWSET-host", "") + sets["RWSET-all"].Restore("RWSET-all", "")
	if err != nil || string(got) != want {
		t.Fatalf("boot records = %q, want %q, error %v", got, want, err)
	}
}
