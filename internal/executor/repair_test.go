package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/hooks"
)

const inputRef = "filter/INPUT→RW-INPUT"

// movedState is managedState after someone inserted a rule above the INPUT hook.
var movedState = strings.Replace(managedState, "-A INPUT -j RW-INPUT\n",
	"-A INPUT -s 192.0.2.1/32 -j ACCEPT\n-A INPUT -j RW-INPUT\n", 1)

// fixedState is movedState with the hook back in front of the inserted rule.
var fixedState = strings.Replace(managedState, "-A INPUT -j RW-INPUT\n",
	"-A INPUT -j RW-INPUT\n-A INPUT -s 192.0.2.1/32 -j ACCEPT\n", 1)

// twoHooks is a confirmed state with an INPUT and an OUTPUT hook, each first.
const twoHooks = `*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:RW-INPUT - [0:0]
:RW-OUTPUT - [0:0]
-A INPUT -j RW-INPUT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A OUTPUT -j RW-OUTPUT
-A OUTPUT -d 203.0.113.9/32 -j ACCEPT
-A RW-INPUT -s 198.51.100.7/32 -j ACCEPT
-A RW-OUTPUT -d 198.51.100.8/32 -j ACCEPT
COMMIT
`

// dockerHook is a confirmed Docker host with the FORWARD hook first in DOCKER-USER.
const dockerHook = `*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER - [0:0]
:DOCKER-USER - [0:0]
:RW-FORWARD - [0:0]
-A FORWARD -j DOCKER-USER
-A FORWARD -o docker0 -j DOCKER
-A DOCKER-USER -j RW-FORWARD
-A RW-FORWARD -s 203.0.113.0/24 -j DROP
COMMIT
`

// repairEngine is a unit engine with last-confirmed.rules holding confirmed.
func repairEngine(t *testing.T, f *fakeRunner, confirmed string, mod func(*Config)) *Engine {
	t.Helper()
	e := unitEngine(t, f, mod)
	if confirmed != "" {
		writeConfirmed(t, e.cfg.StateDir, confirmed)
	}
	return e
}

func repairJournalExists(t *testing.T, dir string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(dir, "repair.json"))
	return err == nil
}

func TestRepairHooksMoved(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{saves: []string{movedState, fixedState}}
	e := repairEngine(t, f, managedState, nil)
	confirmedBefore, _ := os.ReadFile(e.lastConfirmedPath())

	o, err := e.RepairHooks(ctx, "drift-scan", []string{inputRef})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 2 || !f.calls[0].test || f.calls[1].test {
		t.Fatalf("calls = %+v", f.calls)
	}
	want := "*filter\n-D INPUT -j RW-INPUT\n-I INPUT 1 -j RW-INPUT\nCOMMIT\n"
	if f.calls[0].payload != want || f.calls[1].payload != want {
		t.Fatalf("payload:\n%s", f.calls[1].payload)
	}
	if o.Result != "hooks-repaired" || o.Actor != "drift-scan" || o.At.IsZero() || !validID(o.ApplyID) {
		t.Fatalf("outcome = %+v", o)
	}
	wantRepair := Repair{Hook: inputRef, Parent: "INPUT", Wrong: "moved below 1 rule", Front: "-s 192.0.2.1/32 -j ACCEPT", Verified: true}
	if len(o.Repairs) != 1 || o.Repairs[0] != wantRepair {
		t.Fatalf("repairs = %+v", o.Repairs)
	}
	if repairJournalExists(t, e.cfg.StateDir) {
		t.Fatal("repair.json left behind")
	}
	if st := e.Status(ctx); len(st.Recent) != 1 || st.Recent[0].Result != "hooks-repaired" || len(st.Recent[0].Repairs) != 1 {
		t.Fatalf("recent = %+v", st.Recent)
	}
	// Repair re-establishes confirmed placement; it never rewrites the confirmed state.
	if after, _ := os.ReadFile(e.lastConfirmedPath()); string(after) != string(confirmedBefore) {
		t.Fatal("last-confirmed.rules changed")
	}
}

func TestRepairOnlyRequested(t *testing.T) {
	ctx := context.Background()
	broken := strings.NewReplacer(
		"-A INPUT -j RW-INPUT\n", "-A INPUT -s 192.0.2.1/32 -j ACCEPT\n-A INPUT -j RW-INPUT\n",
		"-A OUTPUT -j RW-OUTPUT\n", "-A OUTPUT -d 192.0.2.2/32 -j ACCEPT\n-A OUTPUT -j RW-OUTPUT\n",
	).Replace(twoHooks)
	fixed := strings.Replace(broken, "-A INPUT -s 192.0.2.1/32 -j ACCEPT\n-A INPUT -j RW-INPUT\n",
		"-A INPUT -j RW-INPUT\n-A INPUT -s 192.0.2.1/32 -j ACCEPT\n", 1)
	f := &fakeRunner{saves: []string{broken, fixed}}
	e := repairEngine(t, f, twoHooks, nil)
	o, err := e.RepairHooks(ctx, "drift-scan", []string{inputRef, inputRef})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 2 || strings.Contains(f.calls[1].payload, "OUTPUT") || !strings.Contains(f.calls[1].payload, "-I INPUT 1 -j RW-INPUT") {
		t.Fatalf("calls = %+v", f.calls)
	}
	if len(o.Repairs) != 1 || o.Repairs[0].Hook != inputRef || len(o.Notes) != 0 {
		t.Fatalf("outcome = %+v", o)
	}
}

func TestRepairPending(t *testing.T) {
	ctx := context.Background()
	cs, after := change(t)
	f := &fakeRunner{saves: []string{unitBase, after}}
	e := repairEngine(t, f, managedState, nil)
	if _, err := e.Apply(ctx, "", "alice", cs, 60e9); err != nil {
		t.Fatal(err)
	}
	n := len(f.calls)
	if _, err := e.RepairHooks(ctx, "drift-scan", []string{inputRef}); code(err) != CodePending {
		t.Fatalf("err = %v", err)
	}
	if len(f.calls) != n {
		t.Fatal("restore called while an apply is pending")
	}
}

func TestRepairReadOnly(t *testing.T) {
	f := &fakeRunner{saves: []string{movedState}}
	e := repairEngine(t, f, managedState, func(c *Config) { c.ReadOnly = "test" })
	if _, err := e.RepairHooks(context.Background(), "drift-scan", []string{inputRef}); code(err) != CodeReadOnly {
		t.Fatalf("err = %v", err)
	}
	if len(f.calls) != 0 {
		t.Fatal("restore called in read-only mode")
	}
}

func TestRepairBadRequest(t *testing.T) {
	f := &fakeRunner{saves: []string{movedState}}
	e := repairEngine(t, f, managedState, nil)
	for _, hs := range [][]string{
		nil,
		{},
		{""},
		{"filter/INPUT"},
		{"filter/INPUT→ACCEPT"},
		{"filter/RW-INPUT→RW-X"},
		{"bogus/INPUT→RW-INPUT"},
		{inputRef, "filter/INPUT -j ACCEPT→RW-INPUT"},
	} {
		if _, err := e.RepairHooks(context.Background(), "drift-scan", hs); code(err) != CodeBadRequest {
			t.Errorf("%q: err = %v", hs, err)
		}
	}
	if len(f.calls) != 0 {
		t.Fatal("restore called for a bad request")
	}
}

func TestRepairNoConfirmed(t *testing.T) {
	f := &fakeRunner{saves: []string{movedState}}
	e := repairEngine(t, f, "", nil)
	o, err := e.RepairHooks(context.Background(), "drift-scan", []string{inputRef})
	if err != nil {
		t.Fatal(err)
	}
	if o.Result != "hooks-repaired" || len(o.Repairs) != 0 || len(o.Notes) != 1 {
		t.Fatalf("outcome = %+v", o)
	}
	if len(f.calls) != 0 {
		t.Fatal("restore called with nothing confirmed")
	}
}

func TestRepairForeignDenyAllowed(t *testing.T) {
	moved := strings.Replace(dockerHook, "-A DOCKER-USER -j RW-FORWARD\n",
		"-A DOCKER-USER -s 192.0.2.5/32 -j RETURN\n-A DOCKER-USER -j RW-FORWARD\n", 1)
	fixed := strings.Replace(dockerHook, "-A DOCKER-USER -j RW-FORWARD\n",
		"-A DOCKER-USER -j RW-FORWARD\n-A DOCKER-USER -s 192.0.2.5/32 -j RETURN\n", 1)
	f := &fakeRunner{saves: []string{moved, fixed}}
	e := repairEngine(t, f, dockerHook, func(c *Config) { c.ForeignEdits = false })
	o, err := e.RepairHooks(context.Background(), "drift-scan", []string{"filter/DOCKER-USER→RW-FORWARD"})
	if err != nil {
		t.Fatal(err)
	}
	want := Repair{Hook: "filter/DOCKER-USER→RW-FORWARD", Parent: "DOCKER-USER", Wrong: "moved below 1 rule", Front: "-s 192.0.2.5/32 -j RETURN", Verified: true}
	if o.Result != "hooks-repaired" || len(o.Repairs) != 1 || o.Repairs[0] != want {
		t.Fatalf("outcome = %+v", o)
	}
	if !strings.Contains(f.calls[1].payload, "-D DOCKER-USER -j RW-FORWARD\n-I DOCKER-USER 1 -j RW-FORWARD\n") {
		t.Fatalf("payload:\n%s", f.calls[1].payload)
	}
}

func TestRepairJournalBeforeKernel(t *testing.T) {
	f := &fakeRunner{saves: []string{movedState, fixedState}}
	e := repairEngine(t, f, managedState, nil)
	seen := false
	f.fail = func(_ int, _ string, test bool) error {
		if test {
			if repairJournalExists(t, e.cfg.StateDir) {
				return errors.New("journal written before --test")
			}
			return nil
		}
		r, err := e.journal.ReadRepair()
		if err != nil || r == nil {
			return errors.New("no repair journal before the kernel was touched")
		}
		if !reflect.DeepEqual(r.Hooks, []string{inputRef}) || r.Actor != "drift-scan" || r.Started.IsZero() ||
			!strings.Contains(r.BeforeText, "-A INPUT -s 192.0.2.1/32 -j ACCEPT") {
			return errors.New("repair journal incomplete")
		}
		seen = true
		return nil
	}
	o, err := e.RepairHooks(context.Background(), "drift-scan", []string{inputRef})
	if err != nil || o.Result != "hooks-repaired" || !seen {
		t.Fatalf("outcome = %+v, %v, seen %v", o, err, seen)
	}
}

func TestRecoverInterruptedRepair(t *testing.T) {
	ctx := context.Background()
	for name, write := range map[string]func(j Journal) error{
		"record": func(j Journal) error {
			return j.WriteRepair(&RepairRecord{Hooks: []string{inputRef}, Actor: "drift-scan", BeforeText: "x"})
		},
		"corrupt": func(j Journal) error {
			return os.WriteFile(filepath.Join(j.Dir, "repair.json"), []byte("{"), 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeRunner{saves: []string{managedState}}
			e := repairEngine(t, f, managedState, nil)
			if err := write(e.journal); err != nil {
				t.Fatal(err)
			}
			if err := e.Recover(ctx); err != nil {
				t.Fatal(err)
			}
			if repairJournalExists(t, e.cfg.StateDir) {
				t.Fatal("repair.json left behind")
			}
			st := e.Status(ctx)
			if len(st.Recent) != 1 || st.Recent[0].Result != "failed" || !strings.HasPrefix(st.Recent[0].Reason, RepairInterrupted) {
				t.Fatalf("recent = %+v", st.Recent)
			}
			// Web audits executor-actor failures as failed start-up restores.
			if st.Recent[0].Actor == "executor" {
				t.Fatal("an interrupted repair must not look like a start-up restore")
			}
			if len(f.calls) != 0 {
				t.Fatalf("calls = %+v", f.calls)
			}
		})
	}
}

func TestRepairVerifyFails(t *testing.T) {
	f := &fakeRunner{saves: []string{movedState, movedState}}
	e := repairEngine(t, f, managedState, nil)
	o, err := e.RepairHooks(context.Background(), "drift-scan", []string{inputRef})
	if err != nil {
		t.Fatal(err)
	}
	// The kernel took the repair, so the outcome still names what was sent, unverified.
	want := []Repair{{Hook: inputRef, Parent: "INPUT", Wrong: "moved below 1 rule", Front: "-s 192.0.2.1/32 -j ACCEPT"}}
	if o.Result != "failed" || !strings.Contains(o.Reason, "filter/INPUT") || !reflect.DeepEqual(o.Repairs, want) {
		t.Fatalf("outcome = %+v", o)
	}
	if repairJournalExists(t, e.cfg.StateDir) {
		t.Fatal("repair.json left behind")
	}
	if st := e.Status(context.Background()); len(st.Recent) != 1 || st.Recent[0].Result != "failed" || len(st.Recent[0].Repairs) != 1 {
		t.Fatalf("recent = %+v", st.Recent)
	}
}

func TestRepairFailures(t *testing.T) {
	ctx := context.Background()
	t.Run("--test rejects", func(t *testing.T) {
		f := &fakeRunner{saves: []string{movedState}, fail: func(_ int, _ string, test bool) error {
			if test {
				return errors.New("bad line")
			}
			return nil
		}}
		e := repairEngine(t, f, managedState, nil)
		o, err := e.RepairHooks(ctx, "drift-scan", []string{inputRef})
		if err != nil || o.Result != "failed" || !strings.Contains(o.Reason, "--test") || len(f.calls) != 1 {
			t.Fatalf("outcome = %+v, %v, calls %d", o, err, len(f.calls))
		}
		if repairJournalExists(t, e.cfg.StateDir) {
			t.Fatal("journal written although --test failed")
		}
	})
	t.Run("kernel rejects", func(t *testing.T) {
		f := &fakeRunner{saves: []string{movedState}, fail: func(_ int, _ string, test bool) error {
			if !test {
				return errors.New("Bad rule (does a matching rule exist in that chain?)")
			}
			return nil
		}}
		e := repairEngine(t, f, managedState, nil)
		o, err := e.RepairHooks(ctx, "drift-scan", []string{inputRef})
		if err != nil || o.Result != "failed" || !strings.Contains(o.Reason, "kernel rejected") || len(f.calls) != 2 || len(o.Repairs) != 0 {
			t.Fatalf("outcome = %+v, %v", o, err)
		}
		if repairJournalExists(t, e.cfg.StateDir) {
			t.Fatal("repair.json left behind")
		}
	})
	t.Run("snapshot fails", func(t *testing.T) {
		f := &fakeRunner{saveErr: errors.New("boom")}
		e := repairEngine(t, f, managedState, nil)
		if _, err := e.RepairHooks(ctx, "drift-scan", []string{inputRef}); code(err) != CodeInternal {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("snapshot after restore fails", func(t *testing.T) {
		f := &fakeRunner{saves: []string{movedState}}
		f.onApply = func(f *fakeRunner, _ string) { f.saveErr = errors.New("boom") }
		e := repairEngine(t, f, managedState, nil)
		o, err := e.RepairHooks(ctx, "drift-scan", []string{inputRef})
		if err != nil || o.Result != "failed" || !strings.Contains(o.Reason, "iptables-save") {
			t.Fatalf("outcome = %+v, %v", o, err)
		}
		if len(o.Repairs) != 1 || o.Repairs[0].Hook != inputRef || o.Repairs[0].Verified {
			t.Fatalf("repairs = %+v", o.Repairs)
		}
	})
	t.Run("corrupt last-confirmed", func(t *testing.T) {
		f := &fakeRunner{saves: []string{movedState}}
		e := repairEngine(t, f, "*filter\n-A INPUT --bogus\nCOMMIT\n", nil)
		if _, err := e.RepairHooks(ctx, "drift-scan", []string{inputRef}); code(err) != CodeInternal {
			t.Fatalf("err = %v", err)
		}
		if len(f.calls) != 0 {
			t.Fatal("restore called")
		}
	})
}

func TestRepairNotes(t *testing.T) {
	ctx := context.Background()
	noTarget := strings.NewReplacer(":RW-INPUT - [0:0]\n", "", "-A RW-INPUT -s 198.51.100.7/32 -j ACCEPT\n", "",
		"-A INPUT -j RW-INPUT\n", "").Replace(managedState)
	for name, tc := range map[string]struct {
		live, ref, note string
	}{
		"declined":     {noTarget, inputRef, inputRef + ": target chain RW-INPUT does not exist live"},
		"in place":     {managedState, inputRef, inputRef + ": already first in INPUT"},
		"not a hook":   {managedState, "filter/OUTPUT→RW-OUTPUT", "filter/OUTPUT→RW-OUTPUT: not first in its parent in the last confirmed state"},
		"other target": {managedState, "filter/INPUT→RW-OTHER", "filter/INPUT→RW-OTHER: not first in its parent in the last confirmed state"},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeRunner{saves: []string{tc.live}}
			e := repairEngine(t, f, managedState, nil)
			o, err := e.RepairHooks(ctx, "drift-scan", []string{tc.ref})
			if err != nil {
				t.Fatal(err)
			}
			if o.Result != "hooks-repaired" || len(o.Repairs) != 0 || !reflect.DeepEqual(o.Notes, []string{tc.note}) {
				t.Fatalf("outcome = %+v", o)
			}
			if len(f.calls) != 0 {
				t.Fatal("restore called with nothing to repair")
			}
			// Nothing changed, so nothing is recorded.
			if st := e.Status(ctx); len(st.Recent) != 0 {
				t.Fatalf("recent = %+v", st.Recent)
			}
		})
	}
}

func TestRepairWrong(t *testing.T) {
	ref := hooks.Ref{Table: "filter", Parent: "DOCKER-USER", Target: "RW-FORWARD"}
	for want, p := range map[string]hooks.Problem{
		"missing":                           {Ref: ref, Effective: "DOCKER-USER", Missing: true},
		"in FORWARD instead of DOCKER-USER": {Ref: ref, Effective: "DOCKER-USER", Missing: true, Copies: []string{"FORWARD"}},
		"in DOCKER-USER instead of FORWARD": {Ref: ref, Effective: "FORWARD", Missing: true, Copies: []string{"DOCKER-USER"}},
		"moved below 1 rule":                {Ref: ref, Effective: "DOCKER-USER", Below: 1, Copies: []string{"DOCKER-USER"}},
		"moved below 3 rules":               {Ref: ref, Effective: "DOCKER-USER", Below: 3, Copies: []string{"DOCKER-USER", "DOCKER-USER"}},
		"duplicated (2 copies)":             {Ref: ref, Effective: "DOCKER-USER", Copies: []string{"DOCKER-USER", "DOCKER-USER"}},
		"also in FORWARD":                   {Ref: ref, Effective: "DOCKER-USER", Copies: []string{"DOCKER-USER", "FORWARD"}},
		"duplicated (2 copies); also in FORWARD": {Ref: ref, Effective: "DOCKER-USER",
			Copies: []string{"DOCKER-USER", "DOCKER-USER", "FORWARD"}},
	} {
		if got := repairWrong(p); got != want {
			t.Errorf("repairWrong(%+v) = %q, want %q", p, got, want)
		}
	}
}

func TestRepairJournal(t *testing.T) {
	j := Journal{Dir: t.TempDir()}
	if r, err := j.ReadRepair(); r != nil || err != nil {
		t.Fatalf("empty: %v %v", r, err)
	}
	if err := j.WriteRepair(&RepairRecord{Hooks: []string{inputRef}, BeforeText: "x"}); err != nil {
		t.Fatal(err)
	}
	r, err := j.ReadRepair()
	if err != nil || r == nil || r.Hooks[0] != inputRef || r.BeforeText != "x" {
		t.Fatalf("%+v %v", r, err)
	}
	if p, err := j.Read(); p != nil || err != nil {
		t.Fatal("a repair record is not a pending apply")
	}
	if err := j.DeleteRepair(); err != nil {
		t.Fatal(err)
	}
	if err := j.DeleteRepair(); err != nil {
		t.Fatalf("second delete: %v", err)
	}
}

func TestDispatchRepairHooks(t *testing.T) {
	ctx := context.Background()
	f := &fakeRunner{saves: []string{movedState, fixedState}}
	s := &Server{Engine: repairEngine(t, f, managedState, nil), Log: quietLog()}
	if r := s.dispatch(ctx, Request{V: 1, Op: OpRepairHooks}); r.Error == nil || r.Error.Code != CodeBadRequest {
		t.Fatalf("no hooks: %+v", r)
	}
	r := s.dispatch(ctx, Request{V: 1, Op: OpRepairHooks, Actor: "drift-scan", Hooks: []string{inputRef}})
	if r.Error != nil || r.Outcome == nil || len(r.Outcome.Repairs) != 1 {
		t.Fatalf("repair: %+v", r)
	}
}
