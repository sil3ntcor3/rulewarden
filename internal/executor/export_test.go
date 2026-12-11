package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestExportStateEmpty(t *testing.T) {
	e := unitEngine(t, &fakeRunner{saves: []string{unitBase}}, nil)
	x, err := e.ExportState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if x.HasConfirmed || x.LastConfirmed != "" || x.OutcomesJSON != "[]" || x.Pending || x.LatestOutcome != "" {
		t.Fatalf("%+v", x)
	}
	if x.StateHash != sha("\x00[]") {
		t.Errorf("hash = %s", x.StateHash)
	}
}

func TestExportStateAfterConfirm(t *testing.T) {
	ctx := context.Background()
	cs, after := change(t)
	f := &fakeRunner{saves: []string{unitBase, after}}
	e := unitEngine(t, f, nil)
	res, err := e.Apply(ctx, "", "alice", cs, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Confirm(ctx, res.ApplyID, "alice"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	n := len(f.calls)
	f.mu.Unlock()
	x, err := e.ExportState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	m := len(f.calls)
	f.mu.Unlock()
	if m != n {
		t.Errorf("ExportState called Restore")
	}
	b, err := os.ReadFile(filepath.Join(e.cfg.StateDir, "last-confirmed.rules"))
	if err != nil {
		t.Fatal(err)
	}
	if !x.HasConfirmed || x.LastConfirmed != string(b) {
		t.Errorf("last confirmed mismatch")
	}
	if x.LatestOutcome != res.ApplyID || x.Pending {
		t.Errorf("%+v", x)
	}
	var got []Outcome
	if err := json.Unmarshal([]byte(x.OutcomesJSON), &got); err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(e.recent)
	have, _ := json.Marshal(got)
	if string(want) != string(have) || len(got) == 0 {
		t.Errorf("outcomes %s vs %s", have, want)
	}
	if x.StateHash != sha(x.LastConfirmed+"\x00"+x.OutcomesJSON) {
		t.Errorf("hash")
	}
}

func TestExportStatePending(t *testing.T) {
	ctx := context.Background()
	cs, after := change(t)
	e := unitEngine(t, &fakeRunner{saves: []string{unitBase, after}}, nil)
	res, err := e.Apply(ctx, "", "alice", cs, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	x, err := e.ExportState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !x.Pending || !strings.Contains(x.PendingWhat, res.ApplyID) || !strings.Contains(x.PendingWhat, "alice") {
		t.Fatalf("%+v", x)
	}
	_, _ = e.Rollback(ctx, res.ApplyID, "alice", "test")
}

func TestExportStateRepairRecord(t *testing.T) {
	e := unitEngine(t, &fakeRunner{saves: []string{unitBase}}, nil)
	if err := (Journal{Dir: e.cfg.StateDir}).WriteRepair(&RepairRecord{Hooks: []string{inputRef}, BeforeText: "x"}); err != nil {
		t.Fatal(err)
	}
	x, err := e.ExportState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !x.Pending || x.PendingWhat != "hook repair" {
		t.Fatalf("%+v", x)
	}
	// A corrupt record counts too.
	if err := os.WriteFile(filepath.Join(e.cfg.StateDir, "repair.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	x, err = e.ExportState(context.Background())
	if err != nil || !x.Pending || x.PendingWhat != "hook repair" {
		t.Fatalf("corrupt: %+v %v", x, err)
	}
}

func TestExportStateHashChanges(t *testing.T) {
	e := unitEngine(t, &fakeRunner{saves: []string{unitBase}}, nil)
	a, err := e.ExportState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.record(Outcome{ApplyID: "apply-0002", Actor: "bob", Result: "persisted", At: time.Unix(1, 0).UTC()})
	e.mu.Unlock()
	b, err := e.ExportState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if a.StateHash == b.StateHash || b.LatestOutcome != "apply-0002" {
		t.Errorf("%+v %+v", a, b)
	}
}

func TestExportStateReadError(t *testing.T) {
	e := unitEngine(t, &fakeRunner{saves: []string{unitBase}}, nil)
	// A directory where the file should be: read fails with something other than not-exist.
	if err := os.Mkdir(e.lastConfirmedPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExportState(context.Background()); code(err) != CodeInternal {
		t.Fatalf("err = %v", err)
	}
}

func TestServerExportState(t *testing.T) {
	s := &Server{Engine: unitEngine(t, &fakeRunner{saves: []string{unitBase}}, nil), Log: quietLog()}
	r := s.dispatch(context.Background(), Request{V: 1, Op: OpExportState})
	if !r.OK && r.Error != nil {
		t.Fatalf("%+v", r.Error)
	}
	if r.Export == nil || r.Export.OutcomesJSON != "[]" {
		t.Fatalf("%+v", r)
	}
}

func TestClientExportStateUnknownOp(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "x.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 4096)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte(`{"ok":false,"error":{"code":"bad_request","message":"unknown op \"export-state\""}}` + "\n"))
			_ = c.Close()
		}
	}()
	_, err = Client{Path: sock, Timeout: 5 * time.Second}.ExportState(context.Background())
	if err == nil || !IsUnknownOp(err) {
		t.Fatalf("err = %v", err)
	}
	if IsUnknownOp(&Error{Code: CodePending, Message: "unknown op x"}) || IsUnknownOp(nil) {
		t.Error("false positives")
	}
	if IsUnknownOp(&Error{Code: CodeBadRequest, Message: "other"}) {
		t.Error("other bad_request")
	}
}
