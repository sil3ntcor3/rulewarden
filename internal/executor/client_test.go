package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/persist"
	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// TestClientServerRoundTrip drives every client call through Listen and Serve on a real Unix
// socket, against an engine with a scripted runner: the operations arrive and their results
// and executor errors come back. Stopping Serve and calling Shutdown rolls back the apply
// still pending, and the socket is gone afterwards.
func TestClientServerRoundTrip(t *testing.T) {
	cs, after := change(t)
	dir, err := os.MkdirTemp("", "rw") // short: a long t.TempDir() can exceed the sun_path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	plugin := filepath.Join(dir, "15-ip4tables")
	if err := os.WriteFile(plugin, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeRunner{saves: []string{unitBase, after}}
	eng := unitEngine(t, f, func(c *Config) {
		c.PersistPlugin = plugin
		c.PersistFile = filepath.Join(dir, "rules.v4")
	})
	// live sets what the next iptables-save calls return: unitBase first, then after.
	live := func() {
		f.mu.Lock()
		f.saves = []string{unitBase, after}
		f.mu.Unlock()
	}

	srv := &Server{Engine: eng, Path: filepath.Join(dir, "executor.sock"), PeerUID: os.Getuid(), SockGID: -1, Log: quietLog()}
	l, err := srv.Listen()
	if err != nil {
		t.Fatal(err)
	}
	sctx, stop := context.WithCancel(context.Background())
	defer stop()
	served := make(chan error, 1)
	go func() { served <- srv.Serve(sctx, l) }()

	ctx := context.Background()
	c := Client{Path: srv.Path, Timeout: 10 * time.Second}

	st, err := c.Status(ctx)
	if err != nil || st.Version != "test" || st.Pending != nil {
		t.Fatalf("status = %+v, %v", st, err)
	}
	if snap, err := c.Snapshot(ctx, false); err != nil || snap == nil {
		t.Fatalf("snapshot = %+v, %v", snap, err)
	}

	// Apply, then roll back from the client.
	live()
	res, err := c.Apply(ctx, "apply-c001", "alice", cs, 60)
	if err != nil || res.ApplyID != "apply-c001" {
		t.Fatalf("apply = %+v, %v", res, err)
	}
	if _, err := c.Apply(ctx, "apply-c002", "alice", cs, 60); code(err) != CodePending {
		t.Fatalf("second apply while pending: %v, want %s", err, CodePending)
	}
	o, err := c.Rollback(ctx, "apply-c001", "alice", "test")
	if err != nil || o.Result != "rolled_back" {
		t.Fatalf("rollback = %+v, %v", o, err)
	}

	// Apply, then confirm.
	live()
	if _, err := c.Apply(ctx, "apply-c003", "bob", cs, 60); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if o, err := c.Confirm(ctx, "apply-c003", "bob"); err != nil || o.Result != "confirmed" || o.Actor != "bob" {
		t.Fatalf("confirm = %+v, %v", o, err)
	}
	if _, err := c.Confirm(ctx, "apply-c003", "bob"); code(err) != CodeNotPending {
		t.Fatalf("confirm again: %v, want %s", err, CodeNotPending)
	}

	// Persist checks the reviewed hash; the boot file can be written again.
	if _, err := c.Persist(ctx, "alice", "stale-hash"); code(err) != CodeConflict {
		t.Fatalf("persist with a stale hash: %v, want %s", err, CodeConflict)
	}
	rs, err := rules.ParseLive(after)
	if err != nil {
		t.Fatal(err)
	}
	eng.classifier().Classify(rs)
	if o, err := c.Persist(ctx, "alice", persist.StateHash(rs)); err != nil || o.Result != "persisted" {
		t.Fatalf("persist = %+v, %v", o, err)
	}
	if o, err := c.RewriteBootFile(ctx, "alice"); err != nil || o.Result != "boot-file-rewritten" || !o.Persisted {
		t.Fatalf("rewrite boot file = %+v, %v", o, err)
	}
	if _, err := c.RepairHooks(ctx, "alice", []string{"not a hook"}); code(err) != CodeBadRequest {
		t.Fatalf("repair with a bad ref: %v, want %s", err, CodeBadRequest)
	}
	if x, err := c.ExportState(ctx); err != nil || x.LastConfirmed != after {
		t.Fatalf("export = %+v, %v", x, err)
	}

	// Leave an apply pending, stop serving and shut down: the apply is rolled back.
	live()
	if _, err := c.Apply(ctx, "apply-c004", "alice", cs, 60); err != nil {
		t.Fatalf("apply: %v", err)
	}
	stop()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not return after its context ended")
	}
	eng.Shutdown(ctx)
	st = eng.Status(ctx)
	if st.Pending != nil || len(st.Recent) == 0 || st.Recent[0].ApplyID != "apply-c004" || !strings.Contains(st.Recent[0].Reason, "executor-shutdown") {
		t.Fatalf("after shutdown: pending %+v, recent %+v", st.Pending, st.Recent)
	}
	var ee *Error
	if _, err := c.Status(ctx); err == nil || errors.As(err, &ee) || !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("status after shutdown: %v, want a missing socket", err)
	}
}
