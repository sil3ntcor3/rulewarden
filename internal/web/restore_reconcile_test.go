package web

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/auth"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

// dbCounts is what a restore must not change: the audit rows, the apply history and the open
// drift events.
type dbCounts struct {
	audit   int
	applies string
	drift   int
}

func countDB(t *testing.T, ctx context.Context, st *store.Store) dbCounts {
	t.Helper()
	_, total, err := st.ListAudit(ctx, store.AuditFilter{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	vp, err := st.ListVersions(ctx, store.VersionFilter{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	var applies string
	for _, v := range vp.Items {
		a, err := st.ApplyForVersion(ctx, v.ID)
		if err != nil {
			continue // a version without an apply (the bootstrap version)
		}
		applies += fmt.Sprintf("%s/v%d/%s;", a.ApplyID, a.VersionID, a.Outcome)
	}
	drift, err := st.ListDriftEvents(ctx, store.DriftFilter{OpenOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	return dbCounts{audit: total, applies: applies, drift: len(drift)}
}

// A restored host starts web on a database copied from the old host while the executor reports
// the same outcome history. Reconcile must not audit that history again, record an apply, or
// invent drift (plan ruling 3: no outcome filtering is needed).
func TestRestoredStateReconcilesQuietly(t *testing.T) {
	h := newHarness(t)
	h.setup()
	ctx := context.Background()

	h.post("/ruleset/filter/RW-INPUT/rules", url.Values{"mode": {"form"}, "proto": {"tcp"}, "dport": {"443"}, "source": {"192.0.2.10"}, "target": {"ACCEPT"}}, 200)
	h.applyConfirm("allow https from 192.0.2.10")

	t0 := time.Now().UTC().Add(-time.Hour)
	h.exec.mu.Lock()
	h.exec.recent = []executor.Outcome{
		{ApplyID: "r1", Actor: "executor", Result: "restored", Reason: "rulewarden's chains were missing at start-up", At: t0.Add(time.Minute)},
		{ApplyID: "a1", Actor: "alice", Result: "confirmed", At: t0},
	}
	recent := append([]executor.Outcome(nil), h.exec.recent...)
	h.exec.mu.Unlock()
	h.srv.Reconcile(ctx)
	h.srv.ScanDrift(ctx)
	if n := h.auditCount(audit.PersistRestored); n != 1 {
		t.Fatalf("restored audit rows on the old host = %d, want 1", n)
	}
	before := countDB(t, ctx, h.st)
	if before.applies == "" {
		t.Fatal("no apply recorded on the old host")
	}

	// The restored host: the database is a backup copy, opened as `restore` leaves it.
	copyPath := filepath.Join(t.TempDir(), "restored.db")
	if err := h.st.Backup(ctx, copyPath); err != nil {
		t.Fatal(err)
	}
	st2, err := store.Open(copyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st2.Close() })

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	box, err := auth.NewSecretBox(key, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	as, err := auth.New(st2, box, auth.Config{PasswordParams: cheap, RecoveryParams: cheap, Clock: h.clk})
	if err != nil {
		t.Fatal(err)
	}
	fe := &fakeExec{text: h.live(), recent: recent}
	srv, err := New(Deps{Cfg: Config{Listen: "127.0.0.1:9473", DataDir: t.TempDir(), SSHPorts: []uint16{22}, HostLabel: "test", Version: "test"},
		Store: st2, Auth: as, Audit: audit.New(st2, h.clk), Exec: fe,
		Log: slog.New(slog.NewTextHandler(tWriter{t}, &slog.HandlerOptions{Level: slog.LevelWarn}))})
	if err != nil {
		t.Fatal(err)
	}
	srv.bootstrapVersion(ctx)

	if got := countDB(t, ctx, st2); got != before {
		t.Fatalf("restored copy differs before reconcile: %+v, want %+v", got, before)
	}
	srv.Reconcile(ctx)
	srv.ScanDrift(ctx)
	if got := countDB(t, ctx, st2); got != before {
		t.Fatalf("after reconcile on the restored host: %+v, want %+v", got, before)
	}
}
