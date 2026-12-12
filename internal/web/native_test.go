package web

import (
	"context"
	"database/sql"
	"html"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/audit"
	"github.com/sil3ntcor3/rulewarden/internal/owners"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

const (
	vpnAccept = "table inet vpn {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n\t\ttcp dport 51820 accept\n\t}\n}\n"
	vpnDrop   = "table inet vpn {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n\t\ttcp dport 51820 drop\n\t}\n}\n"
	fwdText   = "table inet firewalld {\n}\n"
)

// nativeHost sets the fake host's native tables: names are "family name"; stateless maps the
// ones whose listing worked (nil: no listing at all).
func (h *harness) nativeHost(names []string, stateless map[string]string) {
	h.t.Helper()
	var tables []owners.NativeTable
	for _, n := range names {
		f, name, _ := strings.Cut(n, " ")
		tables = append(tables, owners.NativeTable{Family: f, Name: name})
	}
	h.exec.mu.Lock()
	defer h.exec.mu.Unlock()
	h.exec.native, h.exec.nativeStateless = tables, stateless
}

func (h *harness) nativeChanges() []store.NativeChangeRow {
	h.t.Helper()
	c, err := h.st.ListNativeChanges(context.Background(), 0)
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

func (h *harness) nativeTables() []store.NativeTable {
	h.t.Helper()
	c, err := h.st.NativeTables(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

// baselineVPN records "inet vpn" as the baseline.
func (h *harness) baselineVPN() {
	h.t.Helper()
	h.nativeHost([]string{"inet vpn"}, map[string]string{"inet vpn": vpnAccept})
	h.srv.ScanDrift(context.Background())
}

func TestNativeFirstScanBaselineSilent(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.baselineVPN()
	if c := h.nativeChanges(); len(c) != 0 {
		t.Fatalf("changes on first scan: %+v", c)
	}
	if tb := h.nativeTables(); len(tb) != 1 || tb[0].Name != "vpn" || tb[0].Text != vpnAccept || tb[0].Fingerprint == "" {
		t.Fatalf("tables = %+v", tb)
	}
	if n := len(h.auditRecords(audit.NftTableAdded)); n != 0 {
		t.Fatalf("%d added audits", n)
	}
}

func TestNativeTableAddedAudited(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.baselineVPN()
	h.nativeHost([]string{"inet vpn", "inet firewalld"}, map[string]string{"inet vpn": vpnAccept, "inet firewalld": fwdText})
	h.srv.ScanDrift(context.Background())
	c := h.nativeChanges()
	if len(c) != 1 || c[0].Kind != "added" || c[0].Family != "inet" || c[0].Name != "firewalld" {
		t.Fatalf("changes = %+v", c)
	}
	recs := h.auditRecords(audit.NftTableAdded)
	if len(recs) != 1 || recs[0].Target != "inet firewalld" || recs[0].ActorName != "drift-scan" {
		t.Fatalf("audit = %+v", recs)
	}
	h.srv.ScanDrift(context.Background())
	if len(h.nativeChanges()) != 1 || len(h.auditRecords(audit.NftTableAdded)) != 1 {
		t.Fatal("a second scan recorded the table again")
	}
}

func TestNativeTableRemovedAudited(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.baselineVPN()
	h.nativeHost(nil, map[string]string{})
	h.srv.ScanDrift(context.Background())
	c := h.nativeChanges()
	if len(c) != 1 || c[0].Kind != "removed" || c[0].Name != "vpn" {
		t.Fatalf("changes = %+v", c)
	}
	if recs := h.auditRecords(audit.NftTableRemoved); len(recs) != 1 || recs[0].Target != "inet vpn" {
		t.Fatalf("audit = %+v", recs)
	}
	if tb := h.nativeTables(); len(tb) != 0 {
		t.Fatalf("tables = %+v", tb)
	}
}

func TestNativeChangedRecordsDiffNoAudit(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.baselineVPN()
	h.nativeHost([]string{"inet vpn"}, map[string]string{"inet vpn": vpnDrop})
	h.srv.ScanDrift(context.Background())
	c := h.nativeChanges()
	if len(c) != 1 || c[0].Kind != "changed" || c[0].Diff != "- \t\ttcp dport 51820 accept\n+ \t\ttcp dport 51820 drop\n" {
		t.Fatalf("changes = %+v", c)
	}
	for _, ty := range []audit.Type{audit.NftTableAdded, audit.NftTableRemoved, audit.DriftDetected} {
		if n := len(h.auditRecords(ty)); n != 0 {
			t.Errorf("%d %s audits for a content change", n, ty)
		}
	}
	if tb := h.nativeTables(); len(tb) != 1 || tb[0].Text != vpnDrop {
		t.Fatalf("baseline not updated: %+v", tb)
	}
}

func TestNativeCounterOnlyChangeIgnored(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.baselineVPN()
	// The stateful text (counters) differs; the stateless text is the same.
	h.native([]owners.NativeTable{{Family: "inet", Name: "vpn"}},
		map[string]string{"inet vpn": strings.Replace(vpnAccept, "accept\n\t}", "counter packets 99 bytes 4000 accept\n\t}", 1)})
	h.srv.ScanDrift(context.Background())
	if c := h.nativeChanges(); len(c) != 0 {
		t.Fatalf("changes = %+v", c)
	}
}

func TestNativeNoListingRecordsNothing(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.baselineVPN()
	h.nativeHost(nil, nil)
	h.srv.ScanDrift(context.Background())
	if c := h.nativeChanges(); len(c) != 0 {
		t.Fatalf("changes = %+v", c)
	}
	if tb := h.nativeTables(); len(tb) != 1 || tb[0].Text != vpnAccept {
		t.Fatalf("tables = %+v", tb)
	}
	// A scan with no listing does not set the baseline either: the first valid listing is silent.
	h2 := newHarness(t)
	h2.setup()
	h2.srv.ScanDrift(context.Background())
	h2.nativeHost([]string{"inet vpn"}, map[string]string{"inet vpn": vpnAccept})
	h2.srv.ScanDrift(context.Background())
	if c := h2.nativeChanges(); len(c) != 0 {
		t.Fatalf("first valid listing recorded changes: %+v", c)
	}
}

func TestNativeTableWithoutTextSkipped(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.baselineVPN()
	// vpn is listed but its own listing failed; firewalld is new.
	h.nativeHost([]string{"inet vpn", "inet firewalld"}, map[string]string{"inet firewalld": fwdText})
	h.srv.ScanDrift(context.Background())
	c := h.nativeChanges()
	if len(c) != 1 || c[0].Name != "firewalld" || c[0].Kind != "added" {
		t.Fatalf("changes = %+v", c)
	}
	tb := h.nativeTables()
	if len(tb) != 2 {
		t.Fatalf("tables = %+v", tb)
	}
	for _, x := range tb {
		if x.Name == "vpn" && x.Text != vpnAccept {
			t.Fatalf("vpn state lost: %+v", x)
		}
	}
}

func TestNativeAppearsAfterEmptyBaseline(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.nativeHost(nil, map[string]string{})
	h.srv.ScanDrift(context.Background())
	if len(h.nativeChanges()) != 0 {
		t.Fatal("empty baseline recorded changes")
	}
	h.nativeHost([]string{"inet vpn"}, map[string]string{"inet vpn": vpnAccept})
	h.srv.ScanDrift(context.Background())
	c := h.nativeChanges()
	if len(c) != 1 || c[0].Kind != "added" || len(h.auditRecords(audit.NftTableAdded)) != 1 {
		t.Fatalf("changes = %+v", c)
	}
}

func TestDriftPageShowsNativeChanges(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.baselineVPN()
	h.nativeHost([]string{"inet vpn"}, map[string]string{"inet vpn": vpnDrop})
	h.srv.ScanDrift(context.Background())
	body := html.UnescapeString(h.get("/drift", http.StatusOK))
	for _, want := range []string{"Native nftables", "inet vpn", "changed", "<details", "+ \t\ttcp dport 51820 drop"} {
		if !strings.Contains(body, want) {
			t.Errorf("drift page lacks %q", want)
		}
	}
}

func TestDashboardNativeChangedRecently(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.baselineVPN()
	if strings.Contains(h.get("/", http.StatusOK), "changed just now") {
		t.Fatal("notice without a change")
	}
	h.nativeHost([]string{"inet vpn"}, map[string]string{"inet vpn": vpnDrop})
	h.srv.ScanDrift(context.Background())
	if body := html.UnescapeString(h.get("/", http.StatusOK)); !strings.Contains(body, "changed just now") {
		t.Fatalf("dashboard lacks the change notice:\n%s", body)
	}

	// A change older than 24 hours is not mentioned.
	h2 := newHarness(t)
	h2.setup()
	h2.nativeHost([]string{"inet vpn"}, map[string]string{"inet vpn": vpnAccept})
	old := []store.NativeChangeRow{{DetectedAt: time.Now().Add(-30 * time.Hour), Family: "inet", Name: "vpn", Kind: "changed"}}
	if err := h2.st.RecordNativeScan(context.Background(), nil, old); err != nil {
		t.Fatal(err)
	}
	if body := h2.get("/", http.StatusOK); strings.Contains(body, "nftables tables changed") {
		t.Fatal("a 30 h old change is shown")
	}
}

// dataVersion is SQLite's data_version seen from a connection of its own: it changes
// whenever another connection (the store's writer) commits.
type dataVersion struct {
	t    *testing.T
	conn *sql.Conn
}

func newDataVersion(t *testing.T, path string) *dataVersion {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &dataVersion{t: t, conn: conn}
}

func (d *dataVersion) get() int64 {
	d.t.Helper()
	var v int64
	if err := d.conn.QueryRowContext(context.Background(), "PRAGMA data_version").Scan(&v); err != nil {
		d.t.Fatal(err)
	}
	return v
}

// A scan that finds the native tables as recorded writes nothing.
func TestNativeUnchangedScanWritesNothing(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.baselineVPN()
	ctx := context.Background()
	snap, err := h.exec.Snapshot(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	h.srv.syncNative(ctx, snap) // the first scan after the baseline was recorded
	dv := newDataVersion(t, filepath.Join(h.srv.Cfg.DataDir, "rw.db"))
	before := dv.get()
	h.srv.syncNative(ctx, snap)
	h.srv.syncNative(ctx, snap)
	if after := dv.get(); after != before {
		t.Fatalf("data_version %d → %d: an unchanged scan wrote to the database", before, after)
	}
	// A change is still written.
	h.nativeHost([]string{"inet vpn"}, map[string]string{"inet vpn": vpnDrop})
	if snap, err = h.exec.Snapshot(ctx, false); err != nil {
		t.Fatal(err)
	}
	h.srv.syncNative(ctx, snap)
	if after := dv.get(); after == before {
		t.Fatal("a changed table was not written")
	}
	if c := h.nativeChanges(); len(c) != 1 || c[0].Kind != "changed" {
		t.Fatalf("changes = %+v", c)
	}
}
