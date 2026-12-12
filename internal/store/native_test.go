package store

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"
)

func TestNativeTablesReplace(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	if got, err := s.NativeTables(ctx); err != nil || len(got) != 0 {
		t.Fatalf("empty = %+v, %v", got, err)
	}
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	a := NativeTable{Family: "inet", Name: "vpn", Fingerprint: "f1", Text: "table inet vpn {\n}\n", FirstSeen: at, LastChanged: at}
	b := NativeTable{Family: "inet", Name: "firewalld", Fingerprint: "f2", Text: "t2", FirstSeen: at, LastChanged: at.Add(time.Hour)}
	if err := s.RecordNativeScan(ctx, []NativeTable{a, b}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.NativeTables(ctx)
	if want := []NativeTable{b, a}; err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("tables = %+v, %v; want %+v", got, err, want)
	}
	if err := s.RecordNativeScan(ctx, []NativeTable{a}, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.NativeTables(ctx); len(got) != 1 || got[0].Name != "vpn" {
		t.Fatalf("after replace = %+v", got)
	}
	if err := s.RecordNativeScan(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.NativeTables(ctx); len(got) != 0 {
		t.Fatalf("after clear = %+v", got)
	}
}

func TestNativeChangesPrunedTo200(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	var rows []NativeChangeRow
	for i := 0; i < 205; i++ {
		rows = append(rows, NativeChangeRow{Family: "inet", Name: fmt.Sprintf("t%03d", i), Kind: "added"})
	}
	if err := s.RecordNativeScan(ctx, nil, rows); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListNativeChanges(ctx, 0)
	if err != nil || len(got) != 200 {
		t.Fatalf("kept %d, %v; want 200", len(got), err)
	}
	if got[0].Name != "t204" || got[199].Name != "t005" {
		t.Fatalf("newest %s oldest %s; want t204 and t005", got[0].Name, got[199].Name)
	}
	if got[0].DetectedAt.IsZero() {
		t.Error("DetectedAt not defaulted")
	}
	if err := s.RecordNativeScan(ctx, nil, []NativeChangeRow{{Family: "inet", Name: "x", Kind: "bogus"}}); err == nil {
		t.Error("bad kind accepted")
	}
	if got, _ := s.ListNativeChanges(ctx, 3); len(got) != 3 {
		t.Errorf("limit 3 returned %d", len(got))
	}
}

// A scan's changes and its tables are recorded together: if writing the tables fails, no
// change row is left behind for the next scan to record a second time.
func TestRecordNativeScanAtomic(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	a := NativeTable{Family: "inet", Name: "vpn", Fingerprint: "f1", Text: "t1", FirstSeen: at, LastChanged: at}
	if err := s.RecordNativeScan(ctx, []NativeTable{a}, nil); err != nil {
		t.Fatal(err)
	}
	b := a
	b.Fingerprint, b.Text = "f2", "t2"
	change := []NativeChangeRow{{Family: "inet", Name: "vpn", Kind: "changed", Diff: "-t1\n+t2\n"}}
	// The same table twice violates the primary key on the second insert, after the change row.
	if err := s.RecordNativeScan(ctx, []NativeTable{b, b}, change); err == nil {
		t.Fatal("a duplicate table was accepted")
	}
	if got, err := s.ListNativeChanges(ctx, 0); err != nil || len(got) != 0 {
		t.Fatalf("changes after the failed scan = %+v, %v", got, err)
	}
	if got, err := s.NativeTables(ctx); err != nil || !reflect.DeepEqual(got, []NativeTable{a}) {
		t.Fatalf("tables after the failed scan = %+v, %v", got, err)
	}
	if err := s.RecordNativeScan(ctx, []NativeTable{{Family: "", Name: "x"}}, change); err == nil {
		t.Fatal("a table without a family was accepted")
	}
	if err := s.RecordNativeScan(ctx, []NativeTable{b}, change); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListNativeChanges(ctx, 0); len(got) != 1 {
		t.Fatalf("changes = %+v, want one", got)
	}
	if got, _ := s.NativeTables(ctx); !reflect.DeepEqual(got, []NativeTable{b}) {
		t.Fatalf("tables = %+v", got)
	}
}

func TestMigration0004(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	if v, err := s.SchemaVersion(ctx); err != nil || v < 4 {
		t.Fatalf("schema version = %d, %v", v, err)
	}
	for _, table := range []string{"native_tables", "native_changes"} {
		var n int
		if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n); err != nil || n != 1 {
			t.Errorf("table %s missing (n=%d, err=%v)", table, n, err)
		}
	}
	if _, err := s.w.ExecContext(ctx, `INSERT INTO native_changes (detected_at, family, name, kind) VALUES ('x', 'ip', 'n', 'bogus')`); err == nil {
		t.Error("kind CHECK not enforced")
	}
}
