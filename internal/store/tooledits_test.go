package store

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func toolEditVersion(t *testing.T, s *Store) int64 {
	t.Helper()
	v, err := s.InsertVersion(context.Background(), NewVersion{Kind: KindApply, Status: StatusPending})
	if err != nil {
		t.Fatalf("insert version: %v", err)
	}
	return v.ID
}

func dockerEdit(chain string) NewToolEdit {
	return NewToolEdit{
		Owner: "docker", Table: "nat", Chain: chain,
		Before: []string{"-A " + chain + " -j RETURN"},
		After:  []string{"-A " + chain + " -s 192.0.2.0/24 -j ACCEPT", "-A " + chain + " -j RETURN"},
		Added:  []string{"-A " + chain + " -s 192.0.2.0/24 -j ACCEPT"},
	}
}

func TestToolEditsActivate(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	v := toolEditVersion(t, s)
	if err := s.InsertToolEdits(ctx, v, []NewToolEdit{dockerEdit("DOCKER")}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListToolEdits(ctx, ToolEditPending)
	if err != nil || len(got) != 1 || got[0].VersionID != v {
		t.Fatalf("pending = %+v, %v", got, err)
	}
	sup, err := s.ActivateToolEdits(ctx, v)
	if err != nil || len(sup) != 0 {
		t.Fatalf("activate = %+v, %v", sup, err)
	}
	if p, _ := s.ListToolEdits(ctx, ToolEditPending); len(p) != 0 {
		t.Errorf("still pending: %+v", p)
	}
	w, _ := s.ListToolEdits(ctx, ToolEditWatching)
	if len(w) != 1 || w[0].Status != ToolEditWatching {
		t.Fatalf("watching = %+v", w)
	}
	g, err := s.GetToolEdit(ctx, w[0].ID)
	if err != nil || g.Chain != "DOCKER" || g.CreatedAt.IsZero() {
		t.Fatalf("get = %+v, %v", g, err)
	}
	if _, err := s.GetToolEdit(ctx, 9999); !errors.Is(err, ErrNotFound) {
		t.Errorf("get missing = %v", err)
	}
}

func TestToolEditsSupersede(t *testing.T) {
	s, clk := openTest(t)
	ctx := context.Background()
	v1 := toolEditVersion(t, s)
	if err := s.InsertToolEdits(ctx, v1, []NewToolEdit{dockerEdit("DOCKER"), dockerEdit("DOCKER-USER")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ActivateToolEdits(ctx, v1); err != nil {
		t.Fatal(err)
	}
	clk.Advance(1)
	v2 := toolEditVersion(t, s)
	if err := s.InsertToolEdits(ctx, v2, []NewToolEdit{dockerEdit("DOCKER")}); err != nil {
		t.Fatal(err)
	}
	sup, err := s.ActivateToolEdits(ctx, v2)
	if err != nil {
		t.Fatal(err)
	}
	if len(sup) != 1 || sup[0].VersionID != v1 || sup[0].Chain != "DOCKER" || sup[0].Status != ToolEditSuperseded {
		t.Fatalf("superseded = %+v", sup)
	}
	w, _ := s.ListToolEdits(ctx, ToolEditWatching)
	if len(w) != 2 {
		t.Fatalf("watching = %+v, want v1 DOCKER-USER and v2 DOCKER", w)
	}
	for _, e := range w {
		if e.Chain == "DOCKER-USER" && e.VersionID != v1 {
			t.Errorf("DOCKER-USER row touched: %+v", e)
		}
	}
}

func TestToolEditsSupersedeOverwritten(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	v1 := toolEditVersion(t, s)
	_ = s.InsertToolEdits(ctx, v1, []NewToolEdit{dockerEdit("DOCKER")})
	_, _ = s.ActivateToolEdits(ctx, v1)
	w, _ := s.ListToolEdits(ctx, ToolEditWatching)
	ev, err := s.InsertDriftEvent(ctx, "overwrite:docker/nat/DOCKER", "x")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetToolEditStatus(ctx, w[0].ID, ToolEditOverwritten, ev.ID); err != nil {
		t.Fatal(err)
	}
	v2 := toolEditVersion(t, s)
	_ = s.InsertToolEdits(ctx, v2, []NewToolEdit{dockerEdit("DOCKER")})
	sup, err := s.ActivateToolEdits(ctx, v2)
	if err != nil || len(sup) != 1 || sup[0].DriftEventID != ev.ID {
		t.Fatalf("superseded = %+v, %v", sup, err)
	}
}

func TestToolEditsDropPending(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	v1 := toolEditVersion(t, s)
	_ = s.InsertToolEdits(ctx, v1, []NewToolEdit{dockerEdit("DOCKER")})
	_, _ = s.ActivateToolEdits(ctx, v1)
	v2 := toolEditVersion(t, s)
	_ = s.InsertToolEdits(ctx, v2, []NewToolEdit{dockerEdit("DOCKER"), dockerEdit("DOCKER-USER")})
	if err := s.DropPendingToolEdits(ctx, v2); err != nil {
		t.Fatal(err)
	}
	all, _ := s.ListToolEdits(ctx)
	if len(all) != 1 || all[0].VersionID != v1 || all[0].Status != ToolEditWatching {
		t.Fatalf("remaining = %+v", all)
	}
}

func TestToolEditsRoundTripLines(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	v := toolEditVersion(t, s)
	in := NewToolEdit{Owner: "ufw", Table: "filter", Chain: "ufw-user-input",
		Before:  []string{"-A a", "-A b", "-A c"},
		After:   []string{"-A d", "-A e", "-A f"},
		Added:   []string{"-A g", "-A h", "-A i"},
		Removed: []string{"-A j", "-A k", "-A l"}}
	if err := s.InsertToolEdits(ctx, v, []NewToolEdit{in}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListToolEdits(ctx)
	if err != nil || len(got) != 1 {
		t.Fatalf("list = %+v, %v", got, err)
	}
	g := got[0]
	if !reflect.DeepEqual(g.Before, in.Before) || !reflect.DeepEqual(g.After, in.After) ||
		!reflect.DeepEqual(g.Added, in.Added) || !reflect.DeepEqual(g.Removed, in.Removed) {
		t.Fatalf("lines changed: %+v", g)
	}
	// An empty side stays empty.
	v2 := toolEditVersion(t, s)
	_ = s.InsertToolEdits(ctx, v2, []NewToolEdit{{Owner: "docker", Table: "nat", Chain: "X", After: []string{"-A X"}, Added: []string{"-A X"}}})
	l, _ := s.ListToolEdits(ctx, ToolEditPending)
	if len(l) != 2 || len(l[1].Before) != 0 || len(l[1].Removed) != 0 {
		t.Fatalf("empty sides = %+v", l)
	}
}

func TestToolEditsInvalid(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	v := toolEditVersion(t, s)
	if err := s.InsertToolEdits(ctx, v, []NewToolEdit{{Owner: "", Table: "nat", Chain: "X"}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty owner = %v", err)
	}
	if err := s.SetToolEditStatus(ctx, 1, "weird", 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad status = %v", err)
	}
	if err := s.SetToolEditStatus(ctx, 4242, ToolEditDismissed, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing id = %v", err)
	}
}

func TestMigration0003FromExistingDB(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	// Put the database back at schema 2, with a version row.
	for _, q := range []string{`DROP TABLE tool_edits`, `DROP TABLE native_tables`, `DROP TABLE native_changes`, `DELETE FROM schema_migrations WHERE version >= 3`} {
		if _, err := s.w.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	v := toolEditVersion(t, s)
	if sv, _ := s.SchemaVersion(ctx); sv != 2 {
		t.Fatalf("schema = %d, want 2", sv)
	}
	if err := s.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if sv, _ := s.SchemaVersion(ctx); sv != 4 {
		t.Fatalf("schema = %d, want 4 (0003 and 0004 re-applied)", sv)
	}
	if got, err := s.GetVersion(ctx, v); err != nil || got.ID != v {
		t.Fatalf("version lost: %+v, %v", got, err)
	}
	if err := s.InsertToolEdits(ctx, v, []NewToolEdit{dockerEdit("DOCKER")}); err != nil {
		t.Fatal(err)
	}
}

func TestSupersedeToolEditsInChains(t *testing.T) {
	s, clk := openTest(t)
	ctx := context.Background()
	v1 := toolEditVersion(t, s)
	ufw := dockerEdit("DOCKER")
	ufw.Owner = "ufw" // a second owner's edit to the same chain
	if err := s.InsertToolEdits(ctx, v1, []NewToolEdit{dockerEdit("DOCKER"), ufw, dockerEdit("DOCKER-USER"), dockerEdit("POSTROUTING")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ActivateToolEdits(ctx, v1); err != nil {
		t.Fatal(err)
	}
	all, _ := s.ListToolEdits(ctx)
	// DOCKER-USER was overwritten, POSTROUTING dismissed.
	if err := s.SetToolEditStatus(ctx, all[2].ID, ToolEditOverwritten, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.SetToolEditStatus(ctx, all[3].ID, ToolEditDismissed, 0); err != nil {
		t.Fatal(err)
	}
	clk.Advance(1)
	// v2 records its own (watching) edit to DOCKER, which the call must leave alone.
	v2 := toolEditVersion(t, s)
	if err := s.InsertToolEdits(ctx, v2, []NewToolEdit{dockerEdit("DOCKER")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ActivateToolEdits(ctx, v2); err != nil {
		t.Fatal(err)
	}
	sup, err := s.SupersedeToolEditsInChains(ctx, v2, [][2]string{{"nat", "DOCKER"}, {"nat", "DOCKER-USER"}, {"nat", "POSTROUTING"}, {"filter", "DOCKER"}})
	if err != nil {
		t.Fatal(err)
	}
	// ActivateToolEdits already superseded docker's DOCKER row; ufw's and DOCKER-USER remain.
	if len(sup) != 2 || sup[0].ID != all[1].ID || sup[1].ID != all[2].ID || sup[0].Status != ToolEditSuperseded || sup[1].DriftEventID != 0 {
		t.Fatalf("superseded = %+v", sup)
	}
	for id, want := range map[int64]ToolEditStatus{all[0].ID: ToolEditSuperseded, all[1].ID: ToolEditSuperseded,
		all[2].ID: ToolEditSuperseded, all[3].ID: ToolEditDismissed} {
		if g, err := s.GetToolEdit(ctx, id); err != nil || g.Status != want {
			t.Errorf("edit %d = %+v, %v; want %s", id, g, err, want)
		}
	}
	if w, _ := s.ListToolEdits(ctx, ToolEditWatching); len(w) != 1 || w[0].VersionID != v2 {
		t.Fatalf("watching = %+v, want v2's edit only", w)
	}
	// Only older edits are superseded: a newer version's edit to the chain stays.
	clk.Advance(1)
	v3 := toolEditVersion(t, s)
	if err := s.InsertToolEdits(ctx, v3, []NewToolEdit{dockerEdit("DOCKER-USER")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ActivateToolEdits(ctx, v3); err != nil {
		t.Fatal(err)
	}
	if sup, err := s.SupersedeToolEditsInChains(ctx, v2, [][2]string{{"nat", "DOCKER-USER"}}); err != nil || len(sup) != 0 {
		t.Fatalf("newer edit superseded: %+v, %v", sup, err)
	}
	if sup, err := s.SupersedeToolEditsInChains(ctx, v2, nil); err != nil || len(sup) != 0 {
		t.Fatalf("no chains: %+v, %v", sup, err)
	}
}

func TestToolEditDeletedRoundTrip(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	v := toolEditVersion(t, s)
	gone := NewToolEdit{Owner: "docker", Table: "filter", Chain: "DOCKER-ISOLATION-STAGE-2",
		Before: []string{"-j RETURN"}, Removed: []string{"-j RETURN"}, Deleted: true}
	emptied := gone
	emptied.Chain, emptied.Deleted = "DOCKER-ISOLATION-STAGE-1", false
	if err := s.InsertToolEdits(ctx, v, []NewToolEdit{gone, emptied}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListToolEdits(ctx)
	if err != nil || len(got) != 2 || !got[0].Deleted || got[1].Deleted || len(got[0].After) != 0 || len(got[1].After) != 0 {
		t.Fatalf("edits = %+v, %v", got, err)
	}
}
