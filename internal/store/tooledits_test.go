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
	sup, err := s.ActivateToolEdits(ctx, v, nil)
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

func TestToolEditsDropPending(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	v1 := toolEditVersion(t, s)
	_ = s.InsertToolEdits(ctx, v1, []NewToolEdit{dockerEdit("DOCKER")})
	_, _ = s.ActivateToolEdits(ctx, v1, nil)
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

// ActivateToolEdits applies the reductions the caller worked out to older watching or
// overwritten edits, in the same transaction as it activates the version's own edits.
func TestToolEditsActivateReduces(t *testing.T) {
	s, clk := openTest(t)
	ctx := context.Background()
	v1 := toolEditVersion(t, s)
	if err := s.InsertToolEdits(ctx, v1, []NewToolEdit{dockerEdit("DOCKER"), dockerEdit("DOCKER-USER"), dockerEdit("POSTROUTING"), dockerEdit("OUTPUT")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ActivateToolEdits(ctx, v1, nil); err != nil {
		t.Fatal(err)
	}
	old, _ := s.ListToolEdits(ctx)
	ev, err := s.InsertDriftEvent(ctx, "overwrite:nat/DOCKER-USER", "- x")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetToolEditStatus(ctx, old[1].ID, ToolEditOverwritten, ev.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.SetToolEditStatus(ctx, old[2].ID, ToolEditDismissed, 0); err != nil {
		t.Fatal(err)
	}
	clk.Advance(1)
	v2 := toolEditVersion(t, s)
	if err := s.InsertToolEdits(ctx, v2, []NewToolEdit{dockerEdit("DOCKER")}); err != nil {
		t.Fatal(err)
	}
	mine, _ := s.ListToolEdits(ctx, ToolEditPending)
	reduced := ToolEditReduction{ID: old[0].ID, After: []string{"-A DOCKER -j RETURN", "-A DOCKER -j LOG"},
		Added: []string{"-A DOCKER -j LOG"}, Removed: []string{"-A DOCKER -j ACCEPT"}}
	sup, err := s.ActivateToolEdits(ctx, v2, []ToolEditReduction{
		reduced,
		{ID: old[1].ID, Supersede: true},
		{ID: old[2].ID, Supersede: true},  // dismissed: final, left alone
		{ID: mine[0].ID, Supersede: true}, // not older than v2: left alone
		{ID: 9999, Supersede: true},       // gone: ignored
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sup) != 1 || sup[0].ID != old[1].ID || sup[0].Status != ToolEditSuperseded || sup[0].DriftEventID != ev.ID {
		t.Fatalf("superseded = %+v", sup)
	}
	g, err := s.GetToolEdit(ctx, old[0].ID)
	if err != nil || g.Status != ToolEditWatching || !reflect.DeepEqual(g.After, reduced.After) ||
		!reflect.DeepEqual(g.Added, reduced.Added) || !reflect.DeepEqual(g.Removed, reduced.Removed) ||
		!reflect.DeepEqual(g.Before, old[0].Before) || !g.UpdatedAt.After(old[0].UpdatedAt) {
		t.Fatalf("reduced edit = %+v, %v", g, err)
	}
	for id, want := range map[int64]ToolEditStatus{old[1].ID: ToolEditSuperseded, old[2].ID: ToolEditDismissed,
		old[3].ID: ToolEditWatching, mine[0].ID: ToolEditWatching} {
		if g, err := s.GetToolEdit(ctx, id); err != nil || g.Status != want {
			t.Errorf("edit %d = %+v, %v; want %s", id, g, err, want)
		}
	}
	// A reduction of an edit that is no longer watched changes nothing.
	v3 := toolEditVersion(t, s)
	if _, err := s.ActivateToolEdits(ctx, v3, []ToolEditReduction{{ID: old[2].ID, Added: []string{"x"}}}); err != nil {
		t.Fatal(err)
	}
	if g, _ := s.GetToolEdit(ctx, old[2].ID); !reflect.DeepEqual(g.Added, old[2].Added) {
		t.Fatalf("dismissed edit changed: %+v", g)
	}
}
