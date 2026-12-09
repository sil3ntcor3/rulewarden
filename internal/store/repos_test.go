package store

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

func emptyChangeSet() rules.ChangeSet {
	return rules.ChangeSet{Family: rules.FamilyIPv4}
}

func sampleChangeSet() rules.ChangeSet {
	return rules.ChangeSet{
		Family: rules.FamilyIPv4,
		Changes: []rules.ChainChange{{
			Table: "filter", Chain: "RW-INPUT", Op: rules.OpReplace, BaseHash: "abc",
			Desired: &rules.Chain{Name: "RW-INPUT", Rules: []*rules.Rule{{
				Source:   &rules.Value{Value: "192.0.2.0/24"},
				Protocol: &rules.Value{Value: "tcp"},
				Target:   &rules.Target{Name: "ACCEPT"},
				Modelled: true,
			}}},
		}},
		OwnerAcks: []string{"docker"},
	}
}

func TestDrafts(t *testing.T) {
	s, clk := openTest(t)
	ctx := context.Background()
	alice := mustUser(t, s, "alice", RoleAdmin)

	if _, err := s.GetDraft(ctx, alice.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetDraft before save = %v", err)
	}
	d, err := s.SaveDraft(ctx, alice.ID, 0, sampleChangeSet())
	if err != nil {
		t.Fatal(err)
	}
	if d.BaseVersionID != 0 || len(d.ChangeSet.Changes) != 1 || d.ChangeSet.Changes[0].Desired.Rules[0].Source.Value != "192.0.2.0/24" {
		t.Fatalf("draft = %+v", d)
	}
	v, _ := s.InsertVersion(ctx, NewVersion{Kind: KindBootstrap, Status: StatusConfirmed})
	clk.Advance(time.Second)
	d2, err := s.SaveDraft(ctx, alice.ID, v.ID, emptyChangeSet())
	if err != nil {
		t.Fatal(err)
	}
	if d2.ID != d.ID || d2.BaseVersionID != v.ID || len(d2.ChangeSet.Changes) != 0 || !d2.UpdatedAt.Equal(clk.Now()) {
		t.Fatalf("upserted draft = %+v", d2)
	}
	if _, err := s.SaveDraft(ctx, alice.ID, 999, emptyChangeSet()); err == nil {
		t.Error("draft based on a missing version accepted (foreign key)")
	}
	if err := s.DeleteDraft(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDraft(ctx, alice.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("draft not deleted: %v", err)
	}
}

func TestVersions(t *testing.T) {
	s, clk := openTest(t)
	ctx := context.Background()
	alice := mustUser(t, s, "alice", RoleAdmin)
	bob := mustUser(t, s, "bob", RoleOperator)

	if _, err := s.InsertVersion(ctx, NewVersion{Kind: "weird", Status: StatusPending}); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad kind = %v", err)
	}
	if _, err := s.InsertVersion(ctx, NewVersion{Kind: KindApply, Status: "weird"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad status = %v", err)
	}
	if _, err := s.LatestVersion(ctx); !errors.Is(err, ErrNotFound) {
		t.Errorf("LatestVersion on empty = %v", err)
	}

	boot, err := s.InsertVersion(ctx, NewVersion{Kind: KindBootstrap, Status: StatusConfirmed, SnapshotText: "*filter\nCOMMIT\n"})
	if err != nil {
		t.Fatal(err)
	}
	if boot.AuthorID != 0 || boot.AuthorName != "" || boot.OwnersTouched == nil {
		t.Fatalf("bootstrap = %+v", boot)
	}
	var ids []int64
	specs := []struct {
		kind    VersionKind
		status  VersionStatus
		author  User
		comment string
	}{
		{KindApply, StatusConfirmed, alice, "allow ssh from 192.0.2.0/24"},
		{KindApply, StatusRolledBack, bob, "open web"},
		{KindRevert, StatusConfirmed, alice, "revert 50%_off"},
		{KindApply, StatusPending, bob, "nat for 198.51.100.0/24"},
	}
	parent := boot.ID
	for _, sp := range specs {
		clk.Advance(time.Minute)
		v, err := s.InsertVersion(ctx, NewVersion{ParentID: parent, Kind: sp.kind, Status: sp.status,
			ChangeSet: sampleChangeSet(), DiffText: "+rule", OwnersTouched: []string{"rulewarden"},
			Comment: sp.comment, AuthorID: sp.author.ID})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, v.ID)
		parent = v.ID
	}
	got, err := s.GetVersion(ctx, ids[0])
	if err != nil || got.ParentID != boot.ID || got.AuthorName != "alice" || got.DiffText != "+rule" ||
		len(got.ChangeSet.Changes) != 1 || got.OwnersTouched[0] != "rulewarden" {
		t.Fatalf("GetVersion = %+v, %v", got, err)
	}
	if _, err := s.GetVersion(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetVersion(999) = %v", err)
	}
	if _, err := s.InsertVersion(ctx, NewVersion{ParentID: 999, Kind: KindApply, Status: StatusPending}); err == nil {
		t.Error("missing parent accepted (foreign key)")
	}

	start := boot.CreatedAt
	tests := []struct {
		name      string
		f         VersionFilter
		wantIDs   []int64
		wantTotal int
	}{
		{"all", VersionFilter{}, []int64{ids[3], ids[2], ids[1], ids[0], boot.ID}, 5},
		{"kinds", VersionFilter{Kinds: []VersionKind{KindRevert, KindBootstrap}}, []int64{ids[2], boot.ID}, 2},
		{"statuses", VersionFilter{Statuses: []VersionStatus{StatusPending, StatusRolledBack}}, []int64{ids[3], ids[1]}, 2},
		{"author", VersionFilter{AuthorID: bob.ID}, []int64{ids[3], ids[1]}, 2},
		{"since", VersionFilter{Since: start.Add(2 * time.Minute)}, []int64{ids[3], ids[2], ids[1]}, 3},
		{"until", VersionFilter{Until: start.Add(2 * time.Minute)}, []int64{ids[0], boot.ID}, 2},
		{"text with wildcard chars", VersionFilter{Text: "50%_"}, []int64{ids[2]}, 1},
		{"text no match", VersionFilter{Text: "50%x"}, nil, 0},
		{"paged", VersionFilter{Limit: 2, Offset: 1}, []int64{ids[2], ids[1]}, 5},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			page, err := s.ListVersions(ctx, tc.f)
			if err != nil {
				t.Fatal(err)
			}
			if page.Total != tc.wantTotal || len(page.Items) != len(tc.wantIDs) {
				t.Fatalf("total=%d items=%d, want %d/%d", page.Total, len(page.Items), tc.wantTotal, len(tc.wantIDs))
			}
			for i, it := range page.Items {
				if it.ID != tc.wantIDs[i] {
					t.Fatalf("item %d id = %d, want %d", i, it.ID, tc.wantIDs[i])
				}
			}
		})
	}

	latest, err := s.LatestVersion(ctx, StatusConfirmed)
	if err != nil || latest.ID != ids[2] {
		t.Fatalf("LatestVersion(confirmed) = %d, %v", latest.ID, err)
	}
	if err := s.SetVersionStatus(ctx, ids[3], StatusConfirmed); err != nil {
		t.Fatal(err)
	}
	if err := s.SetVersionStatus(ctx, ids[3], "nope"); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad status = %v", err)
	}
	if err := s.SetVersionStatus(ctx, 999, StatusFailed); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing version = %v", err)
	}
	if err := s.SetVersionSnapshot(ctx, ids[3], "*nat\nCOMMIT\n"); err != nil {
		t.Fatal(err)
	}
	latest, _ = s.LatestVersion(ctx)
	if latest.ID != ids[3] || latest.Status != StatusConfirmed || latest.SnapshotText != "*nat\nCOMMIT\n" {
		t.Fatalf("latest = %+v", latest)
	}
}

func TestApplies(t *testing.T) {
	s, clk := openTest(t)
	ctx := context.Background()
	alice := mustUser(t, s, "alice", RoleAdmin)
	v, _ := s.InsertVersion(ctx, NewVersion{Kind: KindApply, Status: StatusPending, AuthorID: alice.ID})
	v2, _ := s.InsertVersion(ctx, NewVersion{Kind: KindApply, Status: StatusPending, AuthorID: alice.ID})
	v3, _ := s.InsertVersion(ctx, NewVersion{Kind: KindApply, Status: StatusPending, AuthorID: alice.ID})
	now := clk.Now()

	if _, err := s.PendingApply(ctx); !errors.Is(err, ErrNotFound) {
		t.Errorf("PendingApply on empty = %v", err)
	}
	if err := s.InsertApply(ctx, Apply{VersionID: v.ID}); !errors.Is(err, ErrInvalid) {
		t.Errorf("incomplete apply = %v", err)
	}
	a := Apply{ApplyID: "ap-1", VersionID: v.ID, RequestedBy: alice.ID, RollbackSeconds: 60, Deadline: now.Add(time.Minute)}
	if err := s.InsertApply(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertApply(ctx, a); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate apply = %v", err)
	}
	if err := s.InsertApply(ctx, Apply{ApplyID: "ap-x", VersionID: v.ID, RollbackSeconds: 5, Deadline: now}); err == nil {
		t.Error("rollback_seconds below 15 accepted")
	}
	if got, err := s.ApplyForVersion(ctx, v.ID); err != nil || got.ApplyID != "ap-1" {
		t.Errorf("ApplyForVersion = %+v, %v", got, err)
	}
	if _, err := s.ApplyForVersion(ctx, v3.ID+100); !errors.Is(err, ErrNotFound) {
		t.Errorf("ApplyForVersion(missing) = %v", err)
	}
	p, err := s.PendingApply(ctx)
	if err != nil || p.ApplyID != "ap-1" || p.Outcome != OutcomePending || !p.RequestedAt.Equal(now) || p.RequestedBy != alice.ID {
		t.Fatalf("PendingApply = %+v, %v", p, err)
	}

	clk.Advance(30 * time.Second)
	if err := s.FinishApply(ctx, ApplyResult{ApplyID: "ap-1", Outcome: OutcomePending}); !errors.Is(err, ErrInvalid) {
		t.Errorf("finish to pending = %v", err)
	}
	if err := s.FinishApply(ctx, ApplyResult{ApplyID: "nope", Outcome: OutcomeConfirmed}); !errors.Is(err, ErrNotFound) {
		t.Errorf("finish missing = %v", err)
	}
	if err := s.FinishApply(ctx, ApplyResult{ApplyID: "ap-1", Outcome: OutcomeConfirmed, By: alice.ID}); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishApply(ctx, ApplyResult{ApplyID: "ap-1", Outcome: OutcomeRolledBack}); !errors.Is(err, ErrConflict) {
		t.Errorf("second finish = %v", err)
	}
	got, _ := s.GetApply(ctx, "ap-1")
	if got.Outcome != OutcomeConfirmed || got.ConfirmedBy != alice.ID || !got.ConfirmedAt.Equal(clk.Now()) || !got.RolledBackAt.IsZero() {
		t.Fatalf("confirmed apply = %+v", got)
	}
	if ver, _ := s.GetVersion(ctx, v.ID); ver.Status != StatusConfirmed {
		t.Errorf("version status = %s, want confirmed", ver.Status)
	}

	outcomes := []struct {
		id      string
		version int64
		outcome ApplyOutcome
		status  VersionStatus
	}{
		{"ap-2", v2.ID, OutcomeRolledBack, StatusRolledBack},
		{"ap-3", v3.ID, OutcomeFailed, StatusFailed},
	}
	for _, o := range outcomes {
		if err := s.InsertApply(ctx, Apply{ApplyID: o.id, VersionID: o.version, RollbackSeconds: 30, Deadline: clk.Now().Add(30 * time.Second)}); err != nil {
			t.Fatal(err)
		}
		if err := s.FinishApply(ctx, ApplyResult{ApplyID: o.id, Outcome: o.outcome, Reason: "timer"}); err != nil {
			t.Fatal(err)
		}
		got, _ := s.GetApply(ctx, o.id)
		if got.Outcome != o.outcome || got.Reason != "timer" {
			t.Errorf("%s = %+v", o.id, got)
		}
		if o.outcome == OutcomeRolledBack && got.RolledBackAt.IsZero() {
			t.Errorf("%s: rolled_back_at not set", o.id)
		}
		if ver, _ := s.GetVersion(ctx, o.version); ver.Status != o.status {
			t.Errorf("%s: version status = %s, want %s", o.id, ver.Status, o.status)
		}
	}
	if _, err := s.GetApply(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetApply(nope) = %v", err)
	}
}

func TestSettings(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	alice := mustUser(t, s, "alice", RoleAdmin)

	type applyCfg struct {
		RollbackSeconds int      `json:"rollback_seconds"`
		SSHPorts        []string `json:"ssh_ports"`
	}
	var cfg applyCfg
	if err := s.GetSetting(ctx, "apply", &cfg); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetSetting before set = %v", err)
	}
	if err := s.SetSetting(ctx, "apply", applyCfg{60, []string{"22"}}, alice.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting(ctx, "apply", applyCfg{90, []string{"22", "2222"}}, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.GetSetting(ctx, "apply", &cfg); err != nil || cfg.RollbackSeconds != 90 || len(cfg.SSHPorts) != 2 {
		t.Fatalf("GetSetting = %+v, %v", cfg, err)
	}
	if err := s.SetSetting(ctx, "", 1, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty key = %v", err)
	}
	if err := s.SetSetting(ctx, "bad", make(chan int), 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("unencodable = %v", err)
	}
	if err := s.SetSetting(ctx, "drift.interval", 30, 0); err != nil {
		t.Fatal(err)
	}
	var wrong string
	if err := s.GetSetting(ctx, "drift.interval", &wrong); err == nil {
		t.Error("decoding a number into a string succeeded")
	}
	all, err := s.ListSettings(ctx)
	if err != nil || len(all) != 2 || string(all["drift.interval"]) != "30" {
		t.Fatalf("ListSettings = %v, %v", all, err)
	}
	if err := s.DeleteSetting(ctx, "apply"); err != nil {
		t.Fatal(err)
	}
	if err := s.GetSetting(ctx, "apply", &cfg); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted setting = %v", err)
	}
}

func TestTemplates(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	alice := mustUser(t, s, "alice", RoleAdmin)

	if err := s.UpsertBuiltinTemplate(ctx, Template{Name: "Allow SSH", Rules: json.RawMessage(`[{"dport":"22"}]`)}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertBuiltinTemplate(ctx, Template{Name: "Allow SSH", Description: "v2"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertBuiltinTemplate(ctx, Template{Name: " "}); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty builtin name = %v", err)
	}
	tpl, err := s.CreateTemplate(ctx, Template{Name: "Web", Builtin: true, ParamsSchema: json.RawMessage(`{"port":"int"}`), CreatedBy: alice.ID})
	if err != nil {
		t.Fatal(err)
	}
	if tpl.Builtin || tpl.CreatedBy != alice.ID || string(tpl.Rules) != "[]" {
		t.Fatalf("created template = %+v", tpl)
	}
	invalid := []struct {
		name string
		tpl  Template
		want error
	}{
		{"duplicate", Template{Name: "Web"}, ErrNameTaken},
		{"empty", Template{Name: ""}, ErrInvalid},
		{"bad json", Template{Name: "X", Rules: json.RawMessage(`[`)}, ErrInvalid},
	}
	for _, tc := range invalid {
		if _, err := s.CreateTemplate(ctx, tc.tpl); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	list, err := s.ListTemplates(ctx)
	if err != nil || len(list) != 2 || !list[0].Builtin || list[0].Description != "v2" || list[1].Name != "Web" {
		t.Fatalf("ListTemplates = %+v, %v", list, err)
	}
	builtinID := list[0].ID

	tpl.Name, tpl.Description = "Web server", "ports 80/443"
	if err := s.UpdateTemplate(ctx, tpl); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetTemplate(ctx, tpl.ID)
	if got.Name != "Web server" || got.Description != "ports 80/443" {
		t.Fatalf("updated = %+v", got)
	}
	updErrs := []struct {
		name string
		tpl  Template
		want error
	}{
		{"builtin", Template{ID: builtinID, Name: "Hacked"}, ErrBuiltinTemplate},
		{"missing", Template{ID: 999, Name: "X"}, ErrNotFound},
		{"rename onto builtin", Template{ID: tpl.ID, Name: "Allow SSH"}, ErrNameTaken},
		{"invalid", Template{ID: tpl.ID}, ErrInvalid},
	}
	for _, tc := range updErrs {
		if err := s.UpdateTemplate(ctx, tc.tpl); !errors.Is(err, tc.want) {
			t.Errorf("update %s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if err := s.DeleteTemplate(ctx, builtinID); !errors.Is(err, ErrBuiltinTemplate) {
		t.Errorf("delete builtin = %v", err)
	}
	if err := s.DeleteTemplate(ctx, tpl.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetTemplate(ctx, tpl.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted template = %v", err)
	}
	if err := s.DeleteTemplate(ctx, tpl.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete twice = %v", err)
	}
}

func TestDriftEvents(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	alice := mustUser(t, s, "alice", RoleAdmin)
	v, _ := s.InsertVersion(ctx, NewVersion{Kind: KindDriftAdopt, Status: StatusConfirmed, AuthorID: alice.ID})

	if _, err := s.InsertDriftEvent(ctx, "", "x"); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty scope = %v", err)
	}
	d1, err := s.InsertDriftEvent(ctx, "filter/INPUT", "+-A INPUT -s 203.0.113.5/32 -j DROP")
	if err != nil || d1.Resolution != DriftOpen {
		t.Fatalf("insert = %+v, %v", d1, err)
	}
	d2, _ := s.InsertDriftEvent(ctx, "hook", "moved")

	if err := s.ResolveDriftEvent(ctx, d1.ID, DriftOpen, alice.ID, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("resolve to open = %v", err)
	}
	if err := s.ResolveDriftEvent(ctx, 999, DriftIgnored, alice.ID, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("resolve missing = %v", err)
	}
	if err := s.ResolveDriftEvent(ctx, d1.ID, DriftAdopted, alice.ID, v.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.ResolveDriftEvent(ctx, d1.ID, DriftDiscarded, alice.ID, 0); !errors.Is(err, ErrConflict) {
		t.Errorf("resolve twice = %v", err)
	}
	if err := s.ResolveDriftEvent(ctx, d2.ID, DriftRepaired, 0, 0); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetDriftEvent(ctx, d1.ID)
	if got.Resolution != DriftAdopted || got.ResolvedBy != alice.ID || got.VersionID != v.ID || got.ResolvedAt.IsZero() {
		t.Fatalf("resolved = %+v", got)
	}
	d3, _ := s.InsertDriftEvent(ctx, "nat/POSTROUTING", "")
	open, err := s.ListDriftEvents(ctx, DriftFilter{OpenOnly: true})
	if err != nil || len(open) != 1 || open[0].ID != d3.ID {
		t.Fatalf("open = %+v, %v", open, err)
	}
	all, _ := s.ListDriftEvents(ctx, DriftFilter{})
	if len(all) != 3 || all[0].ID != d3.ID {
		t.Fatalf("all = %+v", all)
	}
	if _, err := s.GetDriftEvent(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetDriftEvent(999) = %v", err)
	}

	// The diff of an open event can be updated; a resolved one can't.
	if err := s.UpdateDriftDiff(ctx, d3.ID, "+ grown"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetDriftEvent(ctx, d3.ID); got.DiffText != "+ grown" {
		t.Errorf("diff = %q", got.DiffText)
	}
	if err := s.ResolveDriftEvent(ctx, d3.ID, DriftCleared, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateDriftDiff(ctx, d3.ID, "x"); !errors.Is(err, ErrConflict) {
		t.Errorf("update resolved = %v", err)
	}
	if err := s.UpdateDriftDiff(ctx, 999, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("update missing = %v", err)
	}
}

func matcher(token []byte) TokenMatcher {
	return func(h []byte) bool { return subtle.ConstantTimeCompare(h, token) == 1 }
}

func TestSetupTokens(t *testing.T) {
	s, clk := openTest(t)
	ctx := context.Background()
	exp := clk.Now().Add(time.Hour)

	if err := s.ReplaceSetupToken(ctx, nil, exp); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty hash = %v", err)
	}
	if err := s.ReplaceSetupToken(ctx, []byte("old"), exp); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceSetupToken(ctx, []byte("new"), exp); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		token string
		want  bool
	}{{"old", false}, {"new", true}, {"other", false}}
	for _, tc := range tests {
		ok, err := s.MatchSetupToken(ctx, matcher([]byte(tc.token)))
		if err != nil || ok != tc.want {
			t.Errorf("MatchSetupToken(%s) = %v, %v; want %v", tc.token, ok, err, tc.want)
		}
	}

	admin := NewUser{Username: "alice", PasswordHash: "h", Role: RoleAdmin}
	if _, err := s.CompleteSetup(ctx, matcher([]byte("old")), admin); !errors.Is(err, ErrSetupUnavailable) {
		t.Errorf("setup with invalidated token = %v", err)
	}
	if _, err := s.CompleteSetup(ctx, matcher([]byte("new")), NewUser{Username: "alice"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("setup with invalid user = %v", err)
	}
	clk.Advance(2 * time.Hour)
	if _, err := s.CompleteSetup(ctx, matcher([]byte("new")), admin); !errors.Is(err, ErrSetupUnavailable) {
		t.Errorf("setup with expired token = %v", err)
	}
	if err := s.ReplaceSetupToken(ctx, []byte("fresh"), clk.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	u, err := s.CompleteSetup(ctx, matcher([]byte("fresh")), admin)
	if err != nil || u.Username != "alice" || u.Role != RoleAdmin {
		t.Fatalf("CompleteSetup = %+v, %v", u, err)
	}
	if _, err := s.CompleteSetup(ctx, matcher([]byte("fresh")), NewUser{Username: "bob", PasswordHash: "h", Role: RoleAdmin}); !errors.Is(err, ErrSetupUnavailable) {
		t.Errorf("second setup = %v", err)
	}
	if ok, _ := s.MatchSetupToken(ctx, matcher([]byte("fresh"))); ok {
		t.Error("used token still matches")
	}
	if err := s.ReplaceSetupToken(ctx, []byte("late"), clk.Now().Add(time.Hour)); !errors.Is(err, ErrSetupUnavailable) {
		t.Errorf("new token after setup = %v", err)
	}
	if err := s.DeleteSetupTokens(ctx); err != nil {
		t.Fatal(err)
	}
}

func appendRow(t *testing.T, s *Store, typ, target string, actor int64) AuditRow {
	t.Helper()
	name := map[int64]string{1: "alice", 2: "bob"}[actor]
	if typ == "user.created" {
		name = "alice-renamed" // actor 1 changes name on its newest event
	}
	row, err := s.AppendAudit(context.Background(), func(h AuditHead) (AuditRow, error) {
		if h.ID == 0 {
			h.Hash = make([]byte, 32)
		}
		return AuditRow{ID: h.ID + 1, TS: s.Now(), ActorID: actor, ActorName: name, ActorIP: "192.0.2.7",
			Type: typ, Target: target, Details: json.RawMessage(`{"k":"v"}`),
			PrevHash: append([]byte(nil), h.Hash...), Hash: []byte(typ + target)}, nil
	})
	if err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	return row
}

func TestAuditRows(t *testing.T) {
	s, clk := openTest(t)
	ctx := context.Background()

	head, err := s.GetAuditHead(ctx)
	if err != nil || head.ID != 0 || head.Hash != nil {
		t.Fatalf("empty head = %+v, %v", head, err)
	}
	if _, err := s.AppendAudit(ctx, func(h AuditHead) (AuditRow, error) {
		return AuditRow{ID: 7, TS: s.Now(), Type: "x", PrevHash: []byte{}, Hash: []byte("x")}, nil
	}); !errors.Is(err, ErrInvalid) {
		t.Errorf("non-sequential id = %v", err)
	}
	boom := errors.New("boom")
	if _, err := s.AppendAudit(ctx, func(AuditHead) (AuditRow, error) { return AuditRow{}, boom }); !errors.Is(err, boom) {
		t.Errorf("builder error = %v", err)
	}

	appendRow(t, s, "auth.login", "alice", 1)
	clk.Advance(time.Minute)
	appendRow(t, s, "auth.login_failed", "bob", 0)
	clk.Advance(time.Minute)
	appendRow(t, s, "user.created", "bob_50%", 1)
	clk.Advance(time.Minute)
	last := appendRow(t, s, "apply.applied", "v3", 2)

	head, _ = s.GetAuditHead(ctx)
	if head.ID != 4 || string(head.Hash) != "apply.appliedv3" {
		t.Fatalf("head = %+v", head)
	}
	if _, err := s.AppendAudit(ctx, func(h AuditHead) (AuditRow, error) {
		return AuditRow{ID: h.ID + 1, TS: s.Now(), Type: "x", PrevHash: h.Hash}, nil
	}); !errors.Is(err, ErrInvalid) {
		t.Errorf("missing hash = %v", err)
	}
	if string(last.PrevHash) != "user.createdbob_50%" {
		t.Fatalf("prev hash = %q", last.PrevHash)
	}

	t0 := newFakeClock().Now()
	tests := []struct {
		name      string
		f         AuditFilter
		wantIDs   []int64
		wantTotal int
	}{
		{"all", AuditFilter{}, []int64{1, 2, 3, 4}, 4},
		{"newest", AuditFilter{Newest: true, Limit: 2}, []int64{4, 3}, 4},
		{"actor", AuditFilter{ActorID: 1}, []int64{1, 3}, 2},
		{"system only", AuditFilter{SystemOnly: true}, []int64{2}, 1},
		{"actor wins over system only", AuditFilter{ActorID: 1, SystemOnly: true}, []int64{1, 3}, 2},
		{"types exact", AuditFilter{Types: []string{"user.created", "apply.applied"}}, []int64{3, 4}, 2},
		{"types prefix", AuditFilter{Types: []string{"auth.*"}}, []int64{1, 2}, 2},
		{"since/until", AuditFilter{Since: t0.Add(time.Minute), Until: t0.Add(3 * time.Minute)}, []int64{2, 3}, 2},
		{"text wildcard literal", AuditFilter{Text: "50%"}, []int64{3}, 1},
		{"text in details", AuditFilter{Text: `"k"`}, []int64{1, 2, 3, 4}, 4},
		{"text ip", AuditFilter{Text: "192.0.2.7"}, []int64{1, 2, 3, 4}, 4},
		{"after id", AuditFilter{AfterID: 2}, []int64{3, 4}, 2},
		{"offset", AuditFilter{Limit: 1, Offset: 1}, []int64{2}, 4},
		{"combined", AuditFilter{Types: []string{"auth.*"}, Text: "bob"}, []int64{2}, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rows, total, err := s.ListAudit(ctx, tc.f)
			if err != nil {
				t.Fatal(err)
			}
			if total != tc.wantTotal || len(rows) != len(tc.wantIDs) {
				t.Fatalf("total=%d rows=%d, want %d/%d", total, len(rows), tc.wantTotal, len(tc.wantIDs))
			}
			for i, r := range rows {
				if r.ID != tc.wantIDs[i] {
					t.Fatalf("row %d id = %d, want %d", i, r.ID, tc.wantIDs[i])
				}
			}
		})
	}

	actors, err := s.ListAuditActors(ctx)
	if err != nil || len(actors) != 2 || actors[0].ID != 1 || actors[0].Name != "alice-renamed" || actors[1].ID != 2 || actors[1].Name != "bob" {
		t.Fatalf("ListAuditActors = %+v, %v", actors, err)
	}
	var seen []int64
	err = s.EachAudit(ctx, AuditFilter{Newest: true, Offset: 1}, func(r AuditRow) error {
		seen = append(seen, r.ID)
		return nil
	})
	if err != nil || len(seen) != 3 || seen[0] != 3 {
		t.Fatalf("EachAudit = %v, %v", seen, err)
	}
	seen = nil
	_ = s.EachAudit(ctx, AuditFilter{Limit: 2}, func(r AuditRow) error { seen = append(seen, r.ID); return nil })
	if len(seen) != 2 || seen[0] != 1 {
		t.Fatalf("EachAudit limit = %v", seen)
	}
	stop := errors.New("stop")
	if err := s.EachAudit(ctx, AuditFilter{}, func(AuditRow) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("EachAudit stop = %v", err)
	}
	rows, _, _ := s.ListAudit(ctx, AuditFilter{AfterID: 3})
	if r := rows[0]; r.ActorID != 2 || r.ActorIP != "192.0.2.7" || string(r.Details) != `{"k":"v"}` || !r.TS.Equal(t0.Add(3*time.Minute)) {
		t.Fatalf("row 4 = %+v", r)
	}
}

func TestBuiltinSeeding(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	user, err := s.CreateTemplate(ctx, Template{Name: "Web server", Description: "mine"})
	if err != nil {
		t.Fatal(err)
	}
	// A built-in never takes over a user template of the same name.
	if err := s.UpsertBuiltinTemplate(ctx, Template{Name: "Web server", Description: "shipped"}); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("upsert over user template = %v, want ErrNameTaken", err)
	}
	got, _ := s.GetTemplate(ctx, user.ID)
	if got.Builtin || got.Description != "mine" {
		t.Fatalf("user template changed: %+v", got)
	}
	for _, n := range []string{"A", "B"} {
		if err := s.UpsertBuiltinTemplate(ctx, Template{Name: n}); err != nil {
			t.Fatal(err)
		}
	}
	// Refreshing an existing built-in still works.
	if err := s.UpsertBuiltinTemplate(ctx, Template{Name: "A", Description: "v2"}); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneBuiltinTemplates(ctx, []string{"A"}); err != nil {
		t.Fatal(err)
	}
	list, _ := s.ListTemplates(ctx)
	var names []string
	for _, tpl := range list {
		names = append(names, tpl.Name+":"+tpl.Description)
	}
	if strings.Join(names, ",") != "A:v2,Web server:mine" {
		t.Fatalf("templates after prune = %v", names)
	}
}
