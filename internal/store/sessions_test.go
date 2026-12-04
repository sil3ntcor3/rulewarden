package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSessions(t *testing.T) {
	s, clk := openTest(t)
	ctx := context.Background()
	alice := mustUser(t, s, "alice", RoleAdmin)
	bob := mustUser(t, s, "bob", RoleViewer)
	now := clk.Now()

	if err := s.CreateSession(ctx, Session{UserID: alice.ID, ExpiresAt: now}); !errors.Is(err, ErrInvalid) {
		t.Errorf("missing hash = %v", err)
	}
	se := Session{IDHash: []byte("a1"), UserID: alice.ID, IP: "192.0.2.10", UserAgent: "test", ExpiresAt: now.Add(12 * time.Hour), ReauthAt: now}
	if err := s.CreateSession(ctx, se); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, se); err == nil {
		t.Error("duplicate session hash accepted")
	}
	got, err := s.GetSession(ctx, []byte("a1"))
	if err != nil || got.UserID != alice.ID || got.IP != "192.0.2.10" || got.MFAPassed ||
		!got.CreatedAt.Equal(now) || !got.LastSeen.Equal(now) || !got.ReauthAt.Equal(now) {
		t.Fatalf("GetSession = %+v, %v", got, err)
	}

	clk.Advance(time.Minute)
	if err := s.TouchSession(ctx, []byte("a1"), clk.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.TouchSession(ctx, []byte("nope"), clk.Now()); !errors.Is(err, ErrNotFound) {
		t.Errorf("touch missing = %v", err)
	}
	clk.Advance(time.Minute)
	if err := s.RotateSession(ctx, []byte("a1"), []byte("a2"), true, clk.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.RotateSession(ctx, []byte("a1"), []byte("a3"), true, time.Time{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("rotate old id = %v", err)
	}
	if err := s.RotateSession(ctx, []byte("a2"), nil, true, time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("rotate to empty = %v", err)
	}
	if _, err := s.GetSession(ctx, []byte("a1")); !errors.Is(err, ErrNotFound) {
		t.Error("old id still valid after rotation")
	}
	got, _ = s.GetSession(ctx, []byte("a2"))
	if !got.MFAPassed || !got.CreatedAt.Equal(now) || !got.ExpiresAt.Equal(now.Add(12*time.Hour)) || !got.ReauthAt.Equal(clk.Now()) {
		t.Fatalf("rotated session = %+v", got)
	}
	reauth := got.ReauthAt
	if err := s.RotateSession(ctx, []byte("a2"), []byte("a4"), false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetSession(ctx, []byte("a4"))
	if got.MFAPassed || !got.ReauthAt.Equal(reauth) {
		t.Fatalf("zero reauth should keep previous: %+v", got)
	}
	clk.Advance(time.Minute)
	if err := s.SetSessionReauth(ctx, []byte("a4"), clk.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSessionReauth(ctx, []byte("x"), clk.Now()); !errors.Is(err, ErrNotFound) {
		t.Errorf("reauth missing = %v", err)
	}

	for _, h := range []string{"a5", "a6"} {
		if err := s.CreateSession(ctx, Session{IDHash: []byte(h), UserID: alice.ID, ExpiresAt: clk.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateSession(ctx, Session{IDHash: []byte("b1"), UserID: bob.ID, ExpiresAt: clk.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListUserSessions(ctx, alice.ID)
	if err != nil || len(list) != 3 {
		t.Fatalf("ListUserSessions = %d, %v", len(list), err)
	}
	n, err := s.DeleteOtherUserSessions(ctx, alice.ID, []byte("a4"))
	if err != nil || n != 2 {
		t.Fatalf("DeleteOtherUserSessions = %d, %v", n, err)
	}
	if err := s.DeleteSession(ctx, []byte("a4")); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSession(ctx, []byte("a4")); err != nil {
		t.Errorf("deleting a missing session: %v", err)
	}
	n, err = s.DeleteUserSessions(ctx, bob.ID)
	if err != nil || n != 1 {
		t.Fatalf("DeleteUserSessions = %d, %v", n, err)
	}
}

func TestDeleteExpiredSessions(t *testing.T) {
	s, clk := openTest(t)
	ctx := context.Background()
	alice := mustUser(t, s, "alice", RoleAdmin)
	now := clk.Now()
	sessions := []Session{
		{IDHash: []byte("fresh"), UserID: alice.ID, ExpiresAt: now.Add(12 * time.Hour), LastSeen: now},
		{IDHash: []byte("idle"), UserID: alice.ID, ExpiresAt: now.Add(12 * time.Hour), CreatedAt: now.Add(-time.Hour), LastSeen: now.Add(-31 * time.Minute)},
		{IDHash: []byte("old"), UserID: alice.ID, ExpiresAt: now, CreatedAt: now.Add(-12 * time.Hour), LastSeen: now},
	}
	for _, se := range sessions {
		if err := s.CreateSession(ctx, se); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.DeleteExpiredSessions(ctx, 30*time.Minute)
	if err != nil || n != 2 {
		t.Fatalf("DeleteExpiredSessions = %d, %v; want 2", n, err)
	}
	if _, err := s.GetSession(ctx, []byte("fresh")); err != nil {
		t.Errorf("fresh session removed: %v", err)
	}
	clk.Advance(24 * time.Hour)
	n, err = s.DeleteExpiredSessions(ctx, 0)
	if err != nil || n != 1 {
		t.Fatalf("absolute expiry sweep = %d, %v; want 1", n, err)
	}
}

func TestRecoveryCodes(t *testing.T) {
	s, _ := openTest(t)
	ctx := context.Background()
	alice := mustUser(t, s, "alice", RoleAdmin)

	if err := s.ReplaceRecoveryCodes(ctx, 99, []string{"x"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing user = %v", err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, alice.ID, []string{"x", ""}); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty hash = %v", err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, alice.ID, []string{"h1", "h2", "h3"}); err != nil {
		t.Fatal(err)
	}
	codes, err := s.UnusedRecoveryCodes(ctx, alice.ID)
	if err != nil || len(codes) != 3 || codes[0].CodeHash != "h1" || codes[0].UserID != alice.ID {
		t.Fatalf("UnusedRecoveryCodes = %+v, %v", codes, err)
	}
	ok, err := s.UseRecoveryCode(ctx, codes[1].ID)
	if !ok || err != nil {
		t.Fatalf("first use = %v, %v", ok, err)
	}
	ok, err = s.UseRecoveryCode(ctx, codes[1].ID)
	if ok || err != nil {
		t.Fatalf("second use = %v, %v; want false", ok, err)
	}
	codes, _ = s.UnusedRecoveryCodes(ctx, alice.ID)
	if len(codes) != 2 {
		t.Fatalf("unused after use = %d", len(codes))
	}
	if err := s.ReplaceRecoveryCodes(ctx, alice.ID, []string{"n1"}); err != nil {
		t.Fatal(err)
	}
	codes, _ = s.UnusedRecoveryCodes(ctx, alice.ID)
	if len(codes) != 1 || codes[0].CodeHash != "n1" {
		t.Fatalf("after replace = %+v", codes)
	}
}
