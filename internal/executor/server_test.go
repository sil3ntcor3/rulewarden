package executor

import (
	"context"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

// TestDispatchRejectsHostileRequests drives dispatch with requests the web service never sends.
// Engine-level timer, id and family checks are in TestApplyRequestChecks; the cases here cover
// the same checks as they arrive through dispatch, plus the request-level ones.
func TestDispatchRejectsHostileRequests(t *testing.T) {
	cs, after := change(t)
	ctx := context.Background()

	dock := `*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER-USER - [0:0]
-A FORWARD -j DOCKER-USER
-A DOCKER-USER -j RETURN
COMMIT
`
	dbase, err := rules.Parse(dock)
	if err != nil {
		t.Fatal(err)
	}
	du := dbase.Lookup("filter", "DOCKER-USER")
	dd := du.Clone()
	dd.Rules = nil
	dcs := rules.ChangeSet{Family: rules.FamilyIPv4, Changes: []rules.ChainChange{
		{Table: "filter", Chain: "DOCKER-USER", Op: rules.OpReplace, BaseHash: rules.ChainHash("filter", du), Desired: dd},
	}}
	dcsAck := dcs
	dcsAck.OwnerAcks = []string{"docker"}

	apply := func(secs int) Request {
		return Request{V: 1, Op: OpApply, ApplyID: "apply-h001", Actor: "alice", ChangeSet: &cs, RollbackSeconds: secs}
	}
	dockApply := func(c rules.ChangeSet) Request {
		return Request{V: 1, Op: OpApply, ApplyID: "apply-h002", Actor: "alice", ChangeSet: &c, RollbackSeconds: 60}
	}
	mk := func(save string, mod func(*Config)) *Server {
		f := &fakeRunner{saves: []string{save, after}}
		return &Server{Engine: unitEngine(t, f, mod), Log: quietLog()}
	}
	lo, hi := 15, 600 // NewEngine defaults

	for _, tc := range []struct {
		name string
		srv  *Server
		req  Request
		code string
		msg  string
	}{
		{"version 0", mk(unitBase, nil), Request{V: 0, Op: OpStatus}, CodeBadRequest, ""},
		{"version 2", mk(unitBase, nil), Request{V: 2, Op: OpStatus}, CodeBadRequest, ""},
		{"unknown op", mk(unitBase, nil), Request{V: 1, Op: "format-disk"}, CodeBadRequest, ""},
		{"apply without change set", mk(unitBase, nil), Request{V: 1, Op: OpApply, ApplyID: "apply-h001"}, CodeBadRequest, ""},
		{"timer below minimum", mk(unitBase, nil), apply(lo - 1), CodeBadRequest, ""},
		{"timer above maximum", mk(unitBase, nil), apply(hi + 1), CodeBadRequest, ""},
		{"timer negative", mk(unitBase, nil), apply(-1), CodeBadRequest, ""},
		{"timer overflows int64 as a duration", mk(unitBase, nil), apply(9223372037), CodeBadRequest, ""},
		// 18446744089 s wraps modulo 2^64 to 15.29 s, inside the bounds, so only a check on
		// the seconds value refuses it.
		{"timer wraps into range as a duration", mk(unitBase, nil), apply(18446744089), CodeBadRequest, ""},
		{"confirm unknown id", mk(unitBase, nil), Request{V: 1, Op: OpConfirm, ApplyID: "apply-zzzz"}, CodeNotPending, ""},
		{"rollback unknown id", mk(unitBase, nil), Request{V: 1, Op: OpRollback, ApplyID: "apply-zzzz"}, CodeNotPending, ""},
		{"docker chain without acknowledgement", mk(dock, nil), dockApply(dcs), CodeForbiddenOwner, ""},
		{"acknowledged docker chain, host gate closed", mk(dock, func(c *Config) { c.ForeignEdits = false }), dockApply(dcsAck), CodeForbiddenOwner, "RULEWARDEN_FOREIGN_EDITS=deny"},
	} {
		r := tc.srv.dispatch(ctx, tc.req)
		if r.Error == nil || r.Error.Code != tc.code || !strings.Contains(r.Error.Message, tc.msg) {
			t.Errorf("%s: got %+v, want %s %q", tc.name, r, tc.code, tc.msg)
		}
		if f := tc.srv.Engine.run.(*fakeRunner); len(f.calls) != 0 {
			t.Errorf("%s: restore called for a rejected request", tc.name)
		}
	}

	// A second apply while one is pending.
	s := mk(unitBase, nil)
	if r := s.dispatch(ctx, apply(60)); r.Error != nil {
		t.Fatalf("first apply: %+v", r.Error)
	}
	second := apply(60)
	second.ApplyID = "apply-h009"
	if r := s.dispatch(ctx, second); r.Error == nil || r.Error.Code != CodePending {
		t.Errorf("second apply: %+v", r)
	}
}
