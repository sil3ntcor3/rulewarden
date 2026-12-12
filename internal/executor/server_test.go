package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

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
	cfg := mk(unitBase, nil).Engine.cfg
	lo, hi := int(cfg.MinTimer/time.Second), int(cfg.MaxTimer/time.Second)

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

	// The bounds themselves are accepted.
	for _, secs := range []int{lo, hi} {
		if r := mk(unitBase, nil).dispatch(ctx, apply(secs)); r.Error != nil {
			t.Errorf("timer %d refused: %+v", secs, r.Error)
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

// decodeBodies are the TestDecodeRequest bodies; FuzzDecodeRequest seeds from them too.
var decodeBodies = []struct {
	name string
	body string
	msg  string // substring of the error; "" when the body is accepted
}{
	{"empty", "", "invalid JSON"},
	{"truncated", "{", "invalid JSON"},
	{"unknown field", `{"v":1,"op":"status","extra":true}`, "invalid JSON"},
	{"two values", `{"v":1,"op":"status"}{"v":1,"op":"apply"}`, "trailing"},
	{"trailing junk", `{"v":1,"op":"status"} x`, "trailing"},
	{"trailing newline", "{\"v\":1,\"op\":\"status\"}\n", ""},
	{"no trailing newline", `{"v":1,"op":"status"}`, ""},
	{"too large", strings.Repeat(" ", MaxRequestBytes+1), "too large"},
}

func TestDecodeRequest(t *testing.T) {
	for _, tc := range decodeBodies {
		req, err := decodeRequest([]byte(tc.body))
		switch {
		case tc.msg == "" && err != nil:
			t.Errorf("%s: refused: %v", tc.name, err)
		case tc.msg == "" && (req.V != 1 || req.Op != OpStatus):
			t.Errorf("%s: decoded %+v", tc.name, req)
		case tc.msg != "" && (err == nil || err.Code != CodeBadRequest || !strings.Contains(err.Message, tc.msg)):
			t.Errorf("%s: err = %v, want bad_request containing %q", tc.name, err, tc.msg)
		}
	}
}

func TestExportStateIgnoresRequestFields(t *testing.T) {
	_, after := change(t)
	state := t.TempDir()
	e := unitEngine(t, &fakeRunner{saves: []string{after}}, func(c *Config) { c.StateDir = state })
	s := &Server{Engine: e, Log: quietLog()}
	if err := os.WriteFile(filepath.Join(state, "last-confirmed.rules"), []byte(after), 0o600); err != nil {
		t.Fatal(err)
	}
	listing := func() map[string]time.Time {
		m := map[string]time.Time{}
		ents, err := os.ReadDir(state)
		if err != nil {
			t.Fatal(err)
		}
		for _, de := range ents {
			fi, err := de.Info()
			if err != nil {
				t.Fatal(err)
			}
			m[de.Name()] = fi.ModTime()
		}
		return m
	}
	before := listing()
	ctx := context.Background()
	plain := s.dispatch(ctx, Request{V: 1, Op: OpExportState})
	hostile := s.dispatch(ctx, Request{V: 1, Op: OpExportState, ApplyID: "../../etc/shadow", Reason: "x", Hooks: []string{"filter/INPUT→RW-INPUT"}})
	if plain.Error != nil || hostile.Error != nil || plain.Export == nil {
		t.Fatalf("plain %+v hostile %+v", plain.Error, hostile.Error)
	}
	if !reflect.DeepEqual(plain.Export, hostile.Export) {
		t.Errorf("export differs: %+v vs %+v", plain.Export, hostile.Export)
	}
	if got := listing(); !reflect.DeepEqual(before, got) {
		t.Errorf("state dir changed: %v -> %v", before, got)
	}
}

func TestServeConnOverUnixSocket(t *testing.T) {
	// serve starts a server that admits only peer; PeerUID is set before the accept loop starts.
	serve := func(peer int) func(string) Response {
		// A short path: the t.TempDir() of a long test name can exceed the sun_path limit.
		dir, err := os.MkdirTemp("", "rw")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		sock := filepath.Join(dir, "s")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		s := &Server{Engine: unitEngine(t, &fakeRunner{saves: []string{unitBase}}, nil), Log: quietLog(), PeerUID: peer}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go s.handle(context.Background(), c)
			}
		}()
		return func(body string) Response {
			t.Helper()
			c, err := net.Dial("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			go func() {
				_, _ = c.Write([]byte(body))
				_ = c.(*net.UnixConn).CloseWrite()
			}()
			var r Response
			if err := json.NewDecoder(c).Decode(&r); err != nil {
				t.Fatalf("response: %v", err)
			}
			return r
		}
	}
	send := serve(os.Getuid())
	if r := send(`{"v":1,"op":"status"}`); !r.OK || r.Status == nil {
		t.Errorf("status: %+v", r)
	}
	if r := send("{\"v\":1,\"op\":\"status\"}\n"); !r.OK {
		t.Errorf("status with newline: %+v", r)
	}
	if r := send(string(bytes.Repeat([]byte(" "), MaxRequestBytes+1))); r.Error == nil || !strings.Contains(r.Error.Message, "too large") {
		t.Errorf("oversized: %+v", r)
	}
	if r := send(`{"v":1,"op":"status"}{"v":1,"op":"status"}`); r.Error == nil || !strings.Contains(r.Error.Message, "trailing") {
		t.Errorf("two values: %+v", r)
	}
	if os.Getuid() != 0 {
		if r := serve(os.Getuid() + 1)(`{"v":1,"op":"status"}`); r.Error == nil || !strings.Contains(r.Error.Message, "peer not allowed") {
			t.Errorf("other peer: %+v", r)
		}
	}
}

func FuzzDecodeRequest(f *testing.F) {
	for _, tc := range decodeBodies {
		if len(tc.body) > 1<<10 {
			continue // the size cap is covered by TestDecodeRequest; a 1 MiB seed stalls mutation
		}
		f.Add([]byte(tc.body))
	}
	f.Add([]byte(`{"v":1,"op":"apply","rollback_seconds":9223372037}`))
	f.Add([]byte(`{"v":1,"op":"status","hooks":[]}`))
	f.Add([]byte(`{"v":1,"op":"apply","change_set":{"owner_acks":[]}}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		req, err := decodeRequest(body)
		if err != nil {
			return
		}
		if len(body) > MaxRequestBytes {
			t.Fatalf("accepted %d bytes", len(body))
		}
		b, merr := json.Marshal(req)
		if merr != nil {
			t.Fatal(merr)
		}
		again, err := decodeRequest(b)
		if err != nil {
			t.Fatalf("re-decode: %v", err)
		}
		// Compare encodings: an empty non-nil slice decodes, re-encodes as absent and comes back nil.
		b2, merr := json.Marshal(again)
		if merr != nil || !bytes.Equal(b, b2) {
			t.Fatalf("round trip: %s != %s (%v)", b, b2, merr)
		}
	})
}

// S5: the socket is created with mode 0660 in the shared group, replaces a stale socket from a
// previous run, and refuses to start when it cannot get the required group.
func TestListenSocketMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "executor.sock")
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close()

	s := &Server{Path: path, SockGID: os.Getgid(), Log: quietLog()}
	l, err := s.Listen()
	if err != nil {
		t.Fatalf("listen over a stale socket: %v", err)
	}
	defer l.Close()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode = %v, want a socket with 0660", fi.Mode())
	}

	if os.Getuid() != 0 { // root may chown to any group
		gid := 54321 // a group this process is not in
		groups, _ := os.Getgroups()
		for slices.Contains(groups, gid) || gid == os.Getgid() {
			gid++
		}
		other := &Server{Path: filepath.Join(dir, "other.sock"), SockGID: gid, Log: quietLog()}
		if l2, err := other.Listen(); err == nil {
			_ = l2.Close()
			t.Fatal("listen with a group the process cannot set: want an error")
		}
	}
}
