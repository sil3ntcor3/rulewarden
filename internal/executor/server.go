package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

func (e *Engine) outcomesPath() string { return filepath.Join(e.cfg.StateDir, "outcomes.json") }

func (e *Engine) saveOutcomes() {
	b, err := json.Marshal(e.recent)
	if err == nil {
		err = writeFileAtomic(e.outcomesPath(), b, 0o600)
	}
	if err != nil {
		e.cfg.Log.Warn("cannot save outcomes", "err", err)
	}
}

func (e *Engine) loadOutcomes() {
	b, err := os.ReadFile(e.outcomesPath())
	if err != nil {
		return
	}
	var o []Outcome
	if json.Unmarshal(b, &o) == nil {
		e.mu.Lock()
		e.recent = o
		e.mu.Unlock()
	}
}

// Server serves the executor protocol on a Unix socket.
type Server struct {
	Engine  *Engine
	Path    string
	PeerUID int // only this uid (the web service) may connect; root (0) is always allowed for the local CLI
	SockGID int // required group of the socket (-1: not checked)
	Log     *slog.Logger
}

// Listen creates the socket with mode 0660.
//
// The executor holds no CAP_CHOWN, so it cannot chown the socket. Instead the socket directory
// is created in the image as root:<web gid> with mode 2750 (setgid): the socket inherits the
// directory's group, and web, whose primary group that is, can connect. Listen refuses to start
// if the resulting group is wrong, rather than exposing a socket web cannot use.
func (s *Server) Listen() (net.Listener, error) {
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(s.Path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(s.Path) // stale socket from a previous run
	}
	l, err := net.Listen("unix", s.Path)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Listener, error) { _ = l.Close(); return nil, err }
	if err := os.Chmod(s.Path, 0o660); err != nil { //nolint:gosec // the web service connects through the shared group
		return fail(err)
	}
	if s.SockGID >= 0 {
		fi, err := os.Stat(s.Path)
		if err != nil {
			return fail(err)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Gid) != s.SockGID {
			if err := os.Chown(s.Path, -1, s.SockGID); err != nil {
				return fail(fmt.Errorf("socket group is %d, want %d (make %s setgid and owned by group %d): %w",
					st.Gid, s.SockGID, dir, s.SockGID, err))
			}
		}
	}
	return l, nil
}

// Serve accepts connections until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	go func() { <-ctx.Done(); _ = l.Close() }()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil //nolint:nilerr // Accept fails because we closed the listener on shutdown
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go s.handle(ctx, c)
	}
}

func peerUID(c net.Conn) (int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1, errors.New("not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return -1, err
	}
	if cerr != nil {
		return -1, cerr
	}
	return int(cred.Uid), nil
}

func (s *Server) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Minute))
	uid, err := peerUID(c)
	s.serveConn(ctx, c, uid, err)
}

// serveConn serves one request on c, given the peer credentials that peerUID returned.
func (s *Server) serveConn(ctx context.Context, c net.Conn, uid int, uidErr error) {
	if uidErr != nil || (uid != s.PeerUID && uid != 0) {
		s.Log.Warn("rejected executor connection", "uid", uid, "err", uidErr)
		writeResp(c, Response{Error: errf(CodeBadRequest, "peer not allowed")})
		return
	}
	body, err := io.ReadAll(io.LimitReader(c, MaxRequestBytes+1))
	if err != nil {
		writeResp(c, Response{Error: errf(CodeBadRequest, "request unreadable")})
		return
	}
	req, derr := decodeRequest(body)
	if derr != nil {
		writeResp(c, Response{Error: derr})
		return
	}
	writeResp(c, s.dispatch(ctx, req))
}

// decodeRequest parses one request body: a single JSON object with no unknown fields, followed
// by nothing but whitespace.
func decodeRequest(body []byte) (Request, *Error) {
	var req Request
	if len(body) > MaxRequestBytes {
		return req, errf(CodeBadRequest, "request too large")
	}
	dec := json.NewDecoder(bytesReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return Request{}, errf(CodeBadRequest, "invalid JSON: %v", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Request{}, errf(CodeBadRequest, "trailing data after request")
	}
	return req, nil
}

func (s *Server) dispatch(ctx context.Context, req Request) Response {
	if req.V != ProtocolVersion {
		return Response{Error: errf(CodeBadRequest, "unsupported protocol version %d", req.V)}
	}
	s.Log.Info("executor request", "op", req.Op, "apply_id", req.ApplyID, "actor", req.Actor)
	asErr := func(err error) Response {
		var ee *Error
		if errors.As(err, &ee) {
			return Response{Error: ee}
		}
		return Response{Error: errf(CodeInternal, "%v", err)}
	}
	switch req.Op {
	case OpStatus:
		return Response{OK: true, Status: s.Engine.Status(ctx)}
	case OpSnapshot:
		snap, err := s.Engine.Snapshot(ctx, req.Counters)
		if err != nil {
			return asErr(err)
		}
		return Response{OK: true, Snapshot: snap}
	case OpApply:
		if req.ChangeSet == nil {
			return Response{Error: errf(CodeBadRequest, "change_set required")}
		}
		// Check the bounds in whole seconds, before the conversion to a Duration can overflow.
		lo, hi := int64(s.Engine.cfg.MinTimer/time.Second), int64(s.Engine.cfg.MaxTimer/time.Second)
		if secs := int64(req.RollbackSeconds); secs < lo || secs > hi {
			return Response{Error: errf(CodeBadRequest, "rollback_seconds must be between %d and %d", lo, hi)}
		}
		res, err := s.Engine.Apply(ctx, req.ApplyID, req.Actor, *req.ChangeSet, time.Duration(req.RollbackSeconds)*time.Second)
		if err != nil {
			return asErr(err)
		}
		return Response{OK: true, Apply: res}
	case OpConfirm:
		o, err := s.Engine.Confirm(ctx, req.ApplyID, req.Actor)
		if err != nil {
			return asErr(err)
		}
		return Response{OK: true, Outcome: o}
	case OpRollback:
		o, err := s.Engine.Rollback(ctx, req.ApplyID, req.Actor, req.Reason)
		if err != nil {
			return asErr(err)
		}
		return Response{OK: true, Outcome: o}
	case OpPersist:
		o, err := s.Engine.Persist(ctx, req.Actor, req.ExpectHash)
		if err != nil {
			return asErr(err)
		}
		return Response{OK: true, Outcome: o}
	case OpRewrite:
		o, err := s.Engine.RewriteBootFile(ctx, req.Actor)
		if err != nil {
			return asErr(err)
		}
		return Response{OK: true, Outcome: o}
	case OpRepairHooks:
		o, err := s.Engine.RepairHooks(ctx, req.Actor, req.Hooks)
		if err != nil {
			return asErr(err)
		}
		return Response{OK: true, Outcome: o}
	case OpExportState:
		x, err := s.Engine.ExportState(ctx)
		if err != nil {
			return asErr(err)
		}
		return Response{OK: true, Export: x}
	default:
		return Response{Error: errf(CodeBadRequest, "unknown op %q", req.Op)}
	}
}

func writeResp(w io.Writer, r Response) {
	if r.Error == nil {
		r.OK = true
	}
	_ = json.NewEncoder(w).Encode(r)
}
