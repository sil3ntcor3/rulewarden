package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/sil3ntcor3/rulewarden/internal/rules"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// Client talks to the executor socket. It is used by the web service and the CLI.
type Client struct {
	Path    string
	Timeout time.Duration // default 2 minutes (an apply can take a while on large rulesets)
}

func (c Client) do(ctx context.Context, req Request) (*Response, error) {
	req.V = ProtocolVersion
	to := c.Timeout
	if to == 0 {
		to = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Path)
	if err != nil {
		return nil, fmt.Errorf("cannot reach executor at %s: %w", c.Path, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(b); err != nil {
		return nil, err
	}
	if uc, ok := conn.(*net.UnixConn); ok {
		_ = uc.CloseWrite() // signals end of request
	}
	var resp Response
	if err := json.NewDecoder(io.LimitReader(conn, 64<<20)).Decode(&resp); err != nil {
		return nil, fmt.Errorf("bad executor response: %w", err)
	}
	if resp.Error != nil {
		return &resp, resp.Error
	}
	return &resp, nil
}

// Status returns executor status.
func (c Client) Status(ctx context.Context) (*Status, error) {
	r, err := c.do(ctx, Request{Op: OpStatus})
	if err != nil {
		return nil, err
	}
	return r.Status, nil
}

// ExportState returns the confirmed state and outcomes for a backup. It is read-only.
func (c Client) ExportState(ctx context.Context) (*ExportState, error) {
	r, err := c.do(ctx, Request{Op: OpExportState})
	if err != nil {
		return nil, err
	}
	if r.Export == nil {
		return nil, fmt.Errorf("executor returned no export state")
	}
	return r.Export, nil
}

// IsUnknownOp reports whether err is an executor's "unknown op" refusal (an older executor).
func IsUnknownOp(err error) bool {
	var ee *Error
	return errors.As(err, &ee) && ee.Code == CodeBadRequest && strings.HasPrefix(ee.Message, "unknown op")
}

// Snapshot returns the live state.
func (c Client) Snapshot(ctx context.Context, counters bool) (*Snapshot, error) {
	r, err := c.do(ctx, Request{Op: OpSnapshot, Counters: counters})
	if err != nil {
		return nil, err
	}
	return r.Snapshot, nil
}

// Apply applies a change set with a rollback timer.
func (c Client) Apply(ctx context.Context, applyID, actor string, cs rules.ChangeSet, rollbackSeconds int) (*ApplyResult, error) {
	r, err := c.do(ctx, Request{Op: OpApply, ApplyID: applyID, Actor: actor, ChangeSet: &cs, RollbackSeconds: rollbackSeconds})
	if err != nil {
		return nil, err
	}
	return r.Apply, nil
}

// Confirm confirms a pending apply.
func (c Client) Confirm(ctx context.Context, applyID, actor string) (*Outcome, error) {
	r, err := c.do(ctx, Request{Op: OpConfirm, ApplyID: applyID, Actor: actor})
	if err != nil {
		return nil, err
	}
	return r.Outcome, nil
}

// Rollback rolls back a pending apply now.
func (c Client) Rollback(ctx context.Context, applyID, actor, reason string) (*Outcome, error) {
	r, err := c.do(ctx, Request{Op: OpRollback, ApplyID: applyID, Actor: actor, Reason: reason})
	if err != nil {
		return nil, err
	}
	return r.Outcome, nil
}

// Persist records the live state as confirmed if it still has the reviewed StateHash.
func (c Client) Persist(ctx context.Context, actor, expectHash string) (*Outcome, error) {
	r, err := c.do(ctx, Request{Op: OpPersist, Actor: actor, ExpectHash: expectHash})
	if err != nil {
		return nil, err
	}
	return r.Outcome, nil
}

// RewriteBootFile writes the boot file again from the last confirmed state.
func (c Client) RewriteBootFile(ctx context.Context, actor string) (*Outcome, error) {
	r, err := c.do(ctx, Request{Op: OpRewrite, Actor: actor})
	if err != nil {
		return nil, err
	}
	return r.Outcome, nil
}

// RepairHooks asks the executor to put the given hooks (hooks.Ref strings) back first in
// their parent chains. The executor repairs only those its own check finds broken.
func (c Client) RepairHooks(ctx context.Context, actor string, hooks []string) (*Outcome, error) {
	r, err := c.do(ctx, Request{Op: OpRepairHooks, Actor: actor, Hooks: hooks})
	if err != nil {
		return nil, err
	}
	return r.Outcome, nil
}
