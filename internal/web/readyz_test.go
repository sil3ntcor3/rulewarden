package web

import (
	"errors"
	"strings"
	"testing"

	"github.com/sil3ntcor3/rulewarden/internal/executor"
)

func TestReadyzReady(t *testing.T) {
	h := newHarness(t)
	if got := h.get("/readyz", 200); got != "ready\n" {
		t.Fatalf("body = %q", got)
	}
}

func TestReadyzExecutorDown(t *testing.T) {
	h := newHarness(t)
	h.exec.statusErr = errors.New("socket gone")
	if got := h.get("/readyz", 503); !strings.Contains(got, "executor unreachable") {
		t.Fatalf("body = %q", got)
	}
}

func TestReadyzPendingApplyStillReady(t *testing.T) {
	h := newHarness(t)
	h.exec.pending = &executor.PendingInfo{}
	h.get("/readyz", 200)
}

func TestHealthzUnchangedWhenExecutorDown(t *testing.T) {
	h := newHarness(t)
	h.exec.statusErr = errors.New("socket gone")
	if got := h.get("/healthz", 200); got != "ok (executor unreachable)\n" {
		t.Fatalf("body = %q", got)
	}
}
