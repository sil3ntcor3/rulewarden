package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"context"
	"github.com/sil3ntcor3/rulewarden/internal/backup"
	"github.com/sil3ntcor3/rulewarden/internal/executor"
	"github.com/sil3ntcor3/rulewarden/internal/store"
)

type okExporter struct{}

func (okExporter) ExportState(context.Context) (*executor.ExportState, error) {
	return &executor.ExportState{OutcomesJSON: "[]", StateHash: "h", LatestOutcome: ""}, nil
}

func TestRestoreCmd(t *testing.T) {
	src, err := store.Open(filepath.Join(t.TempDir(), "src.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	var arch bytes.Buffer
	if _, err := backup.Create(context.Background(), backup.Deps{Store: src, Exec: okExporter{}, Version: "v-test",
		TempDir: t.TempDir(), Now: time.Now}, &arch); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	t.Setenv("RULEWARDEN_DATA_DIR", dir)
	t.Setenv("RULEWARDEN_SOCKET", filepath.Join(dir, "nothing.sock"))

	var out, errb bytes.Buffer
	if code := restoreCmd(nil, bytes.NewReader(arch.Bytes()), &out, &errb); code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, errb.String())
	}
	if !strings.Contains(out.String(), "restored the web database") || !strings.Contains(out.String(), "v-test") ||
		!strings.Contains(out.String(), "executor") || !strings.Contains(out.String(), "docker compose up -d") {
		t.Errorf("stdout = %q", out.String())
	}

	out.Reset()
	errb.Reset()
	if code := restoreCmd(nil, bytes.NewReader(arch.Bytes()), &out, &errb); code != 1 {
		t.Fatalf("second code = %d", code)
	}
	if !strings.Contains(errb.String(), "--replace") {
		t.Errorf("stderr = %q", errb.String())
	}

	out.Reset()
	errb.Reset()
	if code := restoreCmd([]string{"--replace"}, bytes.NewReader(arch.Bytes()), &out, &errb); code != 0 {
		t.Fatalf("replace code = %d, stderr = %q", code, errb.String())
	}
}

func TestRestoreCmdBadFlag(t *testing.T) {
	var out, errb bytes.Buffer
	if code := restoreCmd([]string{"--nope"}, strings.NewReader(""), &out, &errb); code != 2 {
		t.Fatalf("code = %d", code)
	}
	if code := restoreCmd([]string{"extra"}, strings.NewReader(""), &out, &errb); code != 2 {
		t.Fatalf("code = %d", code)
	}
}
