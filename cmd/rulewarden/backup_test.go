package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestBackupCmdRefusesTerminal(t *testing.T) {
	var out, errb bytes.Buffer
	if code := backupCmd(nil, &out, &errb, true); code != 1 {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(errb.String(), "terminal") {
		t.Errorf("stderr = %q", errb.String())
	}
	if out.Len() != 0 {
		t.Errorf("stdout = %q", out.String())
	}
}

func TestBackupCmdUsage(t *testing.T) {
	for _, tty := range []bool{false, true} {
		var out, errb bytes.Buffer
		if code := backupCmd([]string{"extra"}, &out, &errb, tty); code != 2 {
			t.Fatalf("code = %d", code)
		}
		if !strings.Contains(errb.String(), "usage") || out.Len() != 0 {
			t.Errorf("stderr = %q stdout = %q", errb.String(), out.String())
		}
	}
}
