package main

import (
	"fmt"
	"os"
	"syscall"
	"testing"
)

func TestIsEPIPEForOS(t *testing.T) {
	if !isEPIPEForOS(syscall.EPIPE, "linux") {
		t.Fatal("expected syscall.EPIPE to match on linux")
	}
	for _, code := range []syscall.Errno{109, 232} {
		wrapped := fmt.Errorf("stdout write: %w", &os.PathError{Op: "write", Path: "stdout", Err: code})
		if !isEPIPEForOS(wrapped, "windows") {
			t.Fatalf("expected Windows errno %d to be treated as broken pipe", code)
		}
		if isEPIPEForOS(wrapped, "linux") && code != syscall.EPIPE {
			t.Fatalf("did not expect raw Windows errno %d to match on linux", code)
		}
	}
	if isEPIPEForOS(os.ErrPermission, "windows") {
		t.Fatal("unexpected match for ErrPermission")
	}
}
