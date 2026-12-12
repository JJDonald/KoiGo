//go:build !windows

package migrate

import (
	"os"
	"syscall"
	"testing"
)

type fileIdentitySnapshot struct {
	dev uint64
	ino uint64
}

func captureFileIdentity(t *testing.T, info os.FileInfo) fileIdentitySnapshot {
	t.Helper()
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("expected *syscall.Stat_t on Unix, got %T", info.Sys())
	}
	return fileIdentitySnapshot{
		dev: uint64(st.Dev),
		ino: uint64(st.Ino),
	}
}

func assertSameFileIdentity(t *testing.T, before, after fileIdentitySnapshot, beforeInfo, afterInfo os.FileInfo) {
	t.Helper()
	if before.dev != after.dev || before.ino != after.ino {
		t.Fatalf("file inode changed: before=(dev=%d,ino=%d) after=(dev=%d,ino=%d)",
			before.dev, before.ino, after.dev, after.ino)
	}
	if !os.SameFile(beforeInfo, afterInfo) {
		t.Fatalf("os.SameFile reported distinct files")
	}
}
