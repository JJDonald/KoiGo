//go:build windows

package migrate

import (
	"os"
	"testing"
)

type fileIdentitySnapshot struct{}

func captureFileIdentity(_ *testing.T, _ os.FileInfo) fileIdentitySnapshot {
	return fileIdentitySnapshot{}
}

func assertSameFileIdentity(t *testing.T, _, _ fileIdentitySnapshot, beforeInfo, afterInfo os.FileInfo) {
	t.Helper()
	if !os.SameFile(beforeInfo, afterInfo) {
		t.Fatalf("os.SameFile reported distinct files")
	}
}
