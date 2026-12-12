//go:build !windows

package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenRejectsPermissiveExistingDirWithoutChmodAndSecuresNewDir(t *testing.T) {
	base := t.TempDir()

	// 1. Pre-existing 0755 directory MUST fail startup and MUST keep its original 0755 mode (R03).
	sharedDir := filepath.Join(base, "shared_0755")
	if err := os.Mkdir(sharedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sharedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sharedDB := filepath.Join(sharedDir, "koigo.db")
	if st, err := Open(context.Background(), sharedDB); err == nil {
		_ = st.Close()
		t.Fatalf("expected Open to reject existing 0755 directory")
	} else if !strings.Contains(err.Error(), "0700") {
		t.Fatalf("unexpected error for permissive dir: %v", err)
	}
	info, err := os.Lstat(sharedDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("existing directory mode was mutated to %04o, want 0755", info.Mode().Perm())
	}
	if _, err := os.Lstat(sharedDB + ".lock"); !os.IsNotExist(err) {
		t.Fatalf("failed Open must not create lock file in rejected directory")
	}

	// 2. Newly created dedicated directory MUST get 0700 and DB/lock/WAL/SHM MUST get 0600.
	newDir := filepath.Join(base, "dedicated", "sub")
	newDB := filepath.Join(newDir, "koigo.db")
	st, err := Open(context.Background(), newDB)
	if err != nil {
		t.Fatalf("Open on new dedicated dir failed: %v", err)
	}
	for _, d := range []string{filepath.Join(base, "dedicated"), newDir} {
		di, err := os.Lstat(d)
		if err != nil {
			t.Fatal(err)
		}
		if di.Mode().Perm() != 0o700 {
			t.Fatalf("newly created dir %s has mode %04o, want 0700", d, di.Mode().Perm())
		}
	}
	for _, f := range []string{newDB, newDB + ".lock", newDB + "-wal", newDB + "-shm"} {
		fi, err := os.Lstat(f)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("db/aux file %s has permissive mode %04o, want 0600", f, fi.Mode().Perm())
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// 3. Existing overly permissive DB file (0644) inside a 0700 dir MUST fail without chmod.
	if err := os.Chmod(newDB, 0o644); err != nil {
		t.Fatal(err)
	}
	if st2, err := Open(context.Background(), newDB); err == nil {
		_ = st2.Close()
		t.Fatalf("expected Open to reject existing 0644 DB file")
	}
	fi, err := os.Lstat(newDB)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("rejected existing DB file mode was mutated to %04o, want 0644", fi.Mode().Perm())
	}
}
