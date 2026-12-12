//go:build windows

package store

import (
	"fmt"
	"os"
)

// preparePrivateDataDir ensures the database parent directory exists on Windows without modifying
// attributes of any pre-existing directory.
func preparePrivateDataDir(dir string) error {
	info, err := os.Stat(dir)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("store: database directory path %q exists and is not a directory", dir)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("store: stat database directory %q: %w", dir, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("store: create data directory %q: %w", dir, err)
	}
	return nil
}

// preparePrivateDBFile checks that an existing database path is a regular file on Windows.
func preparePrivateDBFile(absPath string) error {
	info, err := os.Stat(absPath)
	if err == nil {
		if info.IsDir() {
			return fmt.Errorf("store: database path %q is a directory", absPath)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("store: stat database file %q: %w", absPath, err)
	}
	return nil
}

// enforcePrivateAuxFiles is a no-op on Windows where NTFS ACLs govern file access.
func enforcePrivateAuxFiles(_ string) error {
	return nil
}

// checkExistingTargetPermissions validates that an existing target is a regular file (not dir/symlink).
func checkExistingTargetPermissions(absPath string) error {
	info, err := os.Lstat(absPath)
	if err != nil {
		return err
	}
	if info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrTargetNotRegularFile
	}
	return nil
}

// checkNewTargetParentPermissions validates that if the parent directory exists, it is a directory.
func checkNewTargetParentPermissions(dir string) error {
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat target parent directory: %w", err)
	}
	if !info.IsDir() {
		return ErrTargetNotRegularFile
	}
	return nil
}
