//go:build !windows

package store

import (
	"fmt"
	"os"
	"path/filepath"
)

// preparePrivateDataDir ensures the database parent directory exists as a dedicated private (0700)
// directory WITHOUT ever modifying permissions on any pre-existing directory (R03).
func preparePrivateDataDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("store: database directory path %q exists and is not a directory", dir)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			return fmt.Errorf("store: existing database directory %q has mode %04o; requires dedicated private directory (0700) without group/other permissions", dir, perm)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("store: stat database directory %q: %w", dir, err)
	}

	// Collect only missing path segments from leaf up to the first existing ancestor so we never
	// touch or chmod any pre-existing parent directory.
	var missing []string
	cur := dir
	for {
		st, statErr := os.Lstat(cur)
		if statErr == nil {
			if !st.IsDir() {
				return fmt.Errorf("store: ancestor %q exists and is not a directory", cur)
			}
			break
		}
		if !os.IsNotExist(statErr) {
			return fmt.Errorf("store: stat ancestor %q: %w", cur, statErr)
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}

	for i := len(missing) - 1; i >= 0; i-- {
		target := missing[i]
		if err := os.Mkdir(target, 0o700); err != nil {
			if os.IsExist(err) {
				// Concurrent creation race: verify permissions without modifying them.
				st, stErr := os.Lstat(target)
				if stErr != nil || !st.IsDir() || st.Mode().Perm()&0o077 != 0 {
					return fmt.Errorf("store: directory %q created concurrently with invalid mode", target)
				}
				continue
			}
			return fmt.Errorf("store: create private directory %q: %w", target, err)
		}
		// Explicitly enforce 0700 ONLY on directories we just created (in case umask was stricter/looser).
		if err := os.Chmod(target, 0o700); err != nil {
			return fmt.Errorf("store: set 0700 on newly created directory %q: %w", target, err)
		}
	}
	return nil
}

// preparePrivateDBFile ensures the SQLite file exists with 0600 permissions before sqlite opens it,
// or validates that an existing DB file has no group/other permissions without modifying it.
func preparePrivateDBFile(absPath string) error {
	info, err := os.Lstat(absPath)
	if err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("store: database path %q exists and is not a regular file", absPath)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			return fmt.Errorf("store: existing database file %q has mode %04o; requires private mode (0600)", absPath, perm)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("store: stat database file %q: %w", absPath, err)
	}
	f, err := os.OpenFile(absPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("store: create private database file %q: %w", absPath, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("store: set 0600 on database file %q: %w", absPath, err)
	}
	return f.Close()
}

// enforcePrivateAuxFiles verifies and tightens SQLite derived files (-wal, -shm) created by our session.
func enforcePrivateAuxFiles(absPath string) error {
	for _, suffix := range []string{"-wal", "-shm"} {
		p := absPath + suffix
		info, err := os.Lstat(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("store: stat sqlite auxiliary file %q: %w", p, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("store: sqlite auxiliary path %q is not a regular file", p)
		}
		if info.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(p, 0o600); err != nil {
				return fmt.Errorf("store: restrict permissions on %q: %w", p, err)
			}
		}
	}
	return nil
}

// checkExistingTargetPermissions validates an already-existing target file and its parent directory
// strictly read-only without mutating permissions or creating any files.
func checkExistingTargetPermissions(absPath string) error {
	info, err := os.Lstat(absPath)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return ErrTargetNotRegularFile
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: existing target file requires mode 0600", ErrTargetPermissionsInvalid)
	}
	dirInfo, err := os.Lstat(filepath.Dir(absPath))
	if err != nil {
		return fmt.Errorf("stat target parent directory: %w", err)
	}
	if !dirInfo.IsDir() {
		return ErrTargetNotRegularFile
	}
	if dirInfo.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: existing target directory requires mode 0700", ErrTargetPermissionsInvalid)
	}
	return nil
}

// checkNewTargetParentPermissions validates that if the target's parent directory (or any existing
// ancestor leaf where target directly sits) already exists, it has private 0700 mode without mutating it.
func checkNewTargetParentPermissions(dir string) error {
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		// Parent does not exist yet; ensure first existing ancestor is a directory (not a file/symlink).
		cur := filepath.Dir(dir)
		for {
			st, stErr := os.Lstat(cur)
			if stErr == nil {
				if !st.IsDir() {
					return ErrTargetNotRegularFile
				}
				return nil
			}
			if !os.IsNotExist(stErr) {
				return fmt.Errorf("stat target ancestor: %w", stErr)
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				return nil
			}
			cur = parent
		}
	}
	if err != nil {
		return fmt.Errorf("stat target parent directory: %w", err)
	}
	if !info.IsDir() {
		return ErrTargetNotRegularFile
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: existing target directory requires mode 0700", ErrTargetPermissionsInvalid)
	}
	return nil
}
