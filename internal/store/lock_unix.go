//go:build !windows

package store

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

type fileLock struct {
	file *os.File
}

func acquireFileLock(lockPath string) (*fileLock, error) {
	// Fast path: if lockPath already exists, open without O_CREATE and lock immediately.
	if f, err := os.OpenFile(lockPath, os.O_RDWR, 0); err == nil {
		if info, statErr := f.Stat(); statErr == nil && info.Mode().Perm()&0o077 != 0 {
			if chmodErr := f.Chmod(0o600); chmodErr != nil {
				_ = f.Close()
				return nil, fmt.Errorf("restrict lock file permissions: %w", chmodErr)
			}
		}
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			_ = f.Close()
			return nil, ErrDatabaseLocked
		}
		return &fileLock{file: f}, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("open lock file: %w", err)
	}

	// Atomic lock-before-publish: create a private 0600 temp file in the target directory,
	// acquire LOCK_EX BEFORE hard-linking to lockPath, so no concurrent caller can ever
	// observe an unlocked freshly-created lockPath.
	dir := filepath.Dir(lockPath)
	if tmp, err := os.CreateTemp(dir, ".koigo-lock-*"); err == nil {
		tmpPath := tmp.Name()
		if info, statErr := tmp.Stat(); statErr == nil && info.Mode().Perm()&0o077 != 0 {
			_ = tmp.Chmod(0o600)
		}
		if err := unix.Flock(int(tmp.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return nil, ErrDatabaseLocked
		}
		linkErr := os.Link(tmpPath, lockPath)
		_ = os.Remove(tmpPath)
		if linkErr == nil {
			return &fileLock{file: tmp}, nil
		}
		_ = unix.Flock(int(tmp.Fd()), unix.LOCK_UN)
		_ = tmp.Close()
		if os.IsExist(linkErr) {
			f, err := os.OpenFile(lockPath, os.O_RDWR, 0)
			if err != nil {
				return nil, fmt.Errorf("open lock file: %w", err)
			}
			if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				_ = f.Close()
				return nil, ErrDatabaseLocked
			}
			return &fileLock{file: f}, nil
		}
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	if info, statErr := f.Stat(); statErr == nil && info.Mode().Perm()&0o077 != 0 {
		if chmodErr := f.Chmod(0o600); chmodErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("restrict lock file permissions: %w", chmodErr)
		}
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, ErrDatabaseLocked
	}
	return &fileLock{file: f}, nil
}

func (l *fileLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	_ = unix.Flock(int(l.file.Fd()), unix.LOCK_UN)
	err := l.file.Close()
	l.file = nil
	return err
}

// tryAcquireExistingFileLock attempts a non-blocking exclusive lock ONLY if lockPath already exists.
// It never creates or modifies permissions of lockPath. Returns (nil, nil) if lockPath does not exist,
// or (nil, ErrDatabaseLocked) if currently held by another process/instance.
func tryAcquireExistingFileLock(lockPath string) (*fileLock, error) {
	info, err := os.Lstat(lockPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat existing lock file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, ErrTargetNotRegularFile
	}
	f, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("open existing lock file: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, ErrDatabaseLocked
	}
	return &fileLock{file: f}, nil
}
