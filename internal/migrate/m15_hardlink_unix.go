//go:build unix

package migrate

import (
	"os"
	"syscall"
)

// isHardlinkedFile reports whether an opened regular file has more than one hard link (Nlink > 1),
// blocking hardlink escapes out of resources_root without using CGO.
func isHardlinkedFile(_ *os.File, info os.FileInfo) (bool, error) {
	if info == nil {
		return false, nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return false, nil
	}
	return st.Nlink > 1, nil
}
