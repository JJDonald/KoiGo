//go:build windows

package migrate

import (
	"os"
	"syscall"
)

// isHardlinkedFile reports whether an opened regular file has more than one hard link
// (NumberOfLinks > 1) using standard library Windows syscalls (zero CGO).
func isHardlinkedFile(f *os.File, _ os.FileInfo) (bool, error) {
	if f == nil {
		return false, nil
	}
	var fi syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &fi); err != nil {
		return false, err
	}
	return fi.NumberOfLinks > 1, nil
}
