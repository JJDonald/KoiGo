//go:build !unix && !windows

package migrate

import "os"

func isHardlinkedFile(_ *os.File, _ os.FileInfo) (bool, error) {
	return false, nil
}
