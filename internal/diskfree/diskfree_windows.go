//go:build windows

package diskfree

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// available queries the free space available to the caller on the volume of
// dir, or its nearest existing parent when dir has not been created yet.
func available(dir string) (uint64, bool) {
	dir = filepath.Clean(dir)
	for {
		ptr, err := windows.UTF16PtrFromString(dir)
		if err != nil {
			return 0, false
		}
		var freeBytesAvailable, totalBytes, totalFreeBytes uint64
		if err := windows.GetDiskFreeSpaceEx(ptr, &freeBytesAvailable, &totalBytes, &totalFreeBytes); err == nil {
			return freeBytesAvailable, true
		} else if !errors.Is(err, os.ErrNotExist) && err != windows.ERROR_FILE_NOT_FOUND && err != windows.ERROR_PATH_NOT_FOUND {
			return 0, false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return 0, false
		}
		dir = parent
	}
}
