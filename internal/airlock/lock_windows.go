//go:build windows

package airlock

import (
	"os"
	"sync"

	"golang.org/x/sys/windows"
)

var logMu sync.Mutex

// lockFile takes an in-process mutex and a Windows LockFileEx exclusive byte
// range lock on f so concurrent processes appending to the activity log read
// the same last line and never fork the hash chain.
func lockFile(f *os.File) (func(), error) {
	logMu.Lock()
	var ol windows.Overlapped
	const allBytes = ^uint32(0)
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, allBytes, allBytes, &ol); err != nil {
		logMu.Unlock()
		return nil, err
	}
	return func() {
		var uol windows.Overlapped
		_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, allBytes, allBytes, &uol)
		logMu.Unlock()
	}, nil
}
