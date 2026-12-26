package selfupdate

import (
	"os"

	"golang.org/x/sys/windows"
)

const (
	UpdaterName = "farvater-updater.exe" // farvater.iss ends it by this name
	setupExt    = ".exe"
)

// Platform is this system's key in the manifest. Windows 7 and 8 have a
// build of their own.
func Platform() string {
	if windows.RtlGetVersion().MajorVersion < 10 {
		return "win7"
	}
	return "win"
}

func lock(path string) (release func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{}); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
