//go:build !windows

package selfupdate

import (
	"os"
	"runtime"
	"syscall"
)

const (
	UpdaterName = "farvater-updater"
	setupExt    = ".dmg"
)

// Platform is this system's key in the manifest. The Mac's builds are for
// one processor each.
func Platform() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	if runtime.GOARCH == "arm64" {
		return "mac-arm64"
	}
	return "mac-intel"
}

func lock(path string) (release func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
