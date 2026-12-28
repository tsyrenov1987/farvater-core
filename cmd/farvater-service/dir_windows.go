package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/tsyrenov1987/farvater-core/desktop"
)

// The folder holds the access code and what the updates run: the machine and
// administrators only. They own it too, for an owner may always change the
// rights.
const dirSDDL = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// firstDir makes the folder before anything of ours is in it. Any program may
// make folders in ProgramData, so before the first installation one by this
// name can be somebody else's, with files the service would trust: it goes.
// Once the service is registered the folder is ours and is left alone.
func firstDir() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err == nil {
		return s.Close()
	}
	if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return err
	}
	return ownDir(desktop.StateDir)
}

// ownDir leaves at path a folder nobody but the machine and administrators
// could have written to: the one there, if it is such, or a new one.
func ownDir(path string) error {
	var err error
	for i := range 10 { // a file in it may be open for a moment, or somebody may be making it again
		if i > 1 {
			time.Sleep(300 * time.Millisecond)
		}
		err = makeDir(path)
		if err == nil || errors.Is(err, os.ErrExist) && dirOurs(path) {
			return nil
		}
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		err = os.RemoveAll(path)
	}
	return fmt.Errorf("%s is another program's and does not go: %w", path, err)
}

// makeDir makes the folder with its rights already on it.
func makeDir(path string) error {
	sd, err := windows.SecurityDescriptorFromString(dirSDDL)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := windows.CreateDirectory(p, &sa); err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return nil
}

// dirOurs: a folder, not a link to one, owned by the machine or administrators
// and closed to what its parent grants. Another program can make no such.
func dirOurs(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	a, err := windows.GetFileAttributes(p)
	if err != nil || a&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || !ownerOurs(path) {
		return false
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	control, _, err := sd.Control()
	return err == nil && control&windows.SE_DACL_PROTECTED != 0
}

func ownerOurs(path string) bool {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	return err == nil && (owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid))
}

// lockDir gives the folder its owner and rights, whoever made it, and removes
// what others own in it: all of ours there is written by the service or the
// installer, and the owner of a file may open it again whatever the folder's
// rights are.
func lockDir(path string) error {
	if fi, err := os.Lstat(path); err == nil && !fi.IsDir() { // a link too
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	if err := makeDir(path); err == nil || !errors.Is(err, os.ErrExist) {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(dirSDDL)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil); err != nil {
		return err
	}
	return filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == path || ownerOurs(p) {
			return nil
		}
		if err := os.RemoveAll(p); err != nil {
			return err
		}
		if d.IsDir() {
			return fs.SkipDir
		}
		return nil
	})
}
