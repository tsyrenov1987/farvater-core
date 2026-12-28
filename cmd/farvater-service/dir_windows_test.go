package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func planted(t *testing.T, dir string) string {
	t.Helper()
	f := filepath.Join(dir, "update-spec")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte("url=x,key=y"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func gone(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("%s is still there (%v)", path, err)
	}
}

// A folder anybody could write to goes with all that is in it, before the
// first installation; one of ours stays as it is.
func TestOwnDirIsNobodyElses(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Farvater")
	f := planted(t, dir)
	if dirOurs(dir) {
		t.Fatal("a folder with its parent's rights passes for ours")
	}
	if err := ownDir(dir); err != nil {
		t.Fatal(err)
	}
	gone(t, f)
	if !dirOurs(dir) {
		t.Fatal("the new folder does not pass for ours")
	}
	f = planted(t, dir)
	if err := ownDir(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatalf("our own folder was emptied: %v", err)
	}
}

// Closed to others but another's: they may open it again at any moment.
func TestOwnDirAnotherOwner(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Farvater")
	f := planted(t, dir)
	if err := lockDir(dir); err != nil {
		t.Fatal(err)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if u.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		t.Skip("run by the machine itself")
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, u.User.Sid, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if dirOurs(dir) {
		t.Fatal("another's folder passes for ours")
	}
	if err := ownDir(dir); err != nil {
		t.Fatal(err)
	}
	gone(t, f)
}

// A link by that name goes; the folder it leads to is not touched.
func TestOwnDirLink(t *testing.T) {
	top := t.TempDir()
	target, dir := filepath.Join(top, "target"), filepath.Join(top, "Farvater")
	if err := ownDir(target); err != nil {
		t.Fatal(err)
	}
	f := planted(t, target)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", dir, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if dirOurs(dir) {
		t.Fatal("a link passes for our folder")
	}
	if err := ownDir(dir); err != nil {
		t.Fatal(err)
	}
	gone(t, filepath.Join(dir, "update-spec"))
	if _, err := os.Stat(f); err != nil {
		t.Fatalf("the folder behind the link was emptied: %v", err)
	}
}

// The service, at every start, takes the folder over and keeps what is in it.
func TestLockDirKeepsFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Farvater")
	f := planted(t, dir)
	if err := lockDir(dir); err != nil {
		t.Fatal(err)
	}
	if !dirOurs(dir) {
		t.Fatal("the folder is not ours after lockDir")
	}
	if _, err := os.ReadFile(f); err != nil {
		t.Fatal(err)
	}
	if err := lockDir(filepath.Join(t.TempDir(), "new")); err != nil {
		t.Fatal(err)
	}
}
