package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/ipc/namedpipe"

	"github.com/tsyrenov1987/farvater-core/selfupdate"
)

const windowExe = "Farvater.exe"

// updatableApp is the folder this service was installed to; "" outside
// Program Files, where the installer does not put it.
func updatableApp() string {
	exe, err := os.Executable()
	if err != nil || !protectedDir(filepath.Dir(exe)) {
		return ""
	}
	return filepath.Dir(exe)
}

func dialService() (net.Conn, error) { return namedpipe.DialTimeout(pipePath, 2*time.Second) }

// startAlone: Windows does not end a service's children with it.
func startAlone(path string, args ...string) (func() error, error) {
	c := exec.Command(path, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP}
	if err := c.Start(); err != nil {
		return nil, err
	}
	return c.Wait, nil
}

type machine struct {
	app, kept string
	logf      func(string, ...any)
}

func newMachine(logf func(string, ...any)) func(string) selfupdate.Machine {
	return func(app string) selfupdate.Machine {
		return &machine{app: app, kept: filepath.Join(updateDir, "previous"), logf: logf}
	}
}

func (m *machine) Prepare(file, _ string) error {
	if !protectedDir(m.app) {
		return fmt.Errorf("%s is not in Program Files", m.app)
	}
	size, err := treeSize(m.app)
	if err != nil {
		return err
	}
	fi, err := os.Stat(file)
	if err != nil {
		return err
	}
	// The copy to go back to, the new app unpacked, the installer's own temporary files.
	need := uint64(2*size + 2*fi.Size())
	var free uint64
	if p, err := windows.UTF16PtrFromString(m.app); err == nil && windows.GetDiskFreeSpaceEx(p, &free, nil, nil) == nil && free < need {
		return fmt.Errorf("%d MB free, %d MB needed", free>>20, need>>20)
	}
	if err := os.RemoveAll(m.kept); err != nil {
		return err
	}
	return copyTree(m.app, m.kept)
}

func (m *machine) Windows() []int {
	var out []int
	seen := map[int]bool{}
	for _, p := range m.windows() {
		var id uint32
		if windows.ProcessIdToSessionId(p, &id) == nil && id != 0 && !seen[int(id)] {
			seen[int(id)] = true
			out = append(out, int(id))
		}
	}
	return out
}

// windows lists the processes of the app's window.
func (m *machine) windows() []uint32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var out []uint32
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if strings.EqualFold(windows.UTF16ToString(e.ExeFile[:]), windowExe) && strings.EqualFold(imageOf(e.ProcessID), filepath.Join(m.app, windowExe)) {
			out = append(out, e.ProcessID)
		}
	}
	return out
}

func imageOf(pid uint32) string {
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(p)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(p, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func (m *machine) closeWindows() {
	for _, pid := range m.windows() {
		if p, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid); err == nil {
			_ = windows.TerminateProcess(p, 0)
			_, _ = windows.WaitForSingleObject(p, 10_000)
			windows.CloseHandle(p)
		}
	}
}

// Install: the installer closes the window, stops this service, replaces the
// files and starts the new one (farvater.iss).
func (m *machine) Install(file string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	// Until Clean, should this process not live to see the end of it.
	if err := atBoot(filepath.Join(updateDir, bootFile)); err != nil {
		m.logf("update: no way back at the next start of Windows: %v", err)
	}
	c := exec.CommandContext(ctx, file, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-", "/LOG="+filepath.Join(updateDir, "setup.log"))
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return c.Run()
}

// Open starts the window in the sessions, as the person signed in there.
func (m *machine) Open(who []int) (n int, failed error) {
	for _, id := range who {
		err := m.open(uint32(id))
		if err == nil {
			n++
			continue
		}
		m.logf("update: the window of session %d: %v", id, err)
		// Those who have signed out in the meantime are nobody to open it for.
		if !errors.Is(err, windows.ERROR_NO_TOKEN) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_CTX_WINSTATION_NOT_FOUND) {
			failed = err
		}
	}
	return n, failed
}

func (m *machine) open(session uint32) error {
	var t windows.Token
	if err := windows.WTSQueryUserToken(session, &t); err != nil {
		return err
	}
	defer t.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, t, false); err != nil {
		return err
	}
	defer windows.DestroyEnvironmentBlock(env)
	exe := filepath.Join(m.app, windowExe)
	app, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	line, err := windows.UTF16PtrFromString(`"` + exe + `"`)
	if err != nil {
		return err
	}
	dir, err := windows.UTF16PtrFromString(m.app)
	if err != nil {
		return err
	}
	si := windows.StartupInfo{Desktop: windows.StringToUTF16Ptr(`winsta0\default`)}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(t, app, line, nil, nil, false, windows.CREATE_UNICODE_ENVIRONMENT, env, dir, &si, &pi); err != nil {
		return fmt.Errorf("%s: %v", windowExe, err) // not %w: a program not found is no person signed out
	}
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	return nil
}

func (m *machine) Ask() (string, selfupdate.Status, error) { return askService() }

func (m *machine) Restore() error {
	if _, err := os.Stat(filepath.Join(m.kept, "farvater-service.exe")); os.IsNotExist(err) {
		return selfupdate.ErrNoWayBack
	} else if err != nil {
		return err
	}
	m.closeWindows()
	if err := stopService(); err != nil {
		return err
	}
	// The files may stay busy for a moment after their programs ended.
	var err error
	for i := 0; i < 20; i++ {
		if err = mirror(m.kept, m.app); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		return err
	}
	out, err := exec.Command(filepath.Join(m.app, "farvater-service.exe"), "install").CombinedOutput()
	if err != nil {
		return fmt.Errorf("start the old service: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *machine) Clean() {
	_ = os.RemoveAll(m.kept)
	p := filepath.Join(updateDir, bootFile)
	if _, err := os.Stat(p); err != nil {
		return
	}
	if out, err := schtasks("/Delete", "/F", "/TN", bootTask); err != nil {
		m.logf("update: the task stays: %v %s", err, out)
		return // the next Clean tries again
	}
	_ = os.Remove(p)
}

const (
	bootTask = "Farvater update"
	bootFile = "at-boot.xml" // while it is there, so is the task
)

// atBoot has Windows itself run RecoverCommand when it starts: the installer
// is not done in one step, and a new service that does not start calls nobody.
func atBoot(file string) error {
	var esc bytes.Buffer
	xmlText := func(s string) string {
		esc.Reset()
		_ = xml.EscapeText(&esc, []byte(s))
		return esc.String()
	}
	task := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>
<Principals><Principal id="System"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT30M</ExecutionTimeLimit></Settings>
<Actions Context="System"><Exec><Command>` + xmlText(filepath.Join(updateDir, selfupdate.UpdaterName)) + `</Command><Arguments>` +
		xmlText(selfupdate.RecoverCommand+` "`+updateDir+`"`) + `</Arguments></Exec></Actions>
</Task>`
	b := []byte{0xff, 0xfe}
	for _, c := range utf16.Encode([]rune(task)) {
		b = append(b, byte(c), byte(c>>8))
	}
	if err := os.WriteFile(file, b, 0o600); err != nil {
		return err
	}
	if out, err := schtasks("/Create", "/F", "/TN", bootTask, "/XML", file); err != nil {
		_ = os.Remove(file)
		return fmt.Errorf("%v %s", err, out)
	}
	return nil
}

func schtasks(args ...string) (string, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	c := exec.Command(filepath.Join(dir, "schtasks.exe"), args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := c.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// stopService stops it if it is there and runs, by force if need be: a new
// version that hangs must not keep the old one out.
func stopService() error {
	c, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer c.Disconnect()
	s, err := c.OpenService(serviceName)
	if err != nil {
		return nil
	}
	defer s.Close()
	// One that keeps failing to start is not to be started under the copying.
	_ = s.ResetRecoveryActions()
	if err = stop(s); err == nil {
		return nil
	}
	if st, e := s.Query(); e == nil && st.ProcessId != 0 {
		if p, e := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, st.ProcessId); e == nil {
			_ = windows.TerminateProcess(p, 1)
			_, _ = windows.WaitForSingleObject(p, 10_000)
			windows.CloseHandle(p)
		}
	}
	return stop(s) // it may have ended by itself
}

func treeSize(root string) (n int64, err error) {
	err = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		fi, err := d.Info()
		if err == nil {
			n += fi.Size()
		}
		return err
	})
	return n, err
}

func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		}
		return copyOver(p, filepath.Join(to, rel))
	})
}

func copyOver(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(to)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}

// mirror makes to what from is: its files over those there, the others removed.
func mirror(from, to string) error {
	err := filepath.WalkDir(to, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(to, p)
		if err != nil {
			return err
		}
		if _, err := os.Lstat(filepath.Join(from, rel)); !os.IsNotExist(err) {
			return err
		}
		if err := os.RemoveAll(p); err != nil {
			return err
		}
		if d.IsDir() {
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return copyTree(from, to)
}
