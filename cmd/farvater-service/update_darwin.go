package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tsyrenov1987/farvater-core/selfupdate"
)

// serviceReq names the service inside a Mac app: signed by the same developer.
const serviceReq = `anchor apple generic and certificate leaf[subject.OU] = "643UT34CF8" and identifier "app.farvater.service"`

// updatableApp is the app this service came from; "" when it was not one in
// an Applications folder.
func updatableApp() string {
	b, err := os.ReadFile(appFile)
	app := strings.TrimSpace(string(b))
	if err != nil || !installedApp(app) {
		return ""
	}
	return app
}

func dialService() (net.Conn, error) { return net.DialTimeout("unix", sockPath, 2*time.Second) }

// startAlone: launchd ends the service's process group with it, so the
// program gets a session of its own.
func startAlone(path string, args ...string) (func() error, error) {
	c := exec.Command(path, args...)
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := c.Start(); err != nil {
		return nil, err
	}
	return c.Wait, nil
}

// endUpdater ends the installing process and those it runs: startAlone made
// them a group of their own.
func endUpdater() {
	out, _ := exec.Command("/usr/bin/pgrep", "-f", "^"+filepath.Join(updateDir, selfupdate.UpdaterName)+" ").Output()
	for _, f := range strings.Fields(string(out)) {
		pid, err := strconv.Atoi(f)
		if err != nil || pid <= 1 {
			continue
		}
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		_ = syscall.Kill(pid, syscall.SIGKILL)
		for i := 0; i < 50 && syscall.Kill(-pid, 0) == nil; i++ {
			time.Sleep(100 * time.Millisecond)
		}
	}
}

// machine keeps everything in the updates' folder, which only root writes to:
// what root runs is taken from there and never from Applications, where
// the person's programs could change it.
type machine struct {
	app        string
	fresh      string // the new app and its service
	freshSvc   string
	kept       string // the app that was, moved here
	keptSvc    string
	mount      string
	logf       func(string, ...any)
	unverified bool // a test build, not signed: see reqFile
}

func newMachine(logf func(string, ...any)) func(string) selfupdate.Machine {
	return func(app string) selfupdate.Machine {
		in := func(name string) string { return filepath.Join(updateDir, name) }
		_, err := os.Stat(reqFile)
		return &machine{app: app, fresh: in("fresh.app"), freshSvc: in("fresh-service"), kept: in("previous.app"), keptSvc: in("previous-service"),
			mount: in("mount"), logf: logf, unverified: err == nil}
	}
}

func command(name string, args ...string) error {
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v %s", filepath.Base(name), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *machine) Prepare(file, version string) error {
	if !installedApp(m.app) {
		return fmt.Errorf("%s is not in an Applications folder", m.app)
	}
	fi, err := os.Lstat(m.app)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a folder", m.app)
	}
	m.Clean()
	if err := os.MkdirAll(m.mount, 0o700); err != nil {
		return err
	}
	if err := command("/usr/bin/hdiutil", "attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint", m.mount, file); err != nil {
		return err
	}
	err = command("/usr/bin/ditto", "--noqtn", filepath.Join(m.mount, "Farvater.app"), m.fresh)
	if e := command("/usr/bin/hdiutil", "detach", "-force", m.mount); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	svc := filepath.Join(m.fresh, "Contents/MacOS/farvater-service")
	if !m.unverified {
		if err := command("/usr/bin/codesign", "--verify", "--deep", "--strict", "-R="+windowReq, m.fresh); err != nil {
			return err
		}
		if err := command("/usr/bin/codesign", "--verify", "--strict", "-R="+serviceReq, svc); err != nil {
			return err
		}
	}
	out, err := exec.Command(svc, "version").Output()
	if err != nil {
		return fmt.Errorf("the new service does not run: %w", err)
	}
	if v := strings.TrimSpace(string(out)); v != version {
		return fmt.Errorf("the app inside is %s, not %s", v, version)
	}
	if err := copyFile(svc, m.freshSvc); err != nil {
		return err
	}
	if err := copyFile(helperPath, m.keptSvc); err != nil {
		return err
	}
	// Whoever could replace the app themselves still can.
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("the app has no owner")
	}
	return command("/usr/sbin/chown", "-R", "-h", fmt.Sprintf("%d:%d", st.Uid, st.Gid), m.fresh)
}

// windows gives the app's window processes and whose they are.
func (m *machine) windows() map[int]int {
	out, err := exec.Command("/bin/ps", "-axo", "pid=,uid=,comm=").Output()
	if err != nil {
		return nil
	}
	return windowsIn(string(out), filepath.Join(m.app, "Contents/MacOS/Farvater"))
}

func windowsIn(ps, program string) map[int]int {
	found := map[int]int{}
	for _, line := range strings.Split(ps, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || !strings.HasSuffix(line, " "+program) {
			continue
		}
		pid, e1 := strconv.Atoi(f[0])
		uid, e2 := strconv.Atoi(f[1])
		if e1 == nil && e2 == nil {
			found[pid] = uid
		}
	}
	return found
}

func (m *machine) Windows() []int {
	var out []int
	seen := map[int]bool{}
	for _, uid := range m.windows() {
		if !seen[uid] {
			seen[uid] = true
			out = append(out, uid)
		}
	}
	return out
}

func (m *machine) closeWindows() {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		for pid := range m.windows() {
			_ = syscall.Kill(pid, sig)
		}
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			if len(m.windows()) == 0 {
				return
			}
		}
	}
}

// Install: each step is a rename or a whole new file, and Prepare has seen the
// new service run, so after a power cut there is one to start and to call
// Recover.
func (m *machine) Install(string) error {
	m.closeWindows()
	if err := os.Rename(m.app, m.kept); err != nil {
		return err
	}
	if err := os.Rename(m.fresh, m.app); err != nil {
		return err
	}
	return command(m.freshSvc, "install", m.app)
}

func (m *machine) Open(who []int) (n int, failed error) {
	for _, uid := range who {
		id := strconv.Itoa(uid)
		if err := command("/bin/launchctl", "asuser", id, "/usr/bin/sudo", "-n", "-u", "#"+id, "/usr/bin/open", m.app); err != nil {
			m.logf("update: the window of user %d: %v", uid, err)
			// Whoever has the Dock is still signed in.
			if command("/usr/bin/pgrep", "-u", id, "-x", "Dock") == nil {
				failed = err
			}
			continue
		}
		n++
	}
	return n, failed
}

func (m *machine) Ask() (string, selfupdate.Status, error) { return askService() }

func (m *machine) Restore() error {
	if _, err := os.Stat(m.keptSvc); os.IsNotExist(err) {
		return selfupdate.ErrNoWayBack
	} else if err != nil {
		return err
	}
	m.closeWindows()
	if _, err := os.Lstat(m.kept); err == nil {
		if err := os.RemoveAll(m.app); err != nil {
			return err
		}
		if err := os.Rename(m.kept, m.app); err != nil {
			return err
		}
	}
	return command(m.keptSvc, "install", m.app)
}

func (m *machine) Clean() {
	if _, err := os.Stat(filepath.Join(m.mount, "Farvater.app")); err == nil {
		_ = command("/usr/bin/hdiutil", "detach", "-force", m.mount)
	}
	for _, p := range []string{m.fresh, m.freshSvc, m.kept, m.keptSvc} {
		_ = os.RemoveAll(p)
	}
	_ = os.Remove(m.mount) // only when nothing is mounted there
}
