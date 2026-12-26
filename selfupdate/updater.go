package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tsyrenov1987/farvater-core/wire"
)

const (
	firstCheck = time.Minute // after the service started: the connection comes first
	everyCheck = 6 * time.Hour
	retryAfter = 30 * time.Minute
	// stall: a download that brings nothing for this long is given up; the
	// next attempt goes on from where it stopped.
	stall = time.Minute
	// giveUp: a version not downloaded for this long is reported Failed, so
	// that the window offers it by hand. The attempts go on.
	giveUp = 24 * time.Hour
)

// What the window sees (Status.State).
const (
	None        = "none"        // nothing newer, or this copy cannot update itself
	Downloading = "downloading" // or waiting to try again
	Ready       = "ready"
	Installing  = "installing"
	Failed      = "failed" // it was put in place, did not work and was taken back; or it does not download
)

// Status answers the window.
type Status struct {
	OK      bool   `json:"ok"`
	State   string `json:"state"`
	Version string `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
	// Auto: this copy can update itself.
	Auto bool `json:"auto"`
	// Window: a window has talked to this service since it started. The
	// process that put this version in place asks it.
	Window bool `json:"window"`
}

// Config is what the service knows of itself.
type Config struct {
	Dir      string // the updates' own folder; only the machine and administrators may write there
	Version  string // the running one
	Platform string // the key in Manifest.Files; "" when this copy cannot update itself
	App      string // where the app is: the folder on Windows, the bundle on a Mac
	Spec     string
	// Start runs the program at path with args so that it outlives this
	// service; the function it returns waits for its end.
	Start func(path string, args ...string) (wait func() error, err error)
	Logf  func(string, ...any)
}

// Updater finds, downloads and hands over the next version.
type Updater struct {
	c    Config
	spec spec

	mu     sync.Mutex
	state  string
	next   *Manifest
	window bool
	err    string

	checking sync.Mutex // held by the one Check at work; guards the rest
	// late: the version that is not coming down, and since when.
	late      string
	lateSince time.Time
	// blindSince: no manifest has been read since then.
	blindSince time.Time
}

// New prepares the updater; Loop does the work.
func New(c Config) *Updater {
	u := &Updater{c: c, state: None}
	if s, ok := parseSpec(c.Spec); ok && c.Platform != "" && c.App != "" && versionForm.MatchString(c.Version) {
		u.spec = s
	}
	return u
}

func (u *Updater) enabled() bool { return u.spec.key != nil }

// SawWindow is called when the window asks for the connection's state.
func (u *Updater) SawWindow() {
	u.mu.Lock()
	u.window = true
	u.mu.Unlock()
}

// Status is what the window and the installing process read.
func (u *Updater) Status() Status {
	u.mu.Lock()
	defer u.mu.Unlock()
	s := Status{OK: true, State: u.state, Auto: u.enabled(), Window: u.window, Error: u.err}
	if u.next != nil {
		s.Version = u.next.Version
	}
	return s
}

// set also removes the downloads other than keep. It does nothing, and says
// so, once the installing process has the job: only its end changes that.
func (u *Updater) set(state string, m *Manifest, err error, keep string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.state == Installing {
		return false
	}
	u.state, u.next, u.err = state, m, ""
	if err != nil {
		u.err = err.Error()
	}
	u.clean(keep)
	return true
}

// blind reports that no manifest is read. What is known of the next version,
// and the part of it that is here, stay.
func (u *Updater) blind(err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.state == None || u.state == Downloading {
		u.state, u.err = Failed, err.Error()
	}
}

// Loop looks for a newer version until ctx ends.
func (u *Updater) Loop(ctx context.Context) {
	if !u.enabled() {
		return
	}
	wait := firstCheck
	for {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		wait = everyCheck
		if err := u.Check(ctx); err != nil {
			u.c.Logf("update: %v", err)
			wait = retryAfter
		}
	}
}

// Recover hands an installation cut short (the power went) back to the
// process that ends it. The service calls it as soon as its folder is locked:
// what comes after may be what does not work in this version. When that
// process is still at work, the new one finds its lock taken and leaves.
func (u *Updater) Recover() {
	if _, err := os.Stat(filepath.Join(u.c.Dir, jobFile)); err != nil {
		return
	}
	program := filepath.Join(u.c.Dir, UpdaterName)
	if _, err := os.Stat(program); err != nil {
		if exe, err := os.Executable(); err == nil {
			_ = copyFile(exe, program, 0o700) // Start reports it
		}
	}
	wait, err := u.c.Start(program, RecoverCommand, u.c.Dir)
	if err != nil {
		u.c.Logf("update: cannot finish the last one: %v", err)
		return
	}
	go func() { _ = wait() }()
}

var errBusy = errors.New("another check is at it")

// Check looks once, and downloads what it finds.
func (u *Updater) Check(ctx context.Context) error {
	if !u.enabled() {
		return nil
	}
	if !u.checking.TryLock() {
		return errBusy
	}
	defer u.checking.Unlock()
	if u.Status().State == Installing {
		return nil
	}
	m, err := u.manifest(ctx)
	if err != nil {
		if u.blindSince.IsZero() {
			u.blindSince = time.Now()
		}
		if time.Since(u.blindSince) > giveUp {
			u.blind(err)
		}
		return err
	}
	u.blindSince = time.Time{}
	f, ok := m.Files[u.c.Platform]
	if !ok || !Newer(m.Version, u.c.Version) {
		u.set(None, nil, nil, "")
		return nil
	}
	if r := readResult(u.c.Dir); r.bars(m.Version, f) {
		u.set(Failed, m, errors.New(r.Error), "")
		return nil
	}
	path := u.file(f)
	keep := filepath.Base(path)
	if checkFile(path, f) == nil {
		u.set(Ready, m, nil, keep)
		return nil
	}
	state, why := Downloading, error(nil)
	if u.overdue(m.Version, time.Now()) {
		state, why = Failed, errors.New("it does not download")
	}
	if !u.set(state, m, why, keep) {
		return nil
	}
	var last error
	for _, url := range f.URLs {
		if last = u.download(ctx, url, path, f); last == nil {
			u.c.Logf("update: %s is ready", m.Version)
			u.set(Ready, m, nil, keep)
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return fmt.Errorf("download %s: %w", m.Version, last)
}

func (u *Updater) overdue(version string, now time.Time) bool {
	if u.late != version {
		u.late, u.lateSince = version, now
	}
	return now.Sub(u.lateSince) > giveUp
}

// The file is named by its digest: another build under the same version is
// another file.
func (u *Updater) file(f File) string {
	return filepath.Join(u.c.Dir, "setup-"+strings.ToLower(f.SHA256[:16])+setupExt)
}

// clean removes downloads other than keep.
func (u *Updater) clean(keep string) {
	old, _ := filepath.Glob(filepath.Join(u.c.Dir, "setup-*"))
	for _, p := range old {
		if b := filepath.Base(p); keep == "" || (b != keep && b != keep+".part") {
			_ = os.Remove(p)
		}
	}
}

func (u *Updater) manifest(ctx context.Context) (*Manifest, error) {
	var last error
	for _, url := range u.spec.urls {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		m, err := u.manifestAt(ctx, url)
		cancel()
		if err == nil {
			return m, nil
		}
		last = err
	}
	return nil, fmt.Errorf("manifest: %w", last)
}

func (u *Updater) manifestAt(ctx context.Context, url string) (*Manifest, error) {
	resp, err := get(ctx, url, 0)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	return Verify(string(b), u.spec.key)
}

func get(ctx context.Context, url string, from int64) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if from > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", from))
	}
	return (&http.Client{Transport: &wire.BrowserTransport{}}).Do(req)
}

// download brings url into path, going on from what an earlier attempt left.
func (u *Updater) download(ctx context.Context, url, path string, f File) error {
	if err := os.MkdirAll(u.c.Dir, 0o700); err != nil {
		return err
	}
	part := path + ".part"
	var have int64
	if fi, err := os.Stat(part); err == nil {
		have = fi.Size()
	}
	if have >= f.Size {
		have = 0
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	dog := time.AfterFunc(stall, cancel)
	defer dog.Stop()
	resp, err := get(ctx, url, have)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	flags := os.O_CREATE | os.O_WRONLY
	switch {
	case resp.StatusCode == http.StatusPartialContent && have > 0 &&
		strings.HasPrefix(resp.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", have)):
		flags |= os.O_APPEND
	case resp.StatusCode == http.StatusOK:
		have, flags = 0, flags|os.O_TRUNC
	case resp.StatusCode == http.StatusPartialContent, resp.StatusCode == http.StatusRequestedRangeNotSatisfiable:
		_ = os.Remove(part) // it does not go on from here: from the start next time
		return fmt.Errorf("HTTP %d %q", resp.StatusCode, resp.Header.Get("Content-Range"))
	default:
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	out, err := os.OpenFile(part, flags, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, &watched{r: io.LimitReader(resp.Body, f.Size-have+1), dog: dog})
	if e := out.Sync(); err == nil {
		err = e
	}
	if e := out.Close(); err == nil {
		err = e
	}
	if err == nil && have+n < f.Size {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return err // the part stays for the next attempt
	}
	if err := checkFile(part, f); err != nil {
		_ = os.Remove(part)
		return err
	}
	return os.Rename(part, path)
}

type watched struct {
	r   io.Reader
	dog *time.Timer
}

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	if n > 0 {
		w.dog.Reset(stall)
	}
	return n, err
}

func checkFile(path string, f File) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	h := sha256.New()
	n, err := io.Copy(h, in)
	if err != nil {
		return err
	}
	if n != f.Size || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), f.SHA256) {
		return errors.New("the file is not the one the manifest names")
	}
	return nil
}

// Apply starts putting the downloaded version in place. The service is
// stopped and replaced soon after it returns.
func (u *Updater) Apply() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.state != Ready {
		return errors.New("no update is ready")
	}
	if pending(u.c.Dir, u.c.Logf) {
		// Its copy to go back to may be the only whole one.
		u.Recover()
		return errors.New("the last installation is not finished yet")
	}
	f := u.next.Files[u.c.Platform]
	j := job{Version: u.next.Version, File: u.file(f), Want: f, App: u.c.App, From: u.c.Version, Phase: preparing}
	if err := u.hand(j); err != nil {
		u.c.Logf("update: %v", err)
		return err
	}
	u.c.Logf("update: installing %s", j.Version)
	u.state = Installing
	return nil
}

// hand gives the job to a copy of this program. Called with mu held.
func (u *Updater) hand(j job) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	to := filepath.Join(u.c.Dir, UpdaterName)
	if err := copyFile(exe, to, 0o700); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(u.c.Dir, jobFile), j); err != nil {
		return err
	}
	wait, err := u.c.Start(to, RunCommand, u.c.Dir)
	if err != nil {
		_ = os.Remove(filepath.Join(u.c.Dir, jobFile))
		return err
	}
	go func() {
		// Seen only when this service is still the one: nothing was replaced.
		err := wait()
		u.mu.Lock()
		defer u.mu.Unlock()
		u.state, u.err = Failed, "the update did not start"
		if err != nil {
			u.err = err.Error()
		}
		if r := readResult(u.c.Dir); r != nil && r.Version == j.Version && r.Error != "" {
			u.err = r.Error
		}
		u.c.Logf("update: %s was not installed: %s", j.Version, u.err)
	}()
	return nil
}

func copyFile(from, to string, mode os.FileMode) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	// A new file, not the old one written over: a Mac kills a program whose
	// signed file changed under it.
	tmp := to + ".new"
	_ = os.Remove(tmp)
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if e := out.Close(); err == nil {
		err = e
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, to)
}

func writeJSON(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path+".tmp", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	// On the disk before it takes the name: the power may go at any moment.
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}
