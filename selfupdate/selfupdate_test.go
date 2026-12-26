package selfupdate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func signed(t *testing.T, k *ecdsa.PrivateKey, m any) string {
	t.Helper()
	b, _ := json.Marshal(m)
	h := sha256.Sum256(b)
	sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func specFor(t *testing.T, k *ecdsa.PrivateKey, url string) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return "url=" + url + ",key=" + base64.StdEncoding.EncodeToString(der)
}

func fileOf(body []byte, urls ...string) File {
	h := sha256.Sum256(body)
	return File{URLs: urls, Size: int64(len(body)), SHA256: hex.EncodeToString(h[:])}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"1.0.50", "1.0.49", true}, {"1.1", "1.0.99", true}, {"1.0.49", "1.0.49", false}, {"1.0.48", "1.0.49", false},
		{"1.0.10", "1.0.9", true}, {"1.0", "1.0.0", false}, {"dev", "1.0.0", false}, {"1.0.50", "dev", false}, {"1.0.x", "1.0.0", false},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func TestVerify(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	good := Manifest{Version: "1.0.50", Files: map[string]File{"win": fileOf([]byte("x"), "https://a.example/x")}}
	blob := signed(t, k, good)
	if m, err := Verify(blob+"\n", &k.PublicKey); err != nil || m.Version != "1.0.50" {
		t.Fatalf("%v %v", m, err)
	}
	evil := good
	evil.Version = "9.9.9"
	b, _ := json.Marshal(evil)
	_, sig, _ := strings.Cut(blob, ".")
	short := good
	short.Files = map[string]File{"win": {URLs: []string{"https://a.example/x"}, Size: 1, SHA256: "abcd"}}
	for name, s := range map[string]string{
		"other key": signed(t, other, good), "tampered": base64.RawURLEncoding.EncodeToString(b) + "." + sig,
		"empty": "", "no signature": base64.RawURLEncoding.EncodeToString(b) + ".", "short digest": signed(t, k, short),
		"version": signed(t, k, Manifest{Version: "../../x"}), "a page": "<html>",
	} {
		if m, err := Verify(s, &k.PublicKey); err == nil {
			t.Errorf("%s: taken: %+v", name, m)
		}
	}
}

type site struct {
	manifest string
	body     []byte
	cut      int // bytes after which the first download breaks
	ranges   []string
	busy     bool
}

func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/manifest" {
		_, _ = w.Write([]byte(s.manifest))
		return
	}
	if s.busy {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	s.ranges = append(s.ranges, r.Header.Get("Range"))
	if s.cut > 0 {
		n := s.cut
		s.cut = 0
		w.Header().Set("Content-Length", "1000000")
		_, _ = w.Write(s.body[:n])
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	http.ServeContent(w, r, "f", time.Time{}, strings.NewReader(string(s.body)))
}

func newTest(t *testing.T, version string, body []byte) (*Updater, *site, *ecdsa.PrivateKey) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s := &site{body: body}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	s.manifest = signed(t, k, Manifest{Version: version, Files: map[string]File{"win": fileOf(body, srv.URL+"/f")}})
	u := New(Config{Dir: filepath.Join(t.TempDir(), "update"), Version: "1.0.49", Platform: "win", App: "/app", Spec: specFor(t, k, srv.URL+"/manifest"),
		Start: func(string, ...string) (func() error, error) { return nil, errors.New("no process here") }, Logf: t.Logf})
	return u, s, k
}

func TestCheckDownloadsAndResumes(t *testing.T) {
	body := []byte(strings.Repeat("0123456789", 5000))
	u, s, _ := newTest(t, "1.0.50", body)
	s.cut = 20000
	if err := u.Check(context.Background()); err == nil {
		t.Fatal("a broken download passed")
	}
	if st := u.Status(); st.State != Downloading || st.Version != "1.0.50" {
		t.Fatalf("%+v", st)
	}
	if err := u.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := u.Status(); st.State != Ready {
		t.Fatalf("%+v", st)
	}
	if len(s.ranges) != 2 || !strings.HasPrefix(s.ranges[1], "bytes=") {
		t.Fatalf("did not go on: %q", s.ranges)
	}
	// What is there already is not fetched again.
	if err := u.Check(context.Background()); err != nil || len(s.ranges) != 2 {
		t.Fatalf("%v %q", err, s.ranges)
	}
}

func TestCheckRefusesAnotherFile(t *testing.T) {
	u, s, _ := newTest(t, "1.0.50", []byte("the real one"))
	s.body = []byte("another one!")
	if err := u.Check(context.Background()); err == nil {
		t.Fatal("taken")
	}
	if left, _ := filepath.Glob(filepath.Join(u.c.Dir, "setup-*")); len(left) != 0 || u.Apply() == nil {
		t.Fatalf("left %q", left)
	}
}

func TestDownloadThatNeverComes(t *testing.T) {
	u, s, _ := newTest(t, "1.0.50", []byte("the real one"))
	s.body = []byte("another one!")
	_ = u.Check(context.Background())
	u.lateSince = u.lateSince.Add(-giveUp - time.Minute)
	if err := u.Check(context.Background()); err == nil || u.Status().State != Failed {
		t.Fatalf("%v %+v", err, u.Status())
	}
	s.body = []byte("the real one")
	if err := u.Check(context.Background()); err != nil || u.Status().State != Ready {
		t.Fatalf("%v %+v", err, u.Status())
	}
}

func TestCheckNothingNewer(t *testing.T) {
	for _, v := range []string{"1.0.49", "1.0.48"} {
		u, s, _ := newTest(t, v, []byte("x"))
		if err := u.Check(context.Background()); err != nil || u.Status().State != None || len(s.ranges) != 0 {
			t.Fatalf("%s: %v %+v %q", v, err, u.Status(), s.ranges)
		}
	}
}

func TestCheckAfterFailure(t *testing.T) {
	u, s, k := newTest(t, "1.0.50", []byte("x"))
	if err := writeJSON(filepath.Join(u.c.Dir, resultFile), result{Version: "1.0.50", Error: "the new window"}); err != nil {
		t.Fatal(err)
	}
	if err := u.Check(context.Background()); err != nil || u.Status().State != Failed || len(s.ranges) != 0 {
		t.Fatalf("%v %+v", err, u.Status())
	}
	// The version after it is tried.
	f := fileOf(s.body, strings.TrimSuffix(u.spec.urls[0], "/manifest")+"/f")
	s.manifest = signed(t, k, Manifest{Version: "1.0.51", Files: map[string]File{"win": f}})
	if err := u.Check(context.Background()); err != nil || u.Status().State != Ready {
		t.Fatalf("%v %+v", err, u.Status())
	}
}

func TestApplyWhoseProcessDoesNotStart(t *testing.T) {
	u, _, _ := newTest(t, "1.0.50", []byte("x"))
	if err := u.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if u.Apply() == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(filepath.Join(u.c.Dir, jobFile)); err == nil || u.Status().State != Ready {
		t.Fatalf("job left, or not offered again: %+v", u.Status())
	}
}

func TestApplyOnce(t *testing.T) {
	u, _, _ := newTest(t, "1.0.50", []byte("x"))
	end := make(chan struct{})
	u.c.Start = func(string, ...string) (func() error, error) {
		return func() error { <-end; return nil }, nil
	}
	if err := u.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := u.Apply(); err != nil {
		t.Fatal(err)
	}
	if u.Apply() == nil {
		t.Fatal("twice")
	}
	close(end)
	for i := 0; u.Status().State != Failed; i++ {
		if i > 200 {
			t.Fatalf("%+v", u.Status())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// fake is a machine whose steps may be told to fail.
type fake struct {
	calls                     []string
	prepare, install, restore error
	version                   string
	windows                   []int
	comes                     bool
	out                       bool // everybody has signed out
}

func (f *fake) say(s string)                 { f.calls = append(f.calls, s) }
func (f *fake) Prepare(string, string) error { f.say("prepare"); return f.prepare }
func (f *fake) Windows() []int               { return f.windows }
func (f *fake) Install(string) error         { f.say("install"); return f.install }
func (f *fake) Open(who []int) (int, error) {
	f.say("open")
	if f.out {
		return 0, nil
	}
	return len(who), nil
}
func (f *fake) Ask() (string, Status, error) { return f.version, Status{Window: f.comes}, nil }
func (f *fake) Restore() error               { f.say("restore"); return f.restore }
func (f *fake) Clean()                       { f.say("clean") }

func TestRun(t *testing.T) {
	s, w, a := serviceWait, windowWait, askEvery
	serviceWait, windowWait, askEvery = 30*time.Millisecond, 30*time.Millisecond, time.Millisecond
	t.Cleanup(func() { serviceWait, windowWait, askEvery = s, w, a })
	boom := errors.New("boom")
	for name, c := range map[string]struct {
		m     fake
		phase string
		steps string
		ok    bool
		kept  bool // the job stays for the next start
	}{
		"works":                {fake{version: "1.0.50", windows: []int{1}, comes: true}, preparing, "prepare install open clean", true, false},
		"nobody's window":      {fake{version: "1.0.50"}, preparing, "prepare install open clean", true, false},
		"signed out meanwhile": {fake{version: "1.0.50", windows: []int{1}, out: true}, preparing, "prepare install open clean", true, false},
		"not prepared":         {fake{prepare: boom}, preparing, "prepare clean", false, false},
		"installer failed":     {fake{install: boom}, preparing, "prepare install restore open clean", false, false},
		"old service answers":  {fake{version: "1.0.49"}, preparing, "prepare install restore open clean", false, false},
		"window does not come": {fake{version: "1.0.50", windows: []int{1}}, preparing, "prepare install open restore open clean", false, false},
		"cut short, checked":   {fake{version: "1.0.50"}, checking, "open clean", true, false},
		"cut short, and bad":   {fake{version: "1.0.49"}, checking, "restore open clean", false, false},
		"going back cut short": {fake{version: "1.0.50"}, restoring, "restore open clean", false, false},
		"no way back":          {fake{install: boom, restore: ErrNoWayBack}, preparing, "prepare install restore open clean", false, false},
		"cut short":            {fake{}, installing, "restore open clean", false, false},
		"cannot be taken back": {fake{install: boom, restore: boom}, preparing, "prepare install restore", false, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "setup-1")
			_ = os.WriteFile(file, []byte("x"), 0o600)
			_ = writeJSON(filepath.Join(dir, jobFile), job{Version: "1.0.50", From: "1.0.49", File: file, Want: fileOf([]byte("x"), "u"), Phase: c.phase})
			m := c.m
			err := Run(dir, func(string) Machine { return &m }, t.Logf)
			if got := strings.Join(m.calls, " "); got != c.steps {
				t.Errorf("steps %q, want %q", got, c.steps)
			}
			if r := readResult(dir); (err == nil) != c.ok || r == nil || r.OK != c.ok || r.Version != "1.0.50" {
				t.Errorf("err %v, result %+v", err, r)
			}
			if _, err := os.Stat(filepath.Join(dir, jobFile)); (err == nil) != c.kept {
				t.Errorf("job left: %v", err == nil)
			}
		})
	}
}

func TestWhatBarsAVersion(t *testing.T) {
	f, other := fileOf([]byte("x"), "u"), fileOf([]byte("y"), "u")
	boom := errors.New("boom")
	for name, c := range map[string]struct {
		phase string
		why   error
		f     File
		bars  bool
	}{
		"no room":            {preparing, boom, f, false},
		"power went":         {installing, errCut, f, false},
		"did not work":       {installing, boom, f, true},
		"another build":      {checking, boom, other, false},
		"put in place, fine": {checking, nil, f, false},
	} {
		r := resultOf(job{Version: "1.0.50", Want: f, Phase: c.phase}, c.why)
		if r.bars("1.0.50", c.f) != c.bars {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestManifestNeverRead(t *testing.T) {
	u, s, _ := newTest(t, "1.0.50", []byte("x"))
	good := s.manifest
	s.manifest = "not one"
	if err := u.Check(context.Background()); err == nil || u.Status().State != None {
		t.Fatalf("%v %+v", err, u.Status())
	}
	u.blindSince = u.blindSince.Add(-giveUp - time.Minute)
	part := u.file(fileOf([]byte("x"), "")) + ".part"
	_ = os.MkdirAll(u.c.Dir, 0o700)
	_ = os.WriteFile(part, []byte("0"), 0o600)
	if err := u.Check(context.Background()); err == nil || u.Status().State != Failed || u.Status().Version != "" {
		t.Fatalf("%v %+v", err, u.Status())
	}
	if _, err := os.Stat(part); err != nil {
		t.Fatal("what was downloaded is gone")
	}
	s.manifest = good
	if err := u.Check(context.Background()); err != nil || u.Status().State != Ready || !u.Status().Auto {
		t.Fatalf("%v %+v", err, u.Status())
	}
}

// What is being installed is not touched by a Check begun before it.
func TestCheckLeavesTheInstallerAlone(t *testing.T) {
	u, _, _ := newTest(t, "1.0.50", []byte("x"))
	if err := u.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	u.state = Installing
	if u.set(None, nil, nil, "") || u.Status().State != Installing {
		t.Fatal("changed")
	}
	if left, _ := filepath.Glob(filepath.Join(u.c.Dir, "setup-*")); len(left) != 1 {
		t.Fatalf("left %q", left)
	}
	u.checking.Lock() // one at a time
	u.state = Ready
	if err := u.Check(context.Background()); err != errBusy {
		t.Fatal(err)
	}
}

// The copy the last job is to go back to is not made anew under it.
func TestApplyWaitsForTheLastJob(t *testing.T) {
	u, _, _ := newTest(t, "1.0.50", []byte("x"))
	var ran []string
	u.c.Start = func(_ string, args ...string) (func() error, error) {
		ran = append(ran, args[0])
		return func() error { return nil }, nil
	}
	if err := u.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = writeJSON(filepath.Join(u.c.Dir, jobFile), job{Version: "1.0.50", Phase: restoring})
	if u.Apply() == nil || strings.Join(ran, " ") != RecoverCommand {
		t.Fatalf("ran %q", ran)
	}
	// One that has not touched the app is in nobody's way.
	_ = writeJSON(filepath.Join(u.c.Dir, jobFile), job{Version: "1.0.50", Phase: preparing})
	if err := u.Apply(); err != nil {
		t.Fatal(err)
	}
}

func TestByHand(t *testing.T) {
	w, a := handWait, askEvery
	handWait, askEvery = 30*time.Millisecond, time.Millisecond
	t.Cleanup(func() { handWait, askEvery = w, a })
	boom := errors.New("boom")
	ok, bad := func(error) error { return nil }, func(error) error { return boom }
	for name, c := range map[string]struct {
		job, busy, ends bool // ends: the installing process can be ended
		works           func(error) error
		did, left       bool
	}{
		"no job":              {false, false, false, bad, true, false},
		"worked":              {true, false, false, ok, true, false},
		"did not work":        {true, false, false, bad, true, true},
		"update under way":    {true, true, true, ok, true, false},
		"update does not end": {true, true, false, ok, false, true},
	} {
		dir := t.TempDir()
		path := filepath.Join(dir, jobFile)
		if c.job {
			_ = writeJSON(path, job{Version: "1.0.50", Phase: restoring})
		}
		release := func() {}
		if c.busy {
			release, _ = lock(filepath.Join(dir, lockFile))
		}
		m, did, on := &fake{}, false, false
		err := ByHand(dir, func(string) Machine { return m }, t.Logf, Hand{
			Do: func() error {
				did = true
				if c.job { // the service that starts now calls it
					_ = Recover(dir, func(string) Machine { return m }, t.Logf)
				}
				return nil
			},
			Works: c.works,
			GoOn: func() {
				r, err := lock(filepath.Join(dir, lockFile))
				if err != nil {
					t.Errorf("%s: %v", name, err)
					return
				}
				r()
				on = true
			},
			EndOther: func() {
				if c.ends {
					release()
				}
			},
		})
		if !c.ends {
			release() // Windows does not remove an open file
		}
		_, e := os.Stat(path)
		if did != c.did || (err == nil) != (c.did && !c.left) || (e == nil) != c.left || on != (c.did && c.left) {
			t.Errorf("%s: done %v, %v, job left %v, goes on %v", name, did, err, e == nil, on)
		}
		want := ""
		if c.job && !c.left {
			want = "clean"
		}
		if got := strings.Join(m.calls, " "); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestBrokenJobIsInNobodysWay(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, jobFile), []byte("{"), 0o600)
	if pending(dir, t.Logf) {
		t.Fatal("pending")
	}
}

func TestBusySiteKeepsThePart(t *testing.T) {
	u, s, _ := newTest(t, "1.0.50", []byte("x"))
	s.busy = true
	f := fileOf([]byte("0123456789"), "")
	path := u.file(f)
	_ = os.MkdirAll(u.c.Dir, 0o700)
	_ = os.WriteFile(path+".part", []byte("01234"), 0o600)
	url := strings.TrimSuffix(u.spec.urls[0], "/manifest") + "/f"
	if err := u.download(context.Background(), url, path, f); err == nil {
		t.Fatal("taken")
	}
	if b, _ := os.ReadFile(path + ".part"); string(b) != "01234" {
		t.Fatalf("part %q", b)
	}
}

func TestRunRefusesAChangedFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "setup-1")
	_ = os.WriteFile(file, []byte("y"), 0o600)
	_ = writeJSON(filepath.Join(dir, jobFile), job{Version: "1.0.50", File: file, Want: fileOf([]byte("x"), "u"), Phase: preparing})
	m := &fake{}
	if err := Run(dir, func(string) Machine { return m }, t.Logf); err == nil || strings.Join(m.calls, " ") != "clean" {
		t.Fatalf("%v %q", err, m.calls)
	}
}

func TestRecover(t *testing.T) {
	dir := t.TempDir()
	put := func(phase string) { _ = writeJSON(filepath.Join(dir, jobFile), job{Version: "1.0.50", Phase: phase}) }
	run := func() string {
		m := &fake{}
		_ = Recover(dir, func(string) Machine { return m }, t.Logf)
		return strings.Join(m.calls, " ")
	}
	put(installing)
	release, err := lock(filepath.Join(dir, lockFile))
	if err != nil {
		t.Fatal(err)
	}
	if got := run(); got != "" {
		t.Fatalf("while another is at it: %q", got)
	}
	release()
	if got := run(); got != "restore open clean" {
		t.Fatalf("%q", got)
	}
	if got := run(); got != "clean" {
		t.Fatalf("with no job: %q", got)
	}
	_ = os.Remove(filepath.Join(dir, resultFile))
	put(preparing)
	if got := run(); got != "clean" || readResult(dir) != nil {
		t.Fatalf("%q %+v", got, readResult(dir))
	}
}

// Going back that fails is gone on with, never taken for a success, and what
// was learnt of the version stays.
func TestGoingBackTakesSeveralStarts(t *testing.T) {
	s, w, a := serviceWait, windowWait, askEvery
	serviceWait, windowWait, askEvery = 30*time.Millisecond, 30*time.Millisecond, time.Millisecond
	t.Cleanup(func() { serviceWait, windowWait, askEvery = s, w, a })
	for name, c := range map[string]struct {
		first fake
		phase string
		again bool
	}{
		"did not work":      {fake{version: "1.0.50", windows: []int{1}}, preparing, false},
		"was not installed": {fake{install: errors.New("boom")}, preparing, false},
		"nobody to see it":  {fake{version: "1.0.50", out: true}, checking, true},
	} {
		dir := t.TempDir()
		file := filepath.Join(dir, "setup-1")
		_ = os.WriteFile(file, []byte("x"), 0o600)
		_ = writeJSON(filepath.Join(dir, jobFile), job{Version: "1.0.50", File: file, Want: fileOf([]byte("x"), "u"), Phase: c.phase, Windows: []int{1}})
		m := c.first
		m.restore = errors.New("busy")
		_ = Run(dir, func(string) Machine { return &m }, t.Logf)
		why := readResult(dir)
		m = fake{version: "1.0.50", out: true}
		_ = Recover(dir, func(string) Machine { return &m }, t.Logf)
		if got := strings.Join(m.calls, " "); got != "restore open clean" {
			t.Errorf("%s: %q", name, got)
		}
		if r := readResult(dir); r == nil || why == nil || *r != *why || r.OK || r.Again != c.again {
			t.Errorf("%s: %+v, then %+v", name, why, r)
		}
	}
}
