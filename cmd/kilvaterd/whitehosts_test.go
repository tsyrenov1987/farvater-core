package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

func TestReadWhiteHosts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w")
	if h, err := readWhiteHosts(p); err != nil || len(h) != 0 {
		t.Fatal("a missing file must mean no hosts", h, err)
	}
	os.WriteFile(p, []byte("# c\nST7.test  # yandex\n\nk1.test bond\n"), 0o600)
	h, err := readWhiteHosts(p)
	if err != nil || len(h) != 2 || h["st7.test"] != kilvater.WhiteAlways || h["k1.test"] != kilvater.WhiteInBond {
		t.Fatal(h, err)
	}
	os.WriteFile(p, []byte("st7.test:443\n"), 0o600)
	if h, err := readWhiteHosts(p); err != nil || h["st7.test"] != kilvater.WhiteAlways || len(h) != 1 {
		t.Fatal("the port was not dropped", h, err)
	}
	for _, bad := range []string{"k1.test bnd\n", "https://st7.test/\n", "st7.test/path\n", "bond\n", "st7_test.x\n"} {
		os.WriteFile(p, []byte(bad), 0o600)
		if _, err := readWhiteHosts(p); err == nil {
			t.Fatalf("a bad line passed: %q", bad)
		}
	}
}

// A file broken at start counts nothing and shows it; one broken later leaves
// the hosts in place.
func TestInstallWhiteHostsBrokenFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w")
	srv := &kilvater.Server{}
	os.WriteFile(p, []byte("https://st7.test/\n"), 0o600)
	installWhiteHosts(p, srv)
	if n := srv.WhiteHostCount(); n != 0 {
		t.Fatal(n)
	}
	os.WriteFile(p, []byte("st7.test\n"), 0o600)
	srv = &kilvater.Server{}
	installWhiteHosts(p, srv)
	os.WriteFile(p, []byte("st7.test/\n"), 0o600)
	syscall.Kill(os.Getpid(), syscall.SIGHUP)
	time.Sleep(200 * time.Millisecond)
	if n := srv.WhiteHostCount(); n != 1 {
		t.Fatal(n)
	}
}

func TestReadWhiteBlocked(t *testing.T) {
	p := filepath.Join(t.TempDir(), "b")
	if k, err := readWhiteBlocked(p); err != nil || len(k) != 0 {
		t.Fatal("a missing file must block no one", k, err)
	}
	os.WriteFile(p, []byte("# c\n0123456789abcdef # why\n\n"), 0o600)
	if k, err := readWhiteBlocked(p); err != nil || len(k) != 1 || !k["0123456789abcdef"] {
		t.Fatal(k, err)
	}
	os.WriteFile(p, []byte("nothex\n"), 0o600)
	if _, err := readWhiteBlocked(p); err == nil {
		t.Fatal("a bad line passed")
	}
}

// No file, and a file that does not read, block no one; a list in force stays
// when the file breaks and goes when the file does.
func TestInstallWhiteBlockedBrokenFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "b")
	keys := func(m *kilvater.Metrics) string {
		var b strings.Builder
		m.WritePrometheus(&b)
		_, v, _ := strings.Cut(b.String(), "\nkilvater_white_blocked_keys ")
		v, _, _ = strings.Cut(v, "\n")
		return v
	}
	hup := func() {
		syscall.Kill(os.Getpid(), syscall.SIGHUP)
		time.Sleep(200 * time.Millisecond)
	}
	os.WriteFile(p, []byte("nothex\n"), 0o600)
	m := kilvater.NewMetrics(nil)
	installWhiteBlocked(p, m)
	if n := keys(m); n != "0" {
		t.Fatal("a broken file at the start blocked", n)
	}
	os.WriteFile(p, []byte("0123456789abcdef\n"), 0o600)
	hup()
	if n := keys(m); n != "1" {
		t.Fatal("the list did not load", n)
	}
	os.WriteFile(p, []byte("nothex\n"), 0o600)
	hup()
	if n := keys(m); n != "1" {
		t.Fatal("a broken file changed the list", n)
	}
	os.Remove(p)
	hup()
	if n := keys(m); n != "0" {
		t.Fatal("a missing file must block no one", n)
	}
}
