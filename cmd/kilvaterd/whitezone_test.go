package main

import (
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

func TestReadWhiteZone(t *testing.T) {
	p := filepath.Join(t.TempDir(), "n")
	if z, err := readWhiteZone(p); err != nil || len(z.Mobile) != 0 || z.RefuseHome || z.RefuseOpen {
		t.Fatal("a missing file must refuse no one", z, err)
	}
	os.WriteFile(p, []byte("# c\n100.64.0.0/16 # MTS\n\nrefuse  home\nours 203.0.113.5\nours 2001:db8::/32\n"), 0o600)
	z, err := readWhiteZone(p)
	if err != nil || len(z.Mobile) != 1 || !z.Mobile[netip.MustParsePrefix("100.64.0.0/16")] || !z.RefuseHome || z.RefuseOpen ||
		!slices.Equal(z.Ours, []netip.Prefix{netip.MustParsePrefix("203.0.113.5/32"), netip.MustParsePrefix("2001:db8::/32")}) {
		t.Fatal(z, err)
	}
	os.WriteFile(p, []byte("100.64.0.0/16\n2001:db8::/32\nrefuse home6\n"), 0o600)
	if z, err := readWhiteZone(p); err != nil || len(z.Mobile) != 2 || z.RefuseHome || !z.RefuseHome6 {
		t.Fatal(z, err)
	}
	os.WriteFile(p, []byte("2001:db8::/32\nrefuse open\n"), 0o600)
	if z, err := readWhiteZone(p); err != nil || !z.RefuseOpen {
		t.Fatal(z, err)
	}
	for _, bad := range []string{"refuse home\n", "refuse open\n", "refuse all\n100.64.0.0/16\n", "100.64.0.1/16\n", "0.0.0.0/0\n", "ours\n", "ours 0.0.0.0/0\n", "ours relay\n", "refuse home\n2001:db8::/32\n", "refuse home6\n100.64.0.0/16\n", "2001:db8::1/32\n", "2000::/8\n", "2001:db8::/80\n", "100.64.0.0/16 1;\n"} {
		os.WriteFile(p, []byte(bad), 0o600)
		if _, err := readWhiteZone(p); err == nil {
			t.Errorf("a bad file passed: %q", bad)
		}
	}
}

func TestReadWhiteOpen(t *testing.T) {
	dir, now := filepath.Join(t.TempDir(), "o"), time.Now()
	if o, _ := readWhiteOpen(dir, now); len(o) != 0 {
		t.Fatal("a missing directory named someone", o)
	}
	if err := writeWhiteOpen(dir, "a", &kilvater.Server{}, now); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "b"), []byte("pair ab12 192.0.2.1\njunk\npair ab12\npair ab12 x\ndoor cd34\npair cd34 2001:db8::1\n"), 0o600)
	os.WriteFile(filepath.Join(dir, ".c"), []byte("pair half 192.0.2.1\n"), 0o600)
	want := map[kilvater.WhitePair]bool{{Label: "ab12", Addr: netip.MustParseAddr("192.0.2.1")}: true, {Label: "cd34", Addr: netip.MustParseAddr("2001:db8::1")}: true}
	if o, err := readWhiteOpen(dir, now); err != nil || !maps.Equal(o, want) {
		t.Fatal(o, err)
	}
	if o, _ := readWhiteOpen(dir, now.Add(2*whiteOpenStale)); len(o) != 0 {
		t.Fatal("a stale file named someone", o)
	}
}
