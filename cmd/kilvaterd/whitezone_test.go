package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadWhiteZone(t *testing.T) {
	p := filepath.Join(t.TempDir(), "n")
	if z, err := readWhiteZone(p); err != nil || len(z.Mobile) != 0 || z.RefuseHome || z.RefuseOpen {
		t.Fatal("a missing file must refuse no one", z, err)
	}
	os.WriteFile(p, []byte("# c\n100.64.0.0/16 # MTS\n\nrefuse  home\n"), 0o600)
	z, err := readWhiteZone(p)
	if err != nil || len(z.Mobile) != 1 || !z.Mobile[netip.MustParsePrefix("100.64.0.0/16")] || !z.RefuseHome || z.RefuseOpen {
		t.Fatal(z, err)
	}
	for _, bad := range []string{"refuse home\n", "refuse all\n100.64.0.0/16\n", "100.64.0.1/16\n", "0.0.0.0/0\n", "2001:db8::/32\n", "100.64.0.0/16 1;\n"} {
		os.WriteFile(p, []byte(bad), 0o600)
		if _, err := readWhiteZone(p); err == nil {
			t.Errorf("a bad file passed: %q", bad)
		}
	}
}

func TestReadWhiteOpen(t *testing.T) {
	p, now := filepath.Join(t.TempDir(), "o"), time.Now()
	if o := readWhiteOpen(p, now); len(o.Addrs)+len(o.Keys) != 0 {
		t.Fatal("a missing file named someone", o)
	}
	os.WriteFile(p, []byte("192.0.2.1\njunk\n2001:db8::1\nkey ab12\n"), 0o600)
	if o := readWhiteOpen(p, now); len(o.Addrs) != 2 || !o.Addrs[netip.MustParseAddr("192.0.2.1")] || len(o.Keys) != 1 || !o.Keys["ab12"] {
		t.Fatal(o)
	}
	if o := readWhiteOpen(p, now.Add(2*whiteOpenStale)); len(o.Addrs)+len(o.Keys) != 0 {
		t.Fatal("a stale file named someone", o)
	}
}
