package main

import (
	"os"
	"path/filepath"
	"testing"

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
	os.WriteFile(p, []byte("k1.test bnd\n"), 0o600)
	if _, err := readWhiteHosts(p); err == nil {
		t.Fatal("a bad line passed")
	}
}
