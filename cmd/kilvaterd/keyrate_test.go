package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadKeyRates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rate.txt")
	if m, err := readKeyRates(p); err != nil || len(m) != 0 {
		t.Fatalf("missing file: %v %v, want no limits", m, err)
	}
	os.WriteFile(p, []byte("# slow\n0123456789abcdef 5mbit\nfedcba9876543210  800kbit\n\n"), 0o600)
	m, err := readKeyRates(p)
	if err != nil {
		t.Fatal(err)
	}
	if m["0123456789abcdef"] != 625000 || m["fedcba9876543210"] != 100000 || len(m) != 2 {
		t.Fatalf("got %v", m)
	}
	for _, bad := range []string{"0123456789abcdef\n", "xyz 5mbit\n", "0123456789abcdef fast\n", "0123456789abcdef 10kbit\n"} {
		os.WriteFile(p, []byte(bad), 0o600)
		if _, err := readKeyRates(p); err == nil {
			t.Fatalf("%q read without error", bad)
		}
	}
}

func TestParseBitRateRefusesNaNAndHuge(t *testing.T) {
	for _, s := range []string{"NaN", "nanmbit", "Inf", "1e30", "1e30gbit"} {
		if v, err := parseBitRate(s); err == nil {
			t.Fatalf("%q parsed as %d", s, v)
		}
	}
	if v, err := parseBitRate("5mbit"); err != nil || v != 5e6 {
		t.Fatalf("5mbit: %d, %v", v, err)
	}
}
