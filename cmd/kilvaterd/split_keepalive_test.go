package main

import (
	"testing"
	"time"
)

func TestParseSplitKeepalive(t *testing.T) {
	m, err := parseSplitKeepalive("12s, ST11.example.ru=6s,st12.example.ru=7s")
	if err != nil {
		t.Fatal(err)
	}
	if m[""] != 12*time.Second || m["st11.example.ru"] != 6*time.Second || m["st12.example.ru"] != 7*time.Second || len(m) != 3 {
		t.Fatalf("got %v", m)
	}
	if m, err := parseSplitKeepalive(""); err != nil || len(m) != 0 {
		t.Fatalf("empty: %v %v", m, err)
	}
	for _, bad := range []string{"x", "=6s", "h=", "h=200ms", "0s"} {
		if _, err := parseSplitKeepalive(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}
