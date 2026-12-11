package kilvater

import (
	"testing"
	"time"
)

// A downlink asked for under a host with its own quiet gets it, any other
// host gets the common one, and with nothing set it is the old 15 s.
func TestSplitKeepaliveFor(t *testing.T) {
	s := &Server{}
	if d := s.splitKeepaliveFor("st11.example.ru"); d != splitKeepalive {
		t.Fatalf("unset: %v, want %v", d, splitKeepalive)
	}
	s.SplitKeepalive = map[string]time.Duration{"st11.example.ru": 6 * time.Second}
	for host, want := range map[string]time.Duration{
		"st11.example.ru":    6 * time.Second,
		"ST11.Example.RU:80": 6 * time.Second,
		"other.example.ru":   splitKeepalive,
		"":                   splitKeepalive,
	} {
		if d := s.splitKeepaliveFor(host); d != want {
			t.Errorf("%q: %v, want %v", host, d, want)
		}
	}
	s.SplitKeepalive[""] = 9 * time.Second
	if d := s.splitKeepaliveFor("other.example.ru"); d != 9*time.Second {
		t.Errorf("common: %v, want 9s", d)
	}
}
