package desktop

import (
	"net/netip"
	"testing"
)

func TestIsGlobal6(t *testing.T) {
	for s, want := range map[string]bool{
		"2a02:6b8::2:242":  true,
		"2001:db8::1":      true,
		"fe80::1":          false,
		"fdfa::1":          false,
		"::1":              false,
		"::ffff:192.0.2.1": false,
		"192.0.2.1":        false,
	} {
		if got := isGlobal6(netip.MustParseAddr(s)); got != want {
			t.Errorf("isGlobal6(%s) = %v, want %v", s, got, want)
		}
	}
}
