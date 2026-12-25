package kilvater

import "testing"

func TestWhiteHostInBond(t *testing.T) {
	var s Server
	s.SetWhiteHosts(WhiteHosts{"k1.test": WhiteInBond, "st7.test": WhiteAlways})
	for _, tc := range []struct {
		host string
		bond bool
		want bool
	}{{"k1.test", true, true}, {"K1.test:443", true, true}, {"k1.test", false, false},
		{"st7.test", true, true}, {"st7.test", false, true}, {"k191.test", true, false}} {
		if got := s.whiteHost(tc.host, tc.bond); got != tc.want {
			t.Errorf("%s bond=%v: %v", tc.host, tc.bond, got)
		}
	}
}
