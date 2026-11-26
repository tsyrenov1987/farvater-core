package switchboard

import (
	"testing"

	"github.com/tsyrenov1987/farvater-core/catalogue"
)

// A catalogue's "#lag=" line replaces the brain's answer-time rule; without it
// the client's own values stay.
func TestCatalogueLag(t *testing.T) {
	const path = "vless://00000000-0000-0000-0000-000000000000@127.0.0.1:9?security=tls&sni=example.com&type=tcp#dead"
	for _, tc := range []struct {
		list    string
		ms, gap int64
		factor  float64
	}{
		{path, 300, 250, 2},
		{"#lag=120,1.4,50\n" + path, 120, 50, 1.4},
	} {
		cat, err := catalogue.Parse([]byte(tc.list))
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(DefaultConfig(), cat)
		if err != nil {
			t.Fatal(err)
		}
		if b := s.cfg.Brain; b.LagMs != tc.ms || b.LagFactor != tc.factor || b.LagGapMs != tc.gap {
			t.Fatalf("%q: lag %d/%v/%d, want %d/%v/%d", tc.list, b.LagMs, b.LagFactor, b.LagGapMs, tc.ms, tc.factor, tc.gap)
		}
	}
}
