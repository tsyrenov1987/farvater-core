package kilvater

import (
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// An uplink piece of a split session from outside the zone opens no session:
// its downlink is refused, so only splitIdle would end it. A session that runs
// keeps its pieces when the client leaves the zone.
func TestSplitPieceOutOfZone(t *testing.T) {
	id := Identity{V2: true}
	s := &Server{Metrics: NewMetrics(nil), Decoy: nil}
	s.SetWhiteHosts(WhiteHosts{"st7.test": WhiteAlways})
	s.SetWhiteZone(WhiteZone{Mobile: map[netip.Prefix]bool{netip.MustParsePrefix("100.64.0.0/16"): true}, RefuseHome: true})
	piece := func(addr string) (refused bool) {
		defer func() { refused = recover() != nil }()
		r := httptest.NewRequest("POST", "https://st7.test/connect/x/1", nil)
		r.Header.Set("X-Forwarded-For", addr)
		s.serveSplit(httptest.NewRecorder(), r, id, splitUp, testSplitSID, 1)
		return
	}
	if !piece("192.0.2.1") || len(s.split.m) != 0 {
		t.Fatalf("a piece from home: %d sessions", len(s.split.m))
	}
	if _, ok := s.split.get(testSplitSID, id, time.Now(), true, true); !ok {
		t.Fatal("no session")
	}
	if piece("192.0.2.1") || len(s.split.m) != 1 {
		t.Fatal("a running session lost a piece")
	}
}
