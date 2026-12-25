package kilvater

import (
	"io"
	"net/http/httptest"
	"net/netip"
	"strings"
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

// A pair is noted by bytes that came from the client on a stream that carried
// enough down, at a free entrance that gives a mobile address: not a relay's,
// which may work in the zone too, and not at a metered one.
func TestWatchSeen(t *testing.T) {
	for _, tc := range []struct {
		host, addr, label string
		down              int
		pairs, doors      int
	}{
		{"free.test", "100.64.0.9", "ab12", whiteSeenDown, 1, 0},
		{"free.test", "2001:db8::1", "ab12", whiteSeenDown, 1, 0},
		{"free.test", "100.64.0.9", "ab12", whiteSeenDown - 1, 0, 0},
		{"free.test", "203.0.113.5", "ab12", whiteSeenDown, 0, 0}, // a relay
		{"free.test", "", "ab12", whiteSeenDown, 0, 0},
		{"free.test", "100.64.0.9", LabelV1, whiteSeenDown, 0, 0},
		{"st7.test", "100.64.0.9", "ab12", whiteSeenDown, 0, 0},
		{"k1.test", "", "ab12", 0, 0, 1},
	} {
		s := &Server{}
		s.SetWhiteHosts(WhiteHosts{"st7.test": WhiteAlways, "k1.test": WhiteInBond})
		s.SetWhiteZone(WhiteZone{Mobile: map[netip.Prefix]bool{netip.MustParsePrefix("100.64.0.0/16"): true}})
		r := httptest.NewRequest("POST", "https://"+tc.host+"/x", strings.NewReader("up"))
		r.Header.Set("X-Real-IP", tc.addr)
		up, down := s.watchSeen(r, tc.label, io.Discard)
		down.Write(make([]byte, tc.down))
		if p, d := s.WhiteSeen(time.Now()); len(p)+len(d) != 0 {
			t.Errorf("%+v: noted before a byte from the client", tc)
		}
		io.ReadAll(up)
		if p, d := s.WhiteSeen(time.Now()); len(p) != tc.pairs || len(d) != tc.doors {
			t.Errorf("%+v: pairs %v doors %v", tc, p, d)
		}
		if p, d := s.WhiteSeen(time.Now().Add(2 * whiteSeenFor)); len(p)+len(d) != 0 {
			t.Errorf("%+v: held after it went silent", tc)
		}
	}
}
