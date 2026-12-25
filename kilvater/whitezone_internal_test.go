package kilvater

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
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

// A pair is noted by what the client confirms to have got on a stream at a free
// entrance that gives the client's address: not a relay's, which may work in the
// zone too, and not at a metered one. What was only sent, or came up, is no proof.
func TestWatchSeen(t *testing.T) {
	for _, tc := range []struct {
		host, addr, label string
		got               uint64
		pairs, doors      int
		leg               bool
	}{
		{"free.test", "100.64.0.9", "ab12", whiteSeenDown, 1, 0, true},
		{"free.test", "2001:db8::1", "ab12", whiteSeenDown, 1, 0, true},
		{"free.test", "100.64.0.9", "ab12", whiteSeenDown - 1, 0, 0, true},
		{"free.test", "203.0.113.5", "ab12", whiteSeenDown, 1, 0, true}, // home: never "open", but told in the networks
		{"free.test", "2001:db8::5", "ab12", whiteSeenDown, 0, 0, true}, // a relay of ours
		{"free.test", "::1", "ab12", whiteSeenDown, 0, 0, true},
		{"free.test", "127.0.0.1", "ab12", whiteSeenDown, 0, 0, true},
		{"free.test", "", "ab12", whiteSeenDown, 0, 0, true},
		{"free.test", "100.64.0.9", LabelV1, whiteSeenDown, 0, 0, true},
		{"st7.test", "100.64.0.9", "ab12", whiteSeenDown, 0, 0, true},
		{"k1.test", "", "ab12", 0, 0, 1, true},
		{"k1.test", "", "ab12", 0, 0, 0, false}, // a stream of its own
	} {
		s := &Server{}
		s.SetWhiteHosts(WhiteHosts{"st7.test": WhiteAlways, "k1.test": WhiteInBond})
		s.SetWhiteZone(WhiteZone{Mobile: map[netip.Prefix]bool{netip.MustParsePrefix("100.64.0.0/16"): true}, Ours: []netip.Prefix{netip.MustParsePrefix("2001:db8::5/128")}})
		r := httptest.NewRequest("POST", "https://"+tc.host+"/x", strings.NewReader("up"))
		r.Header.Set("X-Real-IP", tc.addr)
		up := s.watchSeen(r, tc.label, r.Body)
		if r, ok := up.(*seenReader); ok {
			r.leg = tc.leg
		}
		io.ReadAll(up)
		if p, _ := s.WhiteSeen(time.Now()); len(p) != 0 {
			t.Errorf("%+v: noted before a confirmation", tc)
		}
		noteGot(up, tc.got)
		if p, d := s.WhiteSeen(time.Now()); len(p) != tc.pairs || len(d) != tc.doors {
			t.Errorf("%+v: pairs %v doors %v", tc, p, d)
		}
		if p, d := s.WhiteSeen(time.Now().Add(2 * whiteSeenFor)); len(p)+len(d) != 0 {
			t.Errorf("%+v: held after it went silent", tc)
		}
	}
}

// A door is noted by a bond's leg, and not by a stream of its own.
func TestDoorByLegOnly(t *testing.T) {
	join, err := AppendJoin(nil, [SessionIDLen]byte{1}, 0, NetTCP, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	var open bytes.Buffer
	WriteFrame(&open, FrameOpen, []byte{255, 0}) // a network no one serves
	WritePad(&open)
	for want, first := range [][]byte{open.Bytes(), JoinFrames(join)} {
		s := &Server{Metrics: NewMetrics(nil)}
		s.SetWhiteHosts(WhiteHosts{"k1.test": WhiteInBond})
		s.SetWhiteZone(WhiteZone{Mobile: map[netip.Prefix]bool{netip.MustParsePrefix("100.64.0.0/16"): true}})
		r := httptest.NewRequest("POST", "https://k1.test/x", bytes.NewReader(first))
		up := s.watchSeen(r, "ab12", r.Body)
		s.frames(r.Context(), r.Host, "ab12", up, func() io.Writer { return io.Discard }, nil)
		io.ReadAll(up) // what the leg would have read
		if _, d := s.WhiteSeen(time.Now()); len(d) != want {
			t.Errorf("first frame %d: doors %v, want %d", first[0], d, want)
		}
	}
}

// What is noted does not pile up when no one asks for it.
func TestSeenSweeps(t *testing.T) {
	s := &Server{}
	old := time.Now().Add(-2 * whiteSeenFor)
	s.seen.pairs = map[WhitePair]time.Time{{Label: "old"}: old}
	s.seen.doors = map[string]time.Time{"old": old}
	(&seenReader{s: s, p: WhitePair{Label: "ab12"}}).note()
	if len(s.seen.pairs) != 0 || len(s.seen.doors) != 1 {
		t.Errorf("left: %v %v", s.seen.pairs, s.seen.doors)
	}
}

// The confirmations of a resumable flow and of a bond's leg reach the note,
// counted from where the stream began.
func TestSeenByConfirmation(t *testing.T) {
	watched := func(s *Server, body io.Reader) io.ReadCloser {
		s.SetWhiteZone(WhiteZone{Mobile: map[netip.Prefix]bool{netip.MustParsePrefix("100.64.0.0/16"): true}})
		r := httptest.NewRequest("POST", "https://free.test/x", body)
		r.Header.Set("X-Real-IP", "100.64.0.9")
		return s.watchSeen(r, "ab12", r.Body)
	}
	const n = whiteSeenDown
	for from, want := range map[uint64]int{0: 1, 1: 0} {
		s := &Server{Metrics: NewMetrics(nil), ResumeGrace: time.Second}
		near, far := net.Pipe()
		defer far.Close()
		se := s.sess.add(sessKey{"ab12", SessionID{1}}, near, s.resumeWindow(), s.ResumeMaxBytesPerKey)
		var up bytes.Buffer
		WriteFrame(&up, FrameFlowAck, AckBody(n))
		WriteFrame(&up, FrameEnd, nil)
		gen, upDone, err := se.attach(0)
		if err != nil {
			t.Fatal(err)
		}
		s.serve(context.Background(), se, gen, from, upDone, watched(s, &up), io.Discard, s.Metrics.stat("ab12"))
		if p, _ := s.WhiteSeen(time.Now()); len(p) != want {
			t.Errorf("a flow from %d: pairs %v, want %d", from, p, want)
		}
	}
	for sent, want := range map[uint64]int{n: 1, n - 1: 0} {
		s := &Server{}
		var up bytes.Buffer
		var ack [24]byte
		binary.BigEndian.PutUint64(ack[16:], sent)
		WriteFrame(&up, FrameAck, ack[:])
		b := NewBond()
		body := watched(s, &up)
		l := &bondLeg{rw: &legRW{Reader: body, Writer: io.Discard, body: body}, sent: n}
		b.mu.Lock()
		b.legs[l] = struct{}{}
		b.mu.Unlock()
		b.reader(l)
		if p, _ := s.WhiteSeen(time.Now()); len(p) != want {
			t.Errorf("a leg that got %d: pairs %v, want %d", sent, p, want)
		}
	}
}
