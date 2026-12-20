package wire

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// KV-11: UDP over a bond does not ride the spared first leg while another
// leg is there, and a leg that does not open hands over to the next.
func TestBondDialPacketPicksAndFallsBack(t *testing.T) {
	defer func(d time.Duration) { bondPacketTry = d }(bondPacketTry)
	bondPacketTry = 300 * time.Millisecond

	w, dials := bondHung(t, 3, map[int]bool{1: true})
	w.legs[0].spec.Spare = true // as the bonds handed out are: leg 0 spared
	if got := w.packetOrder(); got[0] != 1 || got[1] != 2 || got[2] != 0 {
		t.Fatalf("order %v, want [1 2 0]", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ps, err := w.DialPacket(ctx)
	if err != nil {
		t.Fatalf("UDP failed though two legs answer: %v", err)
	}
	ps.Close()
	if a, b, c := dials[0].Load(), dials[1].Load(), dials[2].Load(); a != 0 || b == 0 || c == 0 {
		t.Fatalf("dials %d %d %d: want the hung leg 1 tried, leg 2 used, the spared leg 0 left alone", a, b, c)
	}

	// The leg that did not open rests and goes last, behind the spared one;
	// the one that carried does not (KV-R3).
	if w.resting(1) <= 0 || w.resting(2) > 0 {
		t.Fatalf("resting: leg 1 %v, leg 2 %v; want the hung leg 1 resting and leg 2 not", w.resting(1), w.resting(2))
	}
	if got := w.packetOrder(); got[0] != 2 || got[1] != 0 || got[2] != 1 {
		t.Fatalf("order with leg 1 resting %v, want [2 0 1]", got)
	}
}

// KV-R3: a leg whose edge refuses the tunnel request on a live HTTP/2
// connection (403 from a filter, 502 from an edge whose origin is down) is
// not taken for UDP: the bond hands over to the next leg at once, the leg
// that refused rests, and one that answers 200 is not resting after.
func TestBondDialPacketSkipsARefusingLeg(t *testing.T) {
	for _, tc := range []struct {
		code int
		pad  string // "site" gathers the request body: the answer must not wait for its first byte
	}{{http.StatusForbidden, ""}, {http.StatusBadGateway, ""}, {http.StatusForbidden, "site"}} {
		code := tc.code
		t.Run(strconv.Itoa(code)+tc.pad, func(t *testing.T) {
			key, hexKey := kilTestKey(t)
			spec := kilTestSpec(hexKey)
			spec.Pad = tc.pad
			srv := kilServerFor(key)
			refuse := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/connect" {
					w.WriteHeader(code)
					return
				}
				srv.ServeHTTP(w, r) // the page a connection is warmed with
			})
			var asked [2]atomic.Int64
			var ws []*kilWire
			for i, h := range []http.Handler{refuse, srv} {
				kw, err := newKilWire(spec, func(ctx context.Context) (net.Conn, error) {
					asked[i].Add(1)
					c, s := net.Pipe()
					t.Cleanup(func() { c.Close(); s.Close() })
					go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: h})
					return c, nil
				})
				if err != nil {
					t.Fatal(err)
				}
				ws = append(ws, kw)
			}
			w := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: ws, stats: make([]legCount, 2),
				restTill: make([]atomic.Int64, 2), restFor: make([]atomic.Int64, 2)}
			t.Cleanup(func() { w.Close() })
			w.rested(1, false) // the leg that will carry rested before: carrying clears it
			w.restTill[1].Store(0)

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			t0 := time.Now()
			ps, err := w.DialPacket(ctx)
			if err != nil {
				t.Fatalf("UDP failed though leg 1 answers: %v", err)
			}
			defer ps.Close()
			if took := time.Since(t0); took > bondPacketTry/2 {
				t.Fatalf("the refusal took %v to hand over: it is an answer, not a wait", took)
			}
			if a, b := asked[0].Load(), asked[1].Load(); a == 0 || b == 0 {
				t.Fatalf("dials %d %d: want the refusing leg asked and the next one used", a, b)
			}
			if w.resting(0) <= 0 {
				t.Fatal("the leg that refused is not resting")
			}
			if w.resting(1) > 0 || w.restFor[1].Load() != 0 {
				t.Fatal("the leg that answered 200 is still marked as resting")
			}
			// The association is on the leg that answered: a datagram goes
			// out and the server's word on it comes back, not a dead stream.
			if err := ps.WritePacket([]byte("ping"), Target{Host: "192.0.2.1", Port: 9}); err != nil {
				t.Fatalf("first datagram: %v", err)
			}

			// Every leg refusing: the error names the status, and both rest.
			w.legs[1].Close()
			kw, _ := newKilWire(spec, func(ctx context.Context) (net.Conn, error) {
				c, s := net.Pipe()
				t.Cleanup(func() { c.Close(); s.Close() })
				go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: refuse})
				return c, nil
			})
			w.legs[1] = kw
			_, err = w.DialPacket(ctx)
			var se *H2StatusError
			if !errors.As(err, &se) || se.Code != code {
				t.Fatalf("all legs refusing: %v, want the status %d", err, code)
			}
			if w.resting(0) <= 0 || w.resting(1) <= 0 {
				t.Fatal("legs that refused are not resting")
			}
		})
	}
}

// KV-12: the path of a kilvater link is read from path= too, where the links
// handed out put it.
func TestKilvaterPathFromQuery(t *testing.T) {
	key := "abababababababababababababababababababababababababababababababab"
	for link, want := range map[string]string{
		"kilvater://" + key + "@h.example:443?sni=h.example#n":                  "/connect",
		"kilvater://" + key + "@h.example:443?sni=h.example&path=%2Fapi#n":      "/api",
		"kilvater://" + key + "@h.example:443/own?sni=h.example&path=%2Fapi#n":  "/own",
		"kilvater://" + key + "@h.example:443?sni=h.example&path=nope#n":        "/connect",
		"kilvater://" + key + "@h.example:443/?sni=h.example&path=%2Fconnect#n": "/connect",
	} {
		spec, err := ParseURI(link)
		if err != nil {
			t.Fatalf("%s: %v", link, err)
		}
		if spec.Path != want {
			t.Errorf("%s: path %q, want %q", link, spec.Path, want)
		}
	}
}

// KV-R3: an edge that holds a request until its body starts gives no answer
// before the first datagram. Such a leg is not a refusing one: with no leg
// answering, the first is handed out unanswered and does not rest; once it
// has answered after a datagram its next streams do not wait; and if it
// refuses later, it rests and loses the mark.
func TestBondDialPacketTakesALegThatAnswersLate(t *testing.T) {
	defer func(d time.Duration) { bondAnswerWait = d }(bondAnswerWait)
	bondAnswerWait = 100 * time.Millisecond

	key, hexKey := kilTestKey(t)
	spec := kilTestSpec(hexKey)
	srv := kilServerFor(key)
	hold := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/connect" {
			var one [1]byte
			if _, err := io.ReadFull(r.Body, one[:]); err != nil {
				return
			}
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(one[:]), r.Body), r.Body}
		}
		srv.ServeHTTP(w, r)
	})
	refuse := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/connect" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		srv.ServeHTTP(w, r)
	})
	leg := func(h http.Handler) *kilWire {
		kw, err := newKilWire(spec, func(ctx context.Context) (net.Conn, error) {
			c, s := net.Pipe()
			t.Cleanup(func() { c.Close(); s.Close() })
			go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: h})
			return c, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return kw
	}
	bond := func(hs ...http.Handler) *bondWire {
		var ws []*kilWire
		for _, h := range hs {
			ws = append(ws, leg(h))
		}
		w := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: ws, stats: make([]legCount, len(ws)),
			restTill: make([]atomic.Int64, len(ws)), restFor: make([]atomic.Int64, len(ws)), udp: make([]atomic.Int64, len(ws))}
		t.Cleanup(func() { w.Close() })
		return w
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(what)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Every leg holds: the first is handed out with no answer.
	w := bond(hold, hold)
	first := w.packetOrder()[0]
	ps, err := w.DialPacket(ctx)
	if err != nil {
		t.Fatalf("no leg taken though none refused: %v", err)
	}
	if w.resting(0) > 0 || w.resting(1) > 0 {
		t.Fatalf("resting %v %v: silence is not a refusal", w.resting(0), w.resting(1))
	}
	if err := ps.WritePacket([]byte("ping"), Target{Host: "192.0.2.1", Port: 9}); err != nil {
		t.Fatalf("first datagram: %v", err)
	}
	until("the leg that answered after a datagram is not noted", func() bool { return w.legUDP(first) == legHolds })
	ps.Close()

	// Its next stream does not wait: with a wait past the test's, it would not come.
	bondAnswerWait = time.Minute
	if ps, err = w.DialPacket(ctx); err != nil {
		t.Fatalf("the next stream on a leg known to hold: %v", err)
	}
	// Answered, it leaves the mark as old as it was: the mark runs out by
	// the time the leg last had to prove it.
	mark := w.udp[first].Load()
	time.Sleep(3 * time.Millisecond)
	if err := ps.WritePacket([]byte("ping"), Target{Host: "192.0.2.1", Port: 9}); err != nil {
		t.Fatalf("a datagram on a leg known to hold: %v", err)
	}
	if err := ps.(streamAnswer).answered(ctx); err != nil {
		t.Fatalf("the leg known to hold has not answered: %v", err)
	}
	ps.Close()
	time.Sleep(20 * time.Millisecond)
	if got := w.udp[first].Load(); got != mark {
		t.Fatalf("an answer on a leg known to hold renewed its mark: %d, was %d", got, mark)
	}

	// A stream handed out on the mark that ends unanswered takes it away:
	// the leg's next stream waits for its answer.
	if ps, err = w.DialPacket(ctx); err != nil {
		t.Fatal(err)
	}
	ps.Close()
	until("a stream that ended unanswered left the leg known to hold", func() bool { return w.legUDP(first) == 0 })
	w.udp[first].Store(mark)

	// The edge starts to refuse: the stream handed out dies, the leg rests
	// and is asked for its answer again.
	w.legs[first].Close()
	w.legs[first] = leg(refuse)
	if ps, err = w.DialPacket(ctx); err != nil {
		t.Fatal(err)
	}
	until("a leg that refused after holding does not rest", func() bool { return w.resting(first) > 0 && w.legUDP(first) == 0 })
	ps.Close()

	// A leg silent while another answers: that one is taken, the silent one
	// neither rests nor is asked first again.
	bondAnswerWait = 100 * time.Millisecond
	w = bond(hold, srv)
	if ps, err = w.DialPacket(ctx); err != nil {
		t.Fatal(err)
	}
	if err := ps.(streamAnswer).answered(ctx); err != nil {
		t.Fatalf("the leg taken has not answered: %v", err)
	}
	ps.Close()
	if w.legUDP(0) != legSilent || w.resting(0) > 0 || w.legUDP(1) != legAnswers {
		t.Fatalf("leg 0: mark %d, resting %v; leg 1: mark %d; want leg 0 silent and not resting, leg 1 answering", w.legUDP(0), w.resting(0), w.legUDP(1))
	}
	bondAnswerWait = time.Minute
	if ps, err = w.DialPacket(ctx); err != nil {
		t.Fatalf("the silent leg was asked first again: %v", err)
	}
	ps.Close()

	// The marks run out: a silent leg is asked again, a trusted one proves
	// itself again.
	defer func(a, b time.Duration) { bondSilentFor, bondAnswerTrust = a, b }(bondSilentFor, bondAnswerTrust)
	bondSilentFor, bondAnswerTrust = time.Millisecond, time.Millisecond
	time.Sleep(5 * time.Millisecond)
	if w.legUDP(0) != 0 || w.legUDP(1) != 0 {
		t.Fatalf("marks %d %d past their time, want none", w.legUDP(0), w.legUDP(1))
	}
}

// KV-R3: a leg that has just answered is not made to prove it for each
// association (the wait is a round trip before every first datagram): its
// stream is handed out at once. If that stream is then refused, or left
// unanswered, the association does not die with it, as it would with the
// path sent to the back for ten minutes by the flow above: the leg loses its
// trust, and what was written goes again on a stream asked for the slow way.
func TestBondDialPacketTrustsALegThatAnswered(t *testing.T) {
	defer func(d time.Duration) { bondAnswerWait = d }(bondAnswerWait)
	key, hexKey := kilTestKey(t)
	spec := kilTestSpec(hexKey)
	srv := kilServerFor(key)
	echo := udpEcho(t)
	to := Target{Host: "127.0.0.1", Port: echo.Port}
	var mode [2]atomic.Int32 // per leg: 0 serve, 1 hold until a body byte, 2 refuse
	leg := func(i int) *kilWire {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/connect" {
				switch mode[i].Load() {
				case 1:
					var one [1]byte
					if _, err := io.ReadFull(r.Body, one[:]); err != nil {
						return
					}
					r.Body = struct {
						io.Reader
						io.Closer
					}{io.MultiReader(bytes.NewReader(one[:]), r.Body), r.Body}
				case 2:
					w.WriteHeader(http.StatusForbidden)
					return
				}
			}
			srv.ServeHTTP(w, r)
		})
		kw, err := newKilWire(spec, func(ctx context.Context) (net.Conn, error) {
			c, s := net.Pipe()
			t.Cleanup(func() { c.Close(); s.Close() })
			go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: h})
			return c, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return kw
	}
	w := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: []*kilWire{leg(0), leg(1)}, stats: make([]legCount, 2),
		restTill: make([]atomic.Int64, 2), restFor: make([]atomic.Int64, 2), udp: make([]atomic.Int64, 2)}
	t.Cleanup(func() { w.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dial := func(what string) PacketSession {
		t.Helper()
		ps, err := w.DialPacket(ctx)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return ps
	}
	pong := func(what string, ps PacketSession, msg string) {
		t.Helper()
		if err := ps.WritePacket([]byte(msg), to); err != nil {
			t.Fatalf("%s: write: %v", what, err)
		}
		p, _, err := ps.ReadPacket()
		if err != nil || !strings.HasSuffix(string(p), ":"+msg) {
			t.Fatalf("%s: got %q, %v; want the echo of %q", what, p, err, msg)
		}
	}

	first := w.packetOrder()[0]
	other := 1 - first
	ps := dial("a leg that answers")
	if _, trusted := ps.(*trustPacket); trusted || w.legUDP(first) != legAnswers {
		t.Fatalf("the first stream: trusted %v, mark %d; want it waited for and the leg marked legAnswers", trusted, w.legUDP(first))
	}
	pong("the first stream", ps, "one")
	ps.Close()

	// Trusted and answering: handed out with no wait (one past the test's
	// would not come), and the trust is renewed.
	bondAnswerWait = time.Minute
	ps = dial("a trusted leg")
	if _, trusted := ps.(*trustPacket); !trusted {
		t.Fatalf("a leg that has just answered was made to prove it again: %T", ps)
	}
	pong("a trusted leg", ps, "two")
	ps.Close()

	// Past bondCarryFresh and not heard from since, the leg proves it again.
	bondAnswerWait = 2 * time.Second
	w.udp[first].Store((time.Since(legEpoch)-bondCarryFresh-time.Second).Milliseconds()<<2 | legAnswers)
	w.stats[first].heard.Store(0)
	ps = dial("a leg trusted long ago, silent since")
	if _, trusted := ps.(*trustPacket); trusted {
		t.Fatal("a leg silent past bondCarryFresh was trusted")
	}
	pong("a leg trusted long ago", ps, "two-b")
	ps.Close()

	// A leg asked before the trusted one and silent is marked so once the
	// trusted one has answered, and is not asked first for each association.
	w.setLegUDP(other, legAnswers)
	w.restTill[other].Store(0)
	held := kilTestHeld(t, spec, srv)
	live := w.legs[first]
	w.legs[first] = held
	w.setLegUDP(first, 0)
	bondAnswerWait = 100 * time.Millisecond
	if w.packetOrder()[0] != first {
		t.Fatalf("the leg asked first is %d, want %d", w.packetOrder()[0], first)
	}
	ps = dial("a trusted leg behind a silent one")
	tp, trusted := ps.(*trustPacket)
	if !trusted {
		t.Fatalf("the trusted leg behind a silent one: %T", ps)
	}
	<-tp.landed
	if w.legUDP(first) != legSilent || w.resting(first) > 0 {
		t.Fatalf("the silent leg: mark %d, resting %v; want legSilent, not resting", w.legUDP(first), w.resting(first))
	}
	ps.Close()
	held.Close()
	w.legs[first] = live
	w.setLegUDP(first, legAnswers)
	w.setLegUDP(other, 0)

	// Trusted, it starts to refuse: the datagram written goes on the other
	// leg and its answer comes back; the refusing leg rests, untrusted.
	mode[first].Store(2)
	bondAnswerWait = 2 * time.Second
	ps = dial("a trusted leg that refuses")
	pong("a trusted leg that refuses", ps, "three")
	if w.resting(first) == 0 || w.legUDP(first) != 0 {
		t.Fatalf("the refusing leg: resting %v, mark %d; want it resting and unmarked", w.resting(first), w.legUDP(first))
	}
	if w.legUDP(other) != legAnswers {
		t.Fatalf("the leg that took over: mark %d, want legAnswers", w.legUDP(other))
	}
	pong("the same association, later", ps, "four")
	ps.Close()

	// Trusted, the other leg goes quiet (its edge holds the request now):
	// the stream is not left to hang, the datagram goes on the first leg.
	mode[first].Store(0) // still resting: the other leg is asked first
	mode[other].Store(1)
	bondAnswerWait = 100 * time.Millisecond
	ps = dial("a trusted leg gone quiet")
	if tp, trusted = ps.(*trustPacket); !trusted {
		t.Fatalf("the leg that took over is not trusted: %T", ps)
	}
	<-tp.landed
	bondAnswerWait = 2 * time.Second
	if w.legUDP(other) != legSilent || w.resting(other) > 0 {
		t.Fatalf("the quiet leg: mark %d, resting %v; want it silent and not resting", w.legUDP(other), w.resting(other))
	}
	pong("a trusted leg gone quiet", ps, "five")
	ps.Close()

	// An edge that holds the request and answers once the datagram goes is
	// no worse off for the trust: the answer comes in time.
	w.setLegUDP(other, legAnswers)
	w.restTill[first].Store(time.Now().Add(time.Minute).UnixMilli())
	ps = dial("a trusted leg whose edge holds requests")
	pong("a trusted leg whose edge holds requests", ps, "six")
	if w.legUDP(other) != legAnswers {
		t.Fatalf("the holding leg that answered: mark %d, want legAnswers", w.legUDP(other))
	}
	ps.Close()

	// Closed before its answer: nothing is dialled for it.
	mode[first].Store(1)
	mode[other].Store(1)
	w.setLegUDP(w.packetOrder()[0], legAnswers)
	bondAnswerWait = time.Minute
	ps = dial("a trusted leg, closed at once")
	tp = ps.(*trustPacket)
	ps.Close()
	select {
	case <-tp.landed:
	case <-time.After(5 * time.Second):
		t.Fatal("a closed stream still waits for its answer")
	}
	if _, _, err := ps.ReadPacket(); err == nil {
		t.Fatal("a closed stream reads")
	}

	// Trusted, and every leg refuses: the association ends with the error
	// that tells the flow above it was the legs, not UDP on the path.
	mode[first].Store(2)
	mode[other].Store(2)
	w.restTill[first].Store(0)
	w.restTill[other].Store(0)
	lead := w.packetOrder()[0]
	w.setLegUDP(lead, legAnswers)
	w.setLegUDP(1-lead, 0)
	bondAnswerWait = 2 * time.Second
	ps = dial("a trusted leg, all refusing")
	ps.WritePacket([]byte("seven"), to)
	if _, _, err := ps.ReadPacket(); !errors.Is(err, ErrBondLegsGone) {
		t.Fatalf("every leg refused: %v, want ErrBondLegsGone", err)
	}
	if err := ps.WritePacket([]byte("eight"), to); !errors.Is(err, ErrBondLegsGone) {
		t.Fatalf("a write after: %v, want ErrBondLegsGone", err)
	}
	ps.Close()
	if w.resting(0) == 0 || w.resting(1) == 0 || w.legUDP(0) != 0 || w.legUDP(1) != 0 {
		t.Fatalf("refusing legs: resting %v %v, marks %d %d; want both resting, unmarked", w.resting(0), w.resting(1), w.legUDP(0), w.legUDP(1))
	}
}

// A trustPacket keeps no datagram after one that did not fit (the stream is
// not sent again with a hole in it), tells of a second target at once, and
// a mark's age is not the wall clock's.
func TestTrustPacketKeeps(t *testing.T) {
	w := &bondWire{udp: make([]atomic.Int64, 2), restTill: make([]atomic.Int64, 2), restFor: make([]atomic.Int64, 2)}
	sink := &sinkPacket{}
	tp := &trustPacket{w: w, cur: sink, landed: make(chan struct{}), stop: func() {}}
	to := Target{Host: "192.0.2.1", Port: 9}
	tp.WritePacket(make([]byte, 100), to)
	tp.WritePacket(make([]byte, bondTrustKeep), to)
	tp.WritePacket(make([]byte, 100), to)
	if len(tp.sent) != 1 || !tp.full || sink.n != 3 {
		t.Fatalf("kept %d, full %v, written %d; want 1 kept, full, all 3 written", len(tp.sent), tp.full, sink.n)
	}
	sink.err = errKilUDPTarget
	if err := tp.WritePacket([]byte("x"), to); !errors.Is(err, errKilUDPTarget) {
		t.Fatalf("a second target: %v", err)
	}
	sink.err = io.ErrClosedPipe
	if err := tp.WritePacket([]byte("x"), to); err != nil {
		t.Fatalf("a stream's failure before its answer is land's to tell: %v", err)
	}

	// A leg taken for one whose edge holds requests is not so for good.
	defer func(d time.Duration) { bondHoldsFor = d }(bondHoldsFor)
	w.setLegUDP(0, legHolds)
	if w.legUDP(0) != legHolds {
		t.Fatalf("mark %d, want legHolds", w.legUDP(0))
	}
	bondHoldsFor = time.Millisecond
	time.Sleep(5 * time.Millisecond)
	if w.legUDP(0) != 0 {
		t.Fatalf("legHolds past its time: %d", w.legUDP(0))
	}

	// Another network: nothing learnt on the last one holds.
	bondHoldsFor = time.Minute
	w.setLegUDP(0, legAnswers)
	w.setLegUDP(1, legHolds)
	w.Refresh(time.Now()) // a flow's late first byte: no word on the legs
	if w.legUDP(0) != legAnswers || w.legUDP(1) != legHolds {
		t.Fatalf("marks after Refresh: %d %d", w.legUDP(0), w.legUDP(1))
	}
	var _ NetChanger = w
	w.NetChanged(time.Now())
	if w.legUDP(0) != 0 || w.legUDP(1) != 0 {
		t.Fatalf("marks after NetChanged: %d %d, want none", w.legUDP(0), w.legUDP(1))
	}
	// Nor does a stream opened before it say anything of the leg after it.
	was := w.net.Load() - 1
	w.noteLeg(was, 0, legSilent)
	w.watchUnanswered(was, 1, answeredNow{}, func() { w.noteLeg(was, 0, legSilent) }, 0)
	if w.legUDP(0) != 0 || w.legUDP(1) != 0 {
		t.Fatalf("marks by streams of the network left behind: %d %d, want none", w.legUDP(0), w.legUDP(1))
	}
	w.watchUnanswered(w.net.Load(), 1, answeredNow{}, func() { w.noteLeg(w.net.Load(), 0, legSilent) }, 0)
	if w.legUDP(0) != legSilent || w.legUDP(1) != legHolds {
		t.Fatalf("marks by a stream of this network: %d %d, want legSilent and legHolds", w.legUDP(0), w.legUDP(1))
	}

	w.setLegUDP(0, legSilent)
	if v := w.udp[0].Load() >> 2; v > time.Since(legEpoch).Milliseconds() || v > 1<<40 {
		t.Fatalf("mark time %d ms: not counted from legEpoch", v)
	}
}

type sinkPacket struct {
	n   int
	err error
}

func (s *sinkPacket) WritePacket([]byte, Target) error    { s.n++; return s.err }
func (s *sinkPacket) ReadPacket() ([]byte, Target, error) { return nil, Target{}, io.EOF }
func (s *sinkPacket) Close() error                        { return nil }

// kilTestHeld is a leg whose server never answers a /connect.
func kilTestHeld(t *testing.T, spec PathSpec, srv http.Handler) *kilWire {
	t.Helper()
	gone := make(chan struct{})
	t.Cleanup(func() { close(gone) })
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connect" {
			srv.ServeHTTP(w, r)
			return
		}
		select {
		case <-gone:
		case <-r.Context().Done():
		}
	})
	kw, err := newKilWire(spec, func(ctx context.Context) (net.Conn, error) {
		c, s := net.Pipe()
		t.Cleanup(func() { c.Close(); s.Close() })
		go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: h})
		return c, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return kw
}

// A trusted stream that breaks after the device has left its network neither
// rests its leg nor marks it.
func TestTrustPacketOfTheNetworkLeftBehind(t *testing.T) {
	w := &bondWire{udp: make([]atomic.Int64, 2), restTill: make([]atomic.Int64, 2), restFor: make([]atomic.Int64, 2)}
	w.setLegUDP(0, legAnswers)
	tp := &trustPacket{w: w, net: w.net.Load(), leg: 0, mark: w.udp[0].Load(), stop: func() {},
		landed: make(chan struct{}), cur: &sinkPacket{}}
	w.NetChanged(time.Now())
	w.setLegUDP(0, legAnswers) // a stream of the new network has answered there
	tp.land(context.Background(), brokenAnswer{}, time.Second)
	if w.legUDP(0) != legAnswers || w.resting(0) > 0 {
		t.Fatalf("leg 0 after a stream of the network left behind broke: mark %d, resting %v", w.legUDP(0), w.resting(0))
	}
	// Nor does a refusal come late from there: a cover site's answer on the
	// Wi-Fi left is none of the leg's on the mobile network (KV-N2).
	old := w.net.Load() - 1
	for name, a := range map[string]streamAnswer{"trusted": nil, "awaited": refusedAnswer{}} {
		if a == nil {
			tp = &trustPacket{w: w, net: old, leg: 0, mark: w.udp[0].Load(), stop: func() {},
				landed: make(chan struct{}), cur: &sinkPacket{}}
			tp.land(context.Background(), refusedAnswer{}, time.Second)
		} else {
			w.watchUnanswered(old, 0, a, nil, 0)
		}
		if w.legUDP(0) != legAnswers || w.resting(0) > 0 {
			t.Fatalf("leg 0 after a %s stream of the network left behind was refused: mark %d, resting %v", name, w.legUDP(0), w.resting(0))
		}
	}
	// On its own network a refusal rests the leg and takes its mark.
	w.watchUnanswered(w.net.Load(), 1, refusedAnswer{}, nil, 0)
	if w.legUDP(1) != 0 || w.resting(1) <= 0 {
		t.Fatalf("leg 1 refused on its network: mark %d, resting %v; want no mark, resting", w.legUDP(1), w.resting(1))
	}
	// On its own network the same end rests the leg.
	w.setLegUDP(0, legAnswers)
	tp = &trustPacket{w: w, net: w.net.Load(), leg: 0, mark: w.udp[0].Load(), stop: func() {},
		landed: make(chan struct{}), cur: &sinkPacket{}}
	tp.land(context.Background(), brokenAnswer{}, time.Second)
	if w.legUDP(0) != 0 || w.resting(0) <= 0 {
		t.Fatalf("leg 0 after its stream broke: mark %d, resting %v; want no mark, resting", w.legUDP(0), w.resting(0))
	}
}

// brokenAnswer is a stream that broke before the server answered it.
type brokenAnswer struct{}

func (brokenAnswer) answered(context.Context) error { return io.ErrUnexpectedEOF }

// refusedAnswer is a stream the door answered with its cover site.
type refusedAnswer struct{}

func (refusedAnswer) answered(context.Context) error {
	return &H2StatusError{Code: 403, Status: "403 Forbidden"}
}

// answeredNow is a stream the server has taken.
type answeredNow struct{}

func (answeredNow) answered(context.Context) error { return nil }

// A leg whose stream stays unanswered right after the device changed network
// may have opened it on a connection of the network left behind, dead in
// silence: that is not the leg's doing, and it is not put behind the others
// for it. Once the leg has been refreshed on the network, its silence counts.
func TestBondLegNotYetRefreshedIsNotMarkedSilent(t *testing.T) {
	defer func(d time.Duration) { bondAnswerWait = d }(bondAnswerWait)
	bondAnswerWait = 100 * time.Millisecond

	key, hexKey := kilTestKey(t)
	spec := kilTestSpec(hexKey)
	srv := kilServerFor(key)
	mute := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/connect" {
			<-r.Context().Done()
			return
		}
		srv.ServeHTTP(w, r)
	})
	var ws []*kilWire
	for _, h := range []http.Handler{mute, srv} {
		kw, err := newKilWire(spec, func(ctx context.Context) (net.Conn, error) {
			c, s := net.Pipe()
			t.Cleanup(func() { c.Close(); s.Close() })
			go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: h})
			return c, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		ws = append(ws, kw)
	}
	w := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: ws, stats: make([]legCount, 2),
		restTill: make([]atomic.Int64, 2), restFor: make([]atomic.Int64, 2),
		udp: make([]atomic.Int64, 2), seen: make([]atomic.Int32, 2)}
	t.Cleanup(func() { w.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dial := func() {
		t.Helper()
		ps, err := w.DialPacket(ctx)
		if err != nil {
			t.Fatalf("no leg taken: %v", err)
		}
		switch a := ps.(type) {
		case *trustPacket:
			<-a.landed
		case streamAnswer:
			if err := a.answered(ctx); err != nil {
				t.Fatalf("the stream handed out has no answer: %v", err)
			}
		}
		time.Sleep(20 * time.Millisecond) // what the answer marks
		ps.Close()
	}

	// Another network, and no leg refreshed on it yet.
	at := time.Now()
	w.NetChanged(at)
	dial()
	if got := w.legUDP(0); got != 0 {
		t.Fatalf("leg not yet refreshed on the network marked %d for its silence", got)
	}
	if w.resting(0) > 0 {
		t.Fatalf("leg not yet refreshed rests %v", w.resting(0))
	}
	// A refresh to a time before the network came is none on it.
	w.NetChanged(time.Now())
	w.Refresh(at)
	dial()
	if got := w.legUDP(0); got != 0 {
		t.Fatalf("leg refreshed only to the last network's time marked %d", got)
	}
	// Refreshed on this network, the leg answers for its silence as before.
	w.Refresh(time.Now())
	dial()
	if got := w.legUDP(0); got != legSilent {
		t.Fatalf("refreshed leg that stays silent marked %d, want legSilent", got)
	}
	// So it does when the leg taken in its stead is one not yet refreshed,
	// handed out on its mark before its answer.
	for _, mark := range []int32{legHolds, legAnswers} {
		w.NetChanged(time.Now())
		w.seen[0].Store(w.net.Load())
		w.setLegUDP(1, mark)
		dial()
		if got := w.legUDP(0); got != legSilent {
			t.Fatalf("refreshed leg silent beside one not yet refreshed (mark %d) marked %d, want legSilent", mark, got)
		}
	}
	// And the next network starts it clean again.
	w.NetChanged(time.Now())
	if got := w.legUDP(0); got != 0 || w.legFresh(w.net.Load(), 0) {
		t.Fatalf("after another network: mark %d, fresh %v", got, w.legFresh(w.net.Load(), 0))
	}
}

// A leg not yet refreshed on the network may still ride a connection of the
// one left behind, where its door answers with the cover site: a stream
// handed out on the leg's mark and refused there neither rests the leg nor
// takes the mark (KV-N2).
func TestBondLegNotYetRefreshedIsNotRestedForARefusal(t *testing.T) {
	key, hexKey := kilTestKey(t)
	spec := kilTestSpec(hexKey)
	srv := kilServerFor(key)
	cover := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/connect" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		srv.ServeHTTP(w, r)
	})
	var ws []*kilWire
	for _, h := range []http.Handler{cover, srv} {
		kw, err := newKilWire(spec, func(ctx context.Context) (net.Conn, error) {
			c, s := net.Pipe()
			t.Cleanup(func() { c.Close(); s.Close() })
			go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: h})
			return c, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		ws = append(ws, kw)
	}
	w := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: ws, stats: make([]legCount, 2),
		restTill: make([]atomic.Int64, 2), restFor: make([]atomic.Int64, 2),
		udp: make([]atomic.Int64, 2), seen: make([]atomic.Int32, 2)}
	t.Cleanup(func() { w.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, mark := range []int32{legAnswers, legHolds} {
		w.NetChanged(time.Now()) // and no leg refreshed on it yet
		w.setLegUDP(0, mark)
		ps, err := w.DialPacket(ctx)
		if err != nil {
			t.Fatalf("mark %d: no leg taken: %v", mark, err)
		}
		if tp, ok := ps.(*trustPacket); ok {
			<-tp.landed
		}
		if _, _, err := ps.ReadPacket(); err == nil { // the refusal has come
			t.Fatalf("mark %d: the cover site's stream was read", mark)
		}
		time.Sleep(50 * time.Millisecond) // and its watcher has seen it
		ps.Close()
		if w.legUDP(0) != mark || w.resting(0) > 0 {
			t.Fatalf("mark %d: leg not yet refreshed, refused: mark %d, resting %v", mark, w.legUDP(0), w.resting(0))
		}
	}
	// Refreshed on the network, the same refusal rests it.
	w.NetChanged(time.Now())
	w.Refresh(time.Now())
	w.setLegUDP(0, legHolds)
	ps, err := w.DialPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); w.resting(0) <= 0 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	ps.Close()
	if w.legUDP(0) != 0 || w.resting(0) <= 0 {
		t.Fatalf("refreshed leg, refused: mark %d, resting %v; want no mark, resting", w.legUDP(0), w.resting(0))
	}
}
