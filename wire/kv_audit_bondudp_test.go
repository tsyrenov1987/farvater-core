package wire

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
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
// before the first datagram. Such a leg is not a refusing one: it is taken
// after bondAnswerWait, does not rest, and its next streams do not wait.
func TestBondDialPacketTakesALegThatAnswersLate(t *testing.T) {
	defer func(d time.Duration) { bondAnswerWait = d }(bondAnswerWait)
	bondAnswerWait = 200 * time.Millisecond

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
	var ws []*kilWire
	for range 2 {
		kw, err := newKilWire(spec, func(ctx context.Context) (net.Conn, error) {
			c, s := net.Pipe()
			t.Cleanup(func() { c.Close(); s.Close() })
			go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: hold})
			return c, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		ws = append(ws, kw)
	}
	w := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: ws, stats: make([]legCount, 2),
		restTill: make([]atomic.Int64, 2), restFor: make([]atomic.Int64, 2), mute: make([]atomic.Bool, 2)}
	t.Cleanup(func() { w.Close() })
	first := w.packetOrder()[0]

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	t0 := time.Now()
	ps, err := w.DialPacket(ctx)
	if err != nil {
		t.Fatalf("a leg that answers late was not taken: %v", err)
	}
	if took := time.Since(t0); took < bondAnswerWait || took > 4*bondAnswerWait {
		t.Fatalf("the first stream took %v, want about %v", took, bondAnswerWait)
	}
	if w.resting(first) > 0 || !w.mute[first].Load() {
		t.Fatalf("leg %d: resting %v, mute %v; want it taken, not resting, and noted", first, w.resting(first), w.mute[first].Load())
	}
	// The stream is live: the first datagram starts the body, and the server
	// answers then.
	if err := ps.WritePacket([]byte("ping"), Target{Host: "192.0.2.1", Port: 9}); err != nil {
		t.Fatalf("first datagram: %v", err)
	}
	if err := ps.(streamAnswer).answered(ctx); err != nil {
		t.Fatalf("the answer after the first datagram: %v", err)
	}
	ps.Close()

	t0 = time.Now()
	ps, err = w.DialPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ps.Close()
	if took := time.Since(t0); took > bondAnswerWait/2 {
		t.Fatalf("the next stream on the leg waited %v again", took)
	}
}
