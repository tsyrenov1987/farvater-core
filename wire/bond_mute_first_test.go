package wire

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// A first leg that takes a stream and says nothing, on a flow the other leg
// then carries, rests after that flow (AG-008): short flows end before its
// tries run out, and each would open on it and wait the stall out again.
func TestBondMuteFirstLegRestsAfterAShortFlow(t *testing.T) {
	key, hexKey := kilTestKey(t)
	srv := kilServerFor(key)
	var leg0Streams atomic.Int64
	var ws []*kilWire
	for i := 0; i < 2; i++ {
		w, err := newKilWire(kilTestSpec(hexKey), func(ctx context.Context) (net.Conn, error) {
			c, s := net.Pipe()
			t.Cleanup(func() { s.Close() })
			var h http.Handler = srv
			if i == 0 {
				// It takes the request and never answers.
				h = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPost {
						leg0Streams.Add(1)
					}
					_, _ = io.Copy(io.Discard, r.Body)
				})
			}
			go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: h})
			return c, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		ws = append(ws, w)
	}
	bw := &bondWire{
		spec:     PathSpec{ID: "bond", Kind: KindBond},
		legs:     ws,
		stats:    make([]legCount, 2),
		restTill: make([]atomic.Int64, 2),
		restFor:  make([]atomic.Int64, 2),
	}
	defer bw.Close()

	// Leg 1 rests, so the flow opens on leg 0.
	bw.restFor[1].Store(int64(10 * time.Second))
	bw.restTill[1].Store(time.Now().Add(10 * time.Second).UnixMilli())

	srv.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, 1024)
			n, _ := b.Read(buf)
			if n > 0 {
				_, _ = b.Write(buf[:n])
			}
		}()
		return a, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sess, err := bw.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if first := sess.(*bondSession).firstLeg; first != 0 {
		t.Fatalf("the flow opens on leg %d, want 0", first)
	}
	up := make(chan []byte, 1)
	up <- []byte("ping")
	close(up)
	if out, err := sess.Run(ctx, Target{Host: "example.com", Port: 443}, nil, up, io.Discard, nopMeter{}); out == OutcomeError {
		t.Fatalf("%v, %v", out, err)
	}
	if leg0Streams.Load() == 0 {
		t.Fatal("leg 0 was never asked")
	}
	if bw.resting(0) <= 0 {
		t.Fatal("the mute leg does not rest: the next flow opens on it too")
	}
}
