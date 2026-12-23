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

// A flow whose first leg takes what is sent and answers nothing does not wait
// out the rest of the other legs: one that rests is asked, and carries it. A
// flow the server answers leaves the resting leg alone.
func TestBondRestingLegJoinsWhenFirstLegMute(t *testing.T) {
	for _, mute := range []bool{true, false} {
		key, hexKey := kilTestKey(t)
		srv := kilServerFor(key)
		var dials [2]atomic.Int64
		var ws []*kilWire
		for i := 0; i < 2; i++ {
			w, err := newKilWire(kilTestSpec(hexKey), func(ctx context.Context) (net.Conn, error) {
				dials[i].Add(1)
				c, s := net.Pipe()
				t.Cleanup(func() { s.Close() })
				var h http.Handler = srv
				if i == 0 && mute {
					h = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) })
				}
				go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: h})
				return c, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			ws = append(ws, w)
		}
		bw := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: ws, stats: make([]legCount, len(ws)),
			restTill: make([]atomic.Int64, len(ws)), restFor: make([]atomic.Int64, len(ws))}
		t.Cleanup(func() { bw.Close() })
		bw.restFor[1].Store(int64(10 * time.Second))
		bw.restTill[1].Store(time.Now().Add(10 * time.Second).UnixMilli())
		size, gap := 16<<10, time.Duration(0)
		if !mute {
			size, gap = 512<<10, 100*time.Millisecond // it outlives bondRestJoin
		}
		t0 := time.Now()
		pacedEcho(t, bw, size, gap, func() {})
		took := time.Since(t0)
		t.Logf("mute=%v took %v, dials of the resting leg %d", mute, took, dials[1].Load())
		if mute && took > 5*time.Second { // the switchboard gives a flow 6 s to its first byte
			t.Errorf("a flow on a mute first leg took %v beside a resting leg", took)
		}
		if !mute && dials[1].Load() != 0 {
			t.Error("a flow that was answered asked the resting leg")
		}
	}
}
