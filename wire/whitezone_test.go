package wire

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// zoneBond is a bond whose legs in white reach the server through an always
// metered entrance that refuses this client's address, and the rest through a
// free one. posts counts the streams each leg asked for.
func zoneBond(t *testing.T, legs int, white map[int]bool) (*bondWire, []atomic.Int64) {
	t.Helper()
	key, hexKey := kilTestKey(t)
	srv := kilServerFor(key)
	srv.Metrics = kilvater.NewMetrics(nil)
	srv.SetWhiteHosts(kilvater.WhiteHosts{"st7.test": kilvater.WhiteAlways})
	srv.SetWhiteZone(kilvater.WhiteZone{RefuseHome: true,
		Mobile: map[netip.Prefix]bool{netip.MustParsePrefix("100.64.0.0/16"): true}})
	posts := make([]atomic.Int64, legs)
	var ws []*kilWire
	for i := range legs {
		w, err := newKilWire(kilTestSpec(hexKey), func(context.Context) (net.Conn, error) {
			c, s := net.Pipe()
			t.Cleanup(func() { s.Close() })
			h := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts[i].Add(1)
				}
				if white[i] {
					r.Host = "st7.test"
					r.Header.Set("X-Forwarded-For", "192.0.2.1")
				}
				srv.ServeHTTP(rw, r)
			})
			go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: h})
			return c, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		ws = append(ws, w)
	}
	bw := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: ws, stats: make([]legCount, legs),
		restTill: make([]atomic.Int64, legs), restFor: make([]atomic.Int64, legs)}
	t.Cleanup(func() { bw.Close() })
	return bw, posts
}

// A leg refused for its place, before any frame of it is read, leaves the flow
// whole on the other legs, whether the flow was opened on it or not, and is
// asked again only at the pause of a dead leg, then rests between flows.
func TestBondWhiteLegOutOfZone(t *testing.T) {
	for name, bad := range map[string]int{"first": 0, "second": 1} {
		t.Run(name, func(t *testing.T) {
			w, posts := zoneBond(t, 2, map[int]bool{bad: true})
			start := time.Now()
			pacedEcho(t, w, 2<<20, 50*time.Millisecond, func() {}) // ~6.4 s: longer than the leg's tries
			took := time.Since(start)
			n := posts[bad].Load()
			if n == 0 || n > bondLegTries+1 || n > int64(took/bondLegRetry)+1 {
				t.Errorf("the refused leg was asked %d times in %v", n, took)
			}
			if st := w.BondStats(); st[bad].Down != 0 || st[1-bad].Down == 0 {
				t.Errorf("the legs carried %d and %d", st[bad].Down, st[1-bad].Down)
			}
			if w.resting(bad) <= 0 {
				t.Error("the refused leg does not rest")
			}
			pacedEcho(t, w, 256<<10, time.Millisecond, func() {})
			if again := posts[bad].Load(); again != n {
				t.Errorf("the next flow asked the resting leg: %d -> %d", n, again)
			}
		})
	}
}

// With no other way the flow fails, as a dead path does, so that the client
// takes another one: it neither hangs nor knocks without a pause.
func TestBondOnlyWhiteLegsOutOfZone(t *testing.T) {
	w, posts := zoneBond(t, 2, map[int]bool{0: true, 1: true})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	sess, err := w.Dial(ctx)
	if err == nil {
		_, err = sess.Run(ctx, Target{Host: "127.0.0.1", Port: echoTCP(t)}, []byte("hi"), make(chan []byte), io.Discard, nopMeter{})
	}
	if err == nil || ctx.Err() != nil {
		t.Errorf("a flow with no way in ended with %v after %v", err, time.Since(start))
	}
	for i := range posts {
		if n := posts[i].Load(); n > bondLegTries+1 {
			t.Errorf("leg %d was asked %d times in %v", i, n, time.Since(start))
		}
	}
	t.Logf("failed after %v: %v", time.Since(start), err)
}
