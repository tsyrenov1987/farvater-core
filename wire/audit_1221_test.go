package wire

import (
	"context"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// refusedOnceBond is a bond of two legs; leg bad's first tunnel stream is
// answered 502, all later ones are served.
func refusedOnceBond(t *testing.T, bad int) (*bondWire, []atomic.Int64) {
	key, hexKey := kilTestKey(t)
	srv := kilServerFor(key)
	posts := make([]atomic.Int64, 2)
	var ws []*kilWire
	for i := 0; i < 2; i++ {
		w, err := newKilWire(kilTestSpec(hexKey), func(ctx context.Context) (net.Conn, error) {
			c, s := net.Pipe()
			t.Cleanup(func() { s.Close() })
			h := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					if n := posts[i].Add(1); i == bad && n == 1 {
						rw.WriteHeader(502)
						return
					}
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
	bw := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: ws, stats: make([]legCount, 2),
		restTill: make([]atomic.Int64, 2), restFor: make([]atomic.Int64, 2)}
	t.Cleanup(func() { bw.Close() })
	return bw, posts
}

// K-1: a first leg whose stream was refused opens a new one, rather than
// asking the refused one again until it is let go for the rest of the flow.
func TestBondFirstLegComesBackAfterRefusal(t *testing.T) {
	w, posts := refusedOnceBond(t, 0)
	pacedEcho(t, w, 1<<20, 60*time.Millisecond, func() {})
	if st := w.BondStats(); st[0].Down == 0 {
		t.Fatalf("the refused first leg carried nothing: %d streams asked, fails=%d", posts[0].Load(), st[0].Fails)
	}
}

// K-2: a leg that opens just as the dial is given up is closed, not left with
// its stream open at the server.
func TestBondDialCancelledClosesLateLeg(t *testing.T) {
	defer func(d time.Duration) { bondDialStagger = d }(bondDialStagger)
	bondDialStagger = 5 * time.Millisecond
	key, hexKey := kilTestKey(t)
	srv := kilServerFor(key)
	var gaveUp, held atomic.Int64
	var wg sync.WaitGroup
	for n := 0; n < 120; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var mine atomic.Int64
			off := time.Duration(n%60-40) * 50 * time.Microsecond // -2..+1 ms around the cancel
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
			defer cancel()
			end, _ := ctx.Deadline()
			var ws []*kilWire
			for i := 0; i < 2; i++ {
				w, err := newKilWire(kilTestSpec(hexKey), func(context.Context) (net.Conn, error) {
					if i == 0 { // fails with the cancellation; the other leg arrives right around it
						<-ctx.Done()
						return nil, ctx.Err()
					}
					time.Sleep(time.Until(end.Add(off)))
					c, s := net.Pipe()
					h := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
						if r.Method == http.MethodPost {
							mine.Add(1)
							defer mine.Add(-1)
						}
						srv.ServeHTTP(rw, r)
					})
					go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: h})
					return c, nil
				})
				if err != nil {
					t.Error(err)
					return
				}
				ws = append(ws, w)
			}
			bw := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: ws, stats: make([]legCount, 2),
				restTill: make([]atomic.Int64, 2), restFor: make([]atomic.Int64, 2)}
			defer bw.Close()
			s, err := bw.Dial(ctx)
			if err == nil {
				s.Close()
				return
			}
			gaveUp.Add(1)
			time.Sleep(3 * time.Second)
			held.Add(mine.Load())
		}()
	}
	wg.Wait()
	if held.Load() > 0 || gaveUp.Load() == 0 {
		t.Fatalf("%d dials given up, %d streams still open at the server 3 s later", gaveUp.Load(), held.Load())
	}
}

// K-6: a new client and a server that salts, through the whole split path.
func TestKilvaterSplitDownlinkSalted(t *testing.T) {
	key, hexKey := kilTestKey(t)
	spec := kilTestSpec(hexKey)
	spec.Mode = "split"
	w, err := newKilWire(spec, splitDial(t, kilServerFor(key)))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := w.openTunnel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Read(make([]byte, 1)); err != nil { // the server's opening PAD
		t.Fatal(err)
	}
	if !st.(*splitConn).rd.Salted() {
		t.Fatal("the downlink came unsalted")
	}
}
