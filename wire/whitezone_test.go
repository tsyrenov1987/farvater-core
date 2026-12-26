package wire

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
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
	w, posts, _ := zoneBondMoving(t, legs, white, 0)
	return w, posts
}

// zoneBondMoving is zoneBond with a client that changes networks on move: the
// free legs' connections break and new ones open only if free is up; the
// client's address is a mobile one if in, else the white connections break too.
// A refusal takes slow; if that is negative, it never comes while the free
// legs are down.
func zoneBondMoving(t *testing.T, legs int, white map[int]bool, slow time.Duration) (*bondWire, []atomic.Int64, func(up, in bool)) {
	t.Helper()
	key, hexKey := kilTestKey(t)
	srv := kilServerFor(key)
	srv.Metrics = kilvater.NewMetrics(nil)
	srv.SetWhiteHosts(kilvater.WhiteHosts{"st7.test": kilvater.WhiteAlways})
	srv.SetWhiteZone(kilvater.WhiteZone{RefuseHome: true,
		Mobile: map[netip.Prefix]bool{netip.MustParsePrefix("100.64.0.0/16"): true}})
	posts := make([]atomic.Int64, legs)
	var in, down atomic.Bool
	mute := slow < 0 // the white entrance takes the stream and says nothing once the free legs are down
	var mu sync.Mutex
	conns := map[bool][]net.Conn{} // by white
	var ws []*kilWire
	for i := range legs {
		w, err := newKilWire(kilTestSpec(hexKey), func(context.Context) (net.Conn, error) {
			if !white[i] && down.Load() {
				return nil, io.ErrClosedPipe
			}
			c, s := net.Pipe()
			mu.Lock()
			conns[white[i]] = append(conns[white[i]], s)
			mu.Unlock()
			t.Cleanup(func() { s.Close() })
			h := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts[i].Add(1)
				}
				if white[i] {
					r.Host = "st7.test"
					r.Header.Set("X-Forwarded-For", "192.0.2.1")
					if in.Load() {
						r.Header.Set("X-Forwarded-For", "100.64.0.9")
					} else if mute && down.Load() {
						_, _ = io.Copy(io.Discard, r.Body)
						return
					} else {
						time.Sleep(slow)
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
	bw := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: ws, stats: make([]legCount, legs),
		restTill: make([]atomic.Int64, legs), restFor: make([]atomic.Int64, legs)}
	t.Cleanup(func() { bw.Close() })
	return bw, posts, func(up, zone bool) {
		mu.Lock()
		defer mu.Unlock()
		in.Store(zone)
		down.Store(!up)
		for _, w := range []bool{false, true} {
			if w && zone {
				break
			}
			for _, c := range conns[w] {
				c.Close()
			}
			conns[w] = nil
		}
	}
}

// A flow whose white leg was refused lives on over that leg when the client
// comes under the white lists and the free leg dies: after the leg's tries ran
// out, during the last of them, or while the leg rests for an earlier flow.
func TestBondWhiteLegOnEnteringZone(t *testing.T) {
	for _, c := range []struct {
		name  string
		after time.Duration // the client moves this long after the last of the posts
		slow  time.Duration // how long a refusal takes
		rests bool
		posts int64 // the tries before that
	}{
		{"tries over", time.Second, 0, false, bondLegTries + 1},
		{"last try", 50 * time.Millisecond, 200 * time.Millisecond, false, bondLegTries + 1},
		{"resting", 1500 * time.Millisecond, 0, true, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, posts, move := zoneBondMoving(t, 2, map[int]bool{1: true}, c.slow)
			w.tune = &bondTune{20 * time.Millisecond, 80 * time.Millisecond, bondLegTries, bondLegRejoins, bondLegRejoinsAlone}
			if c.rests {
				w.rested(1, false)
			}
			go func() {
				for till := time.Now().Add(2 * time.Second); posts[1].Load() < c.posts && time.Now().Before(till); {
					time.Sleep(5 * time.Millisecond)
				}
				time.Sleep(c.after)
				if n := posts[1].Load(); n != c.posts {
					t.Errorf("%d tries before the client moved, want %d", n, c.posts)
				}
				move(false, true)
			}()
			pacedEcho(t, w, 1<<20, 50*time.Millisecond, func() {}) // ~3 s
			if st := w.BondStats(); st[1].Down == 0 {
				t.Error("the white leg carried nothing")
			}
		})
	}
}

// The same after the network was gone for longer than the white leg's tries, or
// after the client left the zone for longer than a leg that carried is retried.
func TestBondWhiteLegMovesTwice(t *testing.T) {
	for _, c := range []struct {
		name  string
		first bool // the flow starts in the zone, on the white leg alone
		gap   time.Duration
	}{
		{"an outage, then the zone", false, 300 * time.Millisecond},
		{"the zone, home, the zone", true, 1500 * time.Millisecond},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, posts, move := zoneBondMoving(t, 2, map[int]bool{1: true}, 0)
			w.tune = &bondTune{40 * time.Millisecond, 80 * time.Millisecond, 2, 4, 20}
			if c.first {
				move(false, true)
			}
			go func() {
				time.Sleep(700 * time.Millisecond)
				if c.first {
					move(true, false)
				} else {
					move(false, false)
				}
				time.Sleep(c.gap)
				if !c.first {
					move(true, false)
				}
				time.Sleep(500 * time.Millisecond)
				n := posts[1].Load()
				time.Sleep(300 * time.Millisecond)
				if again := posts[1].Load(); again != n {
					t.Errorf("the white leg is asked while the free one carries: %d -> %d", n, again)
				}
				move(false, true)
			}()
			pacedEcho(t, w, 3<<19, 50*time.Millisecond, func() {}) // ~5 s
			if st := w.BondStats(); st[0].Down == 0 || st[1].Down == 0 {
				t.Errorf("the legs carried %d and %d", st[0].Down, st[1].Down)
			}
		})
	}
}

// A free leg that drops and is back at once does not have the refused one asked
// again, be it out of tries or resting for an earlier flow.
func TestBondWhiteLegOnShortBreaks(t *testing.T) {
	for _, c := range []struct {
		name  string
		rests bool
		posts int64
	}{{"tries over", false, 3}, {"resting", true, 0}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w, posts, move := zoneBondMoving(t, 2, map[int]bool{1: true}, 0)
			w.tune = &bondTune{300 * time.Millisecond, 400 * time.Millisecond, 2, bondLegRejoins, bondLegRejoinsAlone}
			if c.rests {
				w.rested(1, false)
			}
			go func() {
				time.Sleep(1200 * time.Millisecond)
				for range 4 {
					move(true, false)
					time.Sleep(900 * time.Millisecond)
				}
			}()
			pacedEcho(t, w, 7<<18, 50*time.Millisecond, func() {}) // ~5.5 s
			if n := posts[1].Load(); n != c.posts {
				t.Errorf("the refused leg was asked %d times, want %d", n, c.posts)
			}
		})
	}
}

// A resting leg woken by a break stops asking once the flow is carried again.
func TestBondWhiteLegRestsAgain(t *testing.T) {
	w, posts, move := zoneBondMoving(t, 2, map[int]bool{1: true}, 0)
	w.tune = &bondTune{100 * time.Millisecond, 100 * time.Millisecond, 50, 50, 50}
	w.rested(1, false)
	go func() {
		time.Sleep(1200 * time.Millisecond)
		move(false, false)
		time.Sleep(600 * time.Millisecond) // longer than bare waits
		move(true, false)
		time.Sleep(400 * time.Millisecond)
		n := posts[1].Load()
		time.Sleep(700 * time.Millisecond)
		if again := posts[1].Load(); n == 0 || again != n {
			t.Errorf("the resting leg was asked %d times in the break, then %d more", n, again-n)
		}
	}()
	pacedEcho(t, w, 5<<18, 50*time.Millisecond, func() {}) // ~4 s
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

// A flow that lost its free leg for good ends soon, also when the white
// entrance takes the leg's stream and says nothing.
func TestBondWhiteLegMuteOnBareFlow(t *testing.T) {
	for _, c := range []struct {
		white int
		rests bool
		retry time.Duration
		alone int
	}{
		{1, false, 100 * time.Millisecond, bondLegRejoinsAlone},
		{1, true, 100 * time.Millisecond, bondLegRejoinsAlone},
		{0, false, 300 * time.Millisecond, 6}, // the flow's first leg, mute for longer than bondRestJoin
	} {
		white, rests := c.white, c.rests
		w, posts, move := zoneBondMoving(t, 2, map[int]bool{white: true}, -1)
		w.tune = &bondTune{c.retry, 400 * time.Millisecond, 2, bondLegRejoins, c.alone}
		if rests {
			w.rested(white, false)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		sess, err := w.Dial(ctx)
		if err != nil {
			t.Fatal(err)
		}
		up := make(chan []byte, 1)
		up <- []byte("ping")
		var n int64
		var cut time.Time
		var rest time.Duration
		go func() {
			time.Sleep(1500 * time.Millisecond)
			n, cut, rest = posts[white].Load(), time.Now(), w.resting(white)
			move(false, false)
		}()
		if _, err := sess.Run(ctx, Target{Host: "127.0.0.1", Port: echoTCP(t)}, nil, up, io.Discard, nopMeter{}); err == nil || ctx.Err() != nil {
			t.Fatalf("white leg %d, rests %v: the flow ended with %v, %v", white, rests, err, ctx.Err())
		}
		if took := time.Since(cut); took > 6*time.Second {
			t.Errorf("white leg %d, rests %v: the flow hung for %v", white, rests, took)
		} else if t.Logf("white leg %d, rests %v: over in %v", white, rests, took); posts[white].Load() == n {
			t.Errorf("white leg %d, rests %v: the white leg was not asked", white, rests)
		}
		if now := w.resting(white); (rests || white == 0) && (rest <= 0 || now > rest) {
			t.Errorf("the break made the leg's rest longer: %v, was %v", now, rest)
		}
	}
}
