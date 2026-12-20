package wire

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// bondOver builds a bond whose legs all reach one in-process server; a nil
// entry in dead makes that leg's dial fail.
func bondOver(t *testing.T, legs int, dead map[int]bool) *bondWire {
	t.Helper()
	key, hexKey := kilTestKey(t)
	srv := kilServerFor(key)
	var ws []*kilWire
	for i := 0; i < legs; i++ {
		i := i
		w, err := newKilWire(kilTestSpec(hexKey), func(ctx context.Context) (net.Conn, error) {
			if dead[i] {
				return nil, errors.New("leg down")
			}
			c, s := net.Pipe()
			t.Cleanup(func() { s.Close() })
			go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: srv})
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
	return bw
}

func TestBondFlow(t *testing.T) {
	flowEchoOver(t, bondOver(t, 2, nil))
}

// One leg that never opens does not stop the flow.
func TestBondFlowDeadLeg(t *testing.T) {
	flowEchoOver(t, bondOver(t, 3, map[int]bool{0: true}))
}

// A few megabytes cross the bond and come back from the echo intact.
func TestBondBulk(t *testing.T) {
	w := bondOver(t, 3, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sess, err := w.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	port := echoTCP(t)
	data := make([]byte, 3<<20)
	rand.Read(data)
	up := make(chan []byte, 4)
	pr, pw := io.Pipe()
	go func() {
		sess.Run(ctx, Target{Host: "127.0.0.1", Port: port}, nil, up, pw, nopMeter{})
		pw.Close()
	}()
	go func() {
		for off := 0; off < len(data); off += 32 << 10 {
			end := off + 32<<10
			if end > len(data) {
				end = len(data)
			}
			up <- data[off:end]
		}
	}()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(pr, got); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("echo came back wrong (%v)", err)
	}
	close(up)
}

// A server whose kilvater does not know JOIN closes the leg unanswered; with
// every leg like that the path is dead, not the flow.
func TestBondOldServer(t *testing.T) {
	key, hexKey := kilTestKey(t)
	srv := kilServerFor(key)
	old := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			rw.WriteHeader(200)
			rw.(http.Flusher).Flush()
			kilvater.ReadFrame(r.Body, nil) // the JOIN: not understood, the stream ends
			return
		}
		srv.ServeHTTP(rw, r)
	})
	var ws []*kilWire
	for i := 0; i < 2; i++ {
		w, err := newKilWire(kilTestSpec(hexKey), func(ctx context.Context) (net.Conn, error) {
			c, s := net.Pipe()
			t.Cleanup(func() { s.Close() })
			go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: old})
			return c, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		ws = append(ws, w)
	}
	bw := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: ws, stats: make([]legCount, len(ws))}
	defer bw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := bw.Dial(ctx)
	if err != nil {
		t.Skipf("the old server refused the stream outright: %v", err)
	}
	up := make(chan []byte)
	o, err := sess.Run(ctx, Target{Host: "127.0.0.1", Port: echoTCP(t)}, []byte("hi"), up, io.Discard, nopMeter{})
	if !errors.Is(err, ErrWireDead) {
		t.Fatalf("outcome %v, %v; want ErrWireDead", o, err)
	}
}

func TestBondParse(t *testing.T) {
	leg := func(host string) string {
		return base64.RawURLEncoding.EncodeToString([]byte("kilvater://" + testOlcKey + "@" + host + ":443/connect?sni=" + host + "#l"))
	}
	spec, err := ParseURI("kilbond://x?leg=" + leg("a.test") + "&leg=" + leg("b.test") + "#bond%20one")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Kind != KindBond || len(spec.Legs) != 2 || spec.ID != "bond one" || spec.Host != "a.test" || spec.Legs[1].Host != "b.test" {
		t.Fatalf("%+v", spec)
	}
	if _, err := ParseURI("kilbond://x?leg=" + leg("a.test")); err == nil {
		t.Fatal("one leg parsed")
	}
	trojan := base64.RawURLEncoding.EncodeToString([]byte("trojan://pw@a.test:443#t"))
	if _, err := ParseURI("kilbond://x?leg=" + leg("a.test") + "&leg=" + trojan); err == nil {
		t.Fatal("a trojan leg parsed")
	}
}

// legCtl lets a test drop one leg's route and bring it back.
type legCtl struct {
	mu    sync.Mutex
	down  bool
	conns []net.Conn
	dials int   // successful dials
	read  int64 // bytes the client read on this leg's connections
}

type legCountConn struct {
	net.Conn
	c *legCtl
}

func (cc legCountConn) Read(p []byte) (int, error) {
	n, err := cc.Conn.Read(p)
	cc.c.mu.Lock()
	cc.c.read += int64(n)
	cc.c.mu.Unlock()
	return n, err
}

// cut drops the route: the live connections die and new dials fail.
func (c *legCtl) cut() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.down = true
	for _, x := range c.conns {
		x.Close()
	}
	c.conns = nil
}

func (c *legCtl) heal() (dials int, read int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.down = false
	return c.dials, c.read
}

func (c *legCtl) now() (int, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dials, c.read
}

// heardAll has every leg heard from just now, as after the flows before.
func heardAll(w *bondWire) {
	for i := range w.stats {
		w.stats[i].heard.Store(time.Since(legEpoch).Milliseconds() + 1)
	}
}

func bondCtl(t *testing.T, ctl []*legCtl) *bondWire {
	t.Helper()
	key, hexKey := kilTestKey(t)
	srv := kilServerFor(key)
	var ws []*kilWire
	for _, c := range ctl {
		c := c
		w, err := newKilWire(kilTestSpec(hexKey), func(ctx context.Context) (net.Conn, error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.down {
				return nil, errors.New("route down")
			}
			a, s := net.Pipe()
			t.Cleanup(func() { s.Close() })
			go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: srv})
			c.conns = append(c.conns, a)
			c.dials++
			return legCountConn{a, c}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		ws = append(ws, w)
	}
	bw := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: ws, stats: make([]legCount, len(ws)),
		restTill: make([]atomic.Int64, len(ws)), restFor: make([]atomic.Int64, len(ws))}
	t.Cleanup(func() { bw.Close() })
	return bw
}

func shrunk(w *bondWire, rejoins int) *bondWire {
	w.tune = &bondTune{20 * time.Millisecond, 80 * time.Millisecond, bondLegTries, rejoins, bondLegRejoinsAlone}
	return w
}

// pacedEcho sends size bytes in 16 KiB pieces every gap and checks they come
// back whole; during(t) runs while the flow is on.
func pacedEcho(t *testing.T, w *bondWire, size int, gap time.Duration, during func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sess, err := w.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, size)
	rand.Read(data)
	up := make(chan []byte, 4)
	pr, pw := io.Pipe()
	ran := make(chan struct{})
	defer func() { cancel(); <-ran }() // the legs are gone before the test's vars are put back
	go func() {
		defer close(ran)
		sess.Run(ctx, Target{Host: "127.0.0.1", Port: echoTCP(t)}, nil, up, pw, nopMeter{})
		pw.Close()
	}()
	go func() {
		for off := 0; off < len(data); off += 16 << 10 {
			up <- data[off:min(off+16<<10, len(data))]
			time.Sleep(gap)
		}
	}()
	go during()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(pr, got); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("echo came back wrong (%v)", err)
	}
	close(up)
}

// A leg whose route drops mid-flow and stays down for a while comes back into
// the same flow once the route is back (before 16.11 one failed reopen let it
// go for the rest of the flow); the flow never breaks.
func TestBondLegRejoinsAfterOutage(t *testing.T) {
	ctl := []*legCtl{{}, {}}
	var afterDials int
	var afterRead int64
	done := make(chan struct{})
	w := shrunk(bondCtl(t, ctl), 50)
	pacedEcho(t, w, 1<<20, 25*time.Millisecond, func() {
		defer close(done)
		time.Sleep(300 * time.Millisecond)
		ctl[1].cut()
		time.Sleep(400 * time.Millisecond) // several reopens fail meanwhile
		afterDials, afterRead = ctl[1].heal()
	})
	<-done
	d, r := ctl[1].now()
	if d <= afterDials || r <= afterRead {
		t.Fatalf("leg 1 never came back: dials %d→%d, read %d→%d", afterDials, d, afterRead, r)
	}
	st := w.BondStats()
	if len(st) < 2 || st[1].Drops < 1 || st[1].Backs < 1 || st[1].Fails < 1 || st[0].Down == 0 || st[1].Down == 0 || len(st[1].Why) == 0 || st[1].Ms == 0 {
		t.Fatalf("leg stats don't show the outage: %+v", st)
	}
}

// A leg that stays down past bondLegRejoins is let go; the flow finishes on
// the other leg.
func TestBondLegLetGoFlowLives(t *testing.T) {
	ctl := []*legCtl{{}, {}}
	var at int
	done := make(chan struct{})
	pacedEcho(t, shrunk(bondCtl(t, ctl), 3), 1<<20, 20*time.Millisecond, func() {
		defer close(done)
		time.Sleep(200 * time.Millisecond)
		ctl[1].cut()
		time.Sleep(600 * time.Millisecond) // 3 reopens × ≤80 ms: given up
		at, _ = ctl[1].heal()
	})
	<-done
	if d, _ := ctl[1].now(); d != at {
		t.Fatalf("leg 1 dialed again after it was let go: %d→%d", at, d)
	}
}

// When no other leg carries, a dropped leg stops after bondLegRejoinsAlone and
// the flow ends instead of hanging on a server that lost the bond.
func TestBondAloneLegGivesUp(t *testing.T) {
	ctl := []*legCtl{{}}
	w := shrunk(bondCtl(t, ctl), 50)
	w.legs = append(w.legs, w.legs[0]) // satisfy two legs on one route
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := w.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	up := make(chan []byte)
	res := make(chan error, 1)
	go func() {
		_, err := sess.Run(ctx, Target{Host: "127.0.0.1", Port: echoTCP(t)}, []byte("hi"), up, io.Discard, nopMeter{})
		res <- err
	}()
	defer func() { cancel(); <-res }()
	time.Sleep(300 * time.Millisecond)
	ctl[0].cut()
	select {
	case err := <-res:
		res <- err
	case <-time.After(3 * time.Second):
		t.Fatal("flow hung with every route down")
	}
}

// A leg that never got into a flow is left alone by the next flows for a
// while (it does not knock on its door from every flow), is tried again once
// the rest is over, and rests no more after it got in.
func TestBondLegRestsBetweenFlows(t *testing.T) {
	defer func(a, b time.Duration) { bondLegRest, bondLegRestMax = a, b }(bondLegRest, bondLegRestMax)
	bondLegRest, bondLegRestMax = 2*time.Second, 2*time.Second
	ctl := []*legCtl{{}, {}}
	w := shrunk(bondCtl(t, ctl), 3)
	ctl[0].cut()
	flow := func() { pacedEcho(t, w, 512<<10, 10*time.Millisecond, func() {}) }
	tries := func() int64 { return w.BondStats()[0].Fails }
	flow()
	first := tries()
	if first == 0 || w.resting(0) <= 0 {
		t.Fatalf("the dead leg: %d fails, resting %v", first, w.resting(0))
	}
	flow()
	if n := tries(); n != first {
		t.Fatalf("a resting leg was tried by the next flow: fails %d -> %d", first, n)
	}
	ctl[0].heal()
	time.Sleep(w.resting(0) + 50*time.Millisecond)
	pacedEcho(t, w, 2<<20, 2*time.Millisecond, func() {})
	st := w.BondStats()[0]
	if st.Down == 0 || w.resting(0) > 0 {
		t.Fatalf("the leg did not come back after its rest: %+v, resting %v", st, w.resting(0))
	}
}

// spare= marks the legs to spare; all of them at once is none.
func TestBondParseSpare(t *testing.T) {
	leg := func(n string) string {
		return "leg=" + base64.RawURLEncoding.EncodeToString([]byte("kilvater://"+strings.Repeat("ab", 32)+"@h"+n+".example:443#l"+n))
	}
	base := "kilbond://b@h:443?" + leg("0") + "&" + leg("1")
	for in, want := range map[string][2]bool{"": {false, false}, "&spare=0": {true, false}, "&spare=1,7,x": {false, true}, "&spare=0&spare=1": {false, false}} {
		spec, err := ParseURI(base + in + "#b")
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got := [2]bool{spec.Legs[0].Spare, spec.Legs[1].Spare}; got != want {
			t.Errorf("%q: spare %v, want %v", in, got, want)
		}
	}
}

// bondHung builds a bond whose legs listed in hung take the dial and never
// answer it (an entry that took the SYN and went silent); dials counts each
// leg's dials.
func bondHung(t *testing.T, legs int, hung map[int]bool) (*bondWire, []atomic.Int64) {
	t.Helper()
	key, hexKey := kilTestKey(t)
	srv := kilServerFor(key)
	dials := make([]atomic.Int64, legs)
	var ws []*kilWire
	for i := 0; i < legs; i++ {
		i := i
		w, err := newKilWire(kilTestSpec(hexKey), func(ctx context.Context) (net.Conn, error) {
			dials[i].Add(1)
			if hung[i] {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			c, s := net.Pipe()
			t.Cleanup(func() { s.Close() })
			go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: srv})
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
	return bw, dials
}

// A first leg whose entry hangs does not take the bond down with it: the next
// leg starts beside it and carries the flow, the hung leg rests, and the flow
// after that one starts with the leg that answers.
func TestBondDialHungFirstLeg(t *testing.T) {
	defer func(d time.Duration) { bondDialStagger = d }(bondDialStagger)
	bondDialStagger = 100 * time.Millisecond
	w, dials := bondHung(t, 3, map[int]bool{0: true})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second) // well under a hung dial
	defer cancel()
	t0 := time.Now()
	sess, err := w.Dial(ctx)
	if err != nil {
		t.Fatalf("the bond failed on a hung first leg after %v: %v", time.Since(t0), err)
	}
	if took := time.Since(t0); took > time.Second {
		t.Fatalf("the bond waited %v on the hung leg", took)
	}
	if leg := sess.(*bondSession).firstLeg; leg != 1 {
		t.Fatalf("first leg %d, want 1", leg)
	}
	sess.Close()
	if w.resting(0) <= 0 || w.resting(1) > 0 || w.resting(2) > 0 {
		t.Fatalf("resting: %v %v %v, want only the hung leg", w.resting(0), w.resting(1), w.resting(2))
	}
	before := dials[0].Load()
	t0 = time.Now()
	sess, err = w.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sess.Close()
	if took := time.Since(t0); took > 80*time.Millisecond {
		t.Fatalf("the next flow still waited %v on the resting leg", took)
	}
	if n := dials[0].Load(); n != before {
		t.Fatalf("the resting leg was dialed by the next Dial: %d -> %d", before, n)
	}
}

// With every leg hung nothing rests (the network is down, not a leg) and Dial
// ends with the caller's deadline.
func TestBondDialAllHung(t *testing.T) {
	defer func(d time.Duration) { bondDialStagger = d }(bondDialStagger)
	bondDialStagger = 50 * time.Millisecond
	w, dials := bondHung(t, 3, map[int]bool{0: true, 1: true, 2: true})
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	if _, err := w.Dial(ctx); err == nil {
		t.Fatal("a bond with every leg hung opened")
	}
	for i := range dials {
		if dials[i].Load() == 0 {
			t.Fatalf("leg %d was never tried", i)
		}
		if w.resting(i) > 0 {
			t.Fatalf("leg %d rests after an outage of all", i)
		}
	}
}

// A leg that answers at once keeps the others undialed by Dial.
func TestBondDialFirstLegAlone(t *testing.T) {
	w, dials := bondHung(t, 3, nil)
	sess, err := w.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	sess.Close()
	if a, b := dials[1].Load(), dials[2].Load(); a != 0 || b != 0 {
		t.Fatalf("Dial knocked on the other legs: %d %d", a, b)
	}
}

// A flow shorter than bondSpareJoin never opens the spared leg; a longer one
// has it joined.
func TestBondSpareJoinsLate(t *testing.T) {
	defer func(d time.Duration) { bondSpareJoin = d }(bondSpareJoin)
	for _, sp := range []int{1, 2} {
		bondSpareJoin = 5 * time.Second
		ctl := []*legCtl{{}, {}, {}}
		w := bondCtl(t, ctl)
		w.legs[sp].spec.Spare = true
		heardAll(w)
		pacedEcho(t, w, 16<<10, 0, func() {})
		if d, _ := ctl[sp].now(); d != 0 {
			t.Fatalf("spare=%d: a short flow opened the spared leg: %d dials", sp, d)
		}
		bondSpareJoin = 50 * time.Millisecond
		pacedEcho(t, w, 1<<20, 10*time.Millisecond, func() {})
		if d, _ := ctl[sp].now(); d == 0 {
			t.Fatalf("spare=%d: a flow of 640 ms never joined the spared leg", sp)
		}
	}
}

// A spared leg that is the only one beside the first joins at once: the first
// leg may open and then say nothing (frozen by the white lists).
func TestBondSpareJoinsWhenFirstLegMute(t *testing.T) {
	defer func(d time.Duration) { bondSpareJoin = d }(bondSpareJoin)
	bondSpareJoin = 10 * time.Second
	key, hexKey := kilTestKey(t)
	srv := kilServerFor(key)
	var dials [2]atomic.Int64
	var ws []*kilWire
	for i := 0; i < 2; i++ {
		i := i
		w, err := newKilWire(kilTestSpec(hexKey), func(ctx context.Context) (net.Conn, error) {
			dials[i].Add(1)
			c, s := net.Pipe()
			t.Cleanup(func() { s.Close() })
			var h http.Handler = srv
			if i == 0 { // the edge takes the stream and what is sent on it, and answers nothing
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
	bw.legs[1].spec.Spare = true
	t0 := time.Now()
	pacedEcho(t, bw, 16<<10, 0, func() {})
	if took := time.Since(t0); took > 4*time.Second { // 0.9–1.3 s as before; held back, 10 s
		t.Fatalf("a flow on a mute first leg took %v", took)
	}
	if dials[1].Load() == 0 {
		t.Fatal("the spared leg never joined")
	}
}

// A third leg whose opens hang carries nothing: the spared leg beside a mute
// first leg still joins at once.
func TestBondSpareJoinsWhenOtherLegHangs(t *testing.T) {
	defer func(d time.Duration) { bondSpareJoin = d }(bondSpareJoin)
	bondSpareJoin = 10 * time.Second
	key, hexKey := kilTestKey(t)
	srv := kilServerFor(key)
	var dials [3]atomic.Int64
	var ws []*kilWire
	for i := 0; i < 3; i++ {
		i := i
		w, err := newKilWire(kilTestSpec(hexKey), func(ctx context.Context) (net.Conn, error) {
			dials[i].Add(1)
			if i == 1 { // the open never comes back
				<-ctx.Done()
				return nil, ctx.Err()
			}
			c, s := net.Pipe()
			t.Cleanup(func() { s.Close() })
			var h http.Handler = srv
			if i == 0 {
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
	bw.legs[2].spec.Spare = true
	t0 := time.Now()
	pacedEcho(t, bw, 16<<10, 0, func() {})
	if took := time.Since(t0); took > 4*time.Second { // 0.9–1.3 s as before; held back, 10 s
		t.Fatalf("a flow on a mute first leg took %v", took)
	}
	if dials[2].Load() == 0 {
		t.Fatal("the spared leg never joined")
	}
}

// A flow whose first leg ends does not wait out bondSpareJoin for the spared
// leg, though another leg carries: the spared one joins at once.
func TestBondSpareWakesWhenFirstLegEnds(t *testing.T) {
	defer func(d time.Duration) { bondSpareJoin = d }(bondSpareJoin)
	bondSpareJoin = 10 * time.Second
	ctl := []*legCtl{{}, {}, {}}
	w := shrunk(bondCtl(t, ctl), 50)
	w.legs[2].spec.Spare = true
	heardAll(w)
	var took time.Duration
	done := make(chan struct{})
	pacedEcho(t, w, 1<<20, 10*time.Millisecond, func() {
		defer close(done)
		time.Sleep(100 * time.Millisecond)
		if d, _ := ctl[2].now(); d != 0 {
			return
		}
		t0 := time.Now()
		ctl[0].cut()
		for time.Since(t0) < 5*time.Second {
			if d, _ := ctl[2].now(); d > 0 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		took = time.Since(t0)
		ctl[0].heal()
	})
	<-done
	if took == 0 {
		t.Fatal("the spared leg was opened before the first leg ended")
	}
	if took > 3*time.Second { // at once: some 0.1 s; held back, 10 s
		t.Fatalf("the spared leg joined %v after the first leg ended", took)
	}
}

// What the legs were heard doing on the old network is forgotten on a new one:
// the spared leg beside a mute first leg joins at once.
func TestBondNetChangedForgetsHeard(t *testing.T) {
	w := bondCtl(t, []*legCtl{{}, {}, {}})
	heardAll(w)
	s := &bondSession{w: w, firstLeg: 0}
	if !s.othersCarry(2) {
		t.Fatal("leg 1, heard just now, does not carry")
	}
	w.NetChanged(time.Now())
	if s.othersCarry(2) {
		t.Fatal("leg 1 carries on the new network on what it did on the old one")
	}
	a, c := net.Pipe()
	defer a.Close()
	defer c.Close()
	go c.Write([]byte("x"))
	old := countedLeg{a, &w.stats[1], w.net.Load() - 1, &w.net} // a stream that outlived the change
	if _, err := old.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if s.othersCarry(2) {
		t.Fatal("a stream of the old network had leg 1 heard on the new one")
	}
}

// An answer is trusted past bondCarryFresh only while the leg is heard from.
func TestBondAnswerTrustNeedsHeard(t *testing.T) {
	w := bondCtl(t, []*legCtl{{}, {}})
	w.udp = make([]atomic.Int64, 2)
	old := (time.Since(legEpoch)-bondCarryFresh-time.Second).Milliseconds()<<2 | legAnswers
	w.udp[0].Store(old)
	w.udp[1].Store(old)
	w.stats[1].heard.Store(time.Since(legEpoch).Milliseconds() + 1)
	if w.legUDP(0) != 0 || w.markState(0, old) != 0 {
		t.Fatal("a leg silent past bondCarryFresh is still trusted")
	}
	if w.legUDP(1) != legAnswers {
		t.Fatal("a leg heard from lost its trust before bondAnswerTrust")
	}
}
