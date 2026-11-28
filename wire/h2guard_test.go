package wire

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

// pingTap notes when the client writes an HTTP/2 PING (not an ACK) on a
// connection. The framer writes each control frame in one Write.
type pingTap struct {
	net.Conn
	mu *sync.Mutex
	at *[]time.Time
}

func (c pingTap) Write(p []byte) (int, error) {
	if len(p) == 17 && p[3] == 0x6 && p[4] == 0 {
		c.mu.Lock()
		*c.at = append(*c.at, time.Now())
		c.mu.Unlock()
	}
	return c.Conn.Write(p)
}

func guardedMux(dial func(context.Context) (net.Conn, error)) (*h2Mux, func() []time.Time) {
	var mu sync.Mutex
	var at []time.Time
	m := newH2Mux(func(ctx context.Context) (net.Conn, error) {
		c, err := dial(ctx)
		if err != nil {
			return nil, err
		}
		return pingTap{c, &mu, &at}, nil
	}, 0, 0)
	m.guard = &h2Guard{
		first: 40 * time.Millisecond, firstSpread: 40 * time.Millisecond,
		next: 150 * time.Millisecond, nextSpread: 350 * time.Millisecond,
		timeout: 200 * time.Millisecond,
	}
	return m, func() []time.Time {
		mu.Lock()
		defer mu.Unlock()
		return append([]time.Time(nil), at...)
	}
}

// A quiet connection that carries a stream is PINGed soon after its last
// bytes and then at gaps that do not repeat (D-001: the fixed timer's gaps
// were within 0.02 s of each other).
func TestH2GuardPingsWithoutABeat(t *testing.T) {
	d := &h2EchoDialer{}
	m, pings := guardedMux(d.dial)
	defer m.Close()
	a := openOrFail(t, m)
	defer a.Close()
	echo(t, a, "first")
	// Speak again just after a PING, so the next one is the short wait's and
	// not one that was already on its way.
	for n, until := len(pings()), time.Now().Add(2*time.Second); len(pings()) == n && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	skip := len(pings())
	echo(t, a, "again")
	said := time.Now()
	time.Sleep(3 * time.Second)
	at := pings()[skip:]
	if len(at) < 4 {
		t.Fatalf("%d PINGs in 3 s of quiet, want at least 4", len(at))
	}
	if first := at[0].Sub(said); first > 150*time.Millisecond {
		t.Fatalf("the first PING came %v after the last bytes, want within the short wait", first)
	}
	lo, hi := time.Hour, time.Duration(0)
	for i := 2; i < len(at); i++ {
		g := at[i].Sub(at[i-1])
		lo, hi = min(lo, g), max(hi, g)
	}
	if lo < 140*time.Millisecond {
		t.Fatalf("a gap of %v between PINGs in the quiet, shorter than the long wait", lo)
	}
	if hi-lo < 40*time.Millisecond {
		t.Fatalf("gaps between PINGs span only %v (%v to %v): an even beat", hi-lo, lo, hi)
	}
}

// A connection that carries no stream is left silent.
func TestH2GuardLeavesAnEmptyConnectionSilent(t *testing.T) {
	d := &h2EchoDialer{}
	m, pings := guardedMux(d.dial)
	defer m.Close()
	a := openOrFail(t, m)
	echo(t, a, "first")
	a.Close()
	time.Sleep(200 * time.Millisecond) // the stream's end reaches the connection
	before := len(pings())
	time.Sleep(1500 * time.Millisecond)
	if n := len(pings()) - before; n != 0 {
		t.Fatalf("%d PINGs on a connection with no streams", n)
	}
}

// One that died in silence under a stream is found and told as dead.
func TestH2GuardFindsASilentDeath(t *testing.T) {
	d := &freezeDialer{}
	var got connEnds
	m, _ := guardedMux(d.dial)
	m.onEnd = got.note
	defer m.Close()
	a := openOrFail(t, m)
	echo(t, a, "first")
	d.freeze()
	if end, _ := got.wait(t, 0); end != ConnEndDead {
		t.Fatalf("a connection that lost the guard's PING was told as %d", end)
	}
	a.Close()
}
