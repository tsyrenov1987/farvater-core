package kilvater

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// KV-R6: the legs of a new bond start apart, each with JoinCreate. When the
// target does not answer, the leg that comes after the bond is gone is told
// the same and the target is not dialled a second time; once bondIdle is over
// the bond is forgotten.
func TestBondLateLegDoesNotDialAgain(t *testing.T) {
	old := bondIdle.Load()
	bondIdle.Store(int64(300 * time.Millisecond))
	defer func() {
		// A bond is buried after its leg is told, by its own goroutine: the
		// last one is waited for, and its tomb goes with the test's bondIdle.
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			bonds.mu.Lock()
			if len(bonds.m) == 0 || time.Now().After(end) {
				bonds.gone = map[string]bondTomb{}
				bondIdle.Store(old)
				bonds.mu.Unlock()
				return
			}
			bonds.mu.Unlock()
		}
	}()
	var dials atomic.Int32
	s := klServer()
	s.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("refused")
	}
	var sid [SessionIDLen]byte
	copy(sid[:], "kv-r6-late-leg")
	body, _ := AppendJoin(nil, sid, JoinCreate, NetTCP, "example.com:443")
	join := func() byte {
		upR, upW := io.Pipe()
		downR, downW := io.Pipe()
		done := make(chan struct{})
		go func() { s.join("r6", "t", body, upR, downW, nil); downW.Close(); close(done) }()
		typ, fb, err := readSkipPad(downR)
		go io.Copy(io.Discard, downR)
		upW.Close()
		<-done
		if err != nil || typ != FrameClose || len(fb) == 0 {
			t.Fatalf("leg: frame %d, %v; want CLOSE", typ, err)
		}
		return fb[0]
	}
	for i := 0; i < 3; i++ {
		if c := join(); c != 1 {
			t.Fatalf("leg %d: CLOSE %d, want 1 (the dial failed)", i, c)
		}
	}
	if n := dials.Load(); n != 1 {
		t.Fatalf("the target was dialled %d times for one bond, want 1", n)
	}
	var live, perKey int
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) { // buried just after the legs are told
		bonds.mu.Lock()
		live, perKey = len(bonds.m), bonds.perKey["r6"]
		bonds.mu.Unlock()
		if live == 0 && perKey == 0 || time.Now().After(end) {
			break
		}
	}
	if live != 0 || perKey != 0 {
		t.Fatalf("a bond that is over still counts: %d in the table, %d of the key", live, perKey)
	}
	time.Sleep(time.Duration(bondIdle.Load()) + 50*time.Millisecond)
	join()
	if n := dials.Load(); n != 2 {
		t.Fatalf("after bondIdle: %d dials, want 2 (the bond was forgotten)", n)
	}
}

// KV-R6: bonds that are over are kept for bondIdle and no longer, however
// many session ids come and go, and never more than bondTombMax of them.
func TestBondTombsBounded(t *testing.T) {
	tb := &bondTable{m: map[string]*srvBond{}, perKey: map[string]int{}, gone: map[string]bondTomb{}}
	key := func(i int) string {
		var k [8]byte
		binary.BigEndian.PutUint64(k[:], uint64(i))
		return string(k[:])
	}
	now := time.Unix(1000, 0)
	i := 0
	churn := func(n int, step time.Duration) {
		for ; n > 0; n-- {
			sb := &srvBond{label: "k"}
			tb.m[key(i)] = sb
			tb.perKey["k"]++
			tb.bury(key(i), sb, 1, now)
			i++
			now = now.Add(step)
		}
	}
	// Ten bonds a second for ten bondIdle: what is kept is what ended
	// within the last two (the sweep runs once per bondIdle).
	per := int(time.Duration(bondIdle.Load()) / (100 * time.Millisecond))
	churn(10*per, 100*time.Millisecond)
	if n := len(tb.gone); n > 2*per+1 {
		t.Fatalf("%d bonds remembered after %d ended over ten bondIdle, want at most %d", n, 10*per, 2*per+1)
	}
	if len(tb.m) != 0 || len(tb.perKey) != 0 {
		t.Fatalf("live table not empty: %d bonds, %d keys", len(tb.m), len(tb.perKey))
	}
	if _, over := tb.buried(key(i-1), now); !over {
		t.Fatal("a bond that has just ended is not remembered")
	}
	if _, over := tb.buried(key(i-1), now.Add(time.Duration(bondIdle.Load()))); over {
		t.Fatal("a bond is remembered past bondIdle")
	}
	// A burst within one bondIdle stops at the cap.
	churn(bondTombMax+100, 0)
	if n := len(tb.gone); n > bondTombMax {
		t.Fatalf("%d bonds remembered, cap %d", n, bondTombMax)
	}
	// A bond the table no longer holds (idled out) leaves nothing behind.
	before := len(tb.gone)
	tb.bury("absent", &srvBond{label: "k"}, 2, now)
	if len(tb.gone) != before {
		t.Fatal("a bond that was not in the table was remembered")
	}
}

// KV-R6: a wait for the key's rate ends when the stream's context does.
func TestPaceEndsWithContext(t *testing.T) {
	var at atomic.Pointer[pacer]
	at.Store(newPacer(64 << 10))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan time.Duration, 1)
	start := time.Now()
	go func() { pace(ctx, &at, 10<<20); done <- time.Since(start) }() // owes pacerMaxWait
	select {
	case d := <-done:
		t.Fatalf("pace came back after %v with the debt unpaid and the context live", d)
	case <-time.After(150 * time.Millisecond):
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("pace still waits a second after its context ended")
	}
	// One that is over before the wait does not wait at all.
	start = time.Now()
	pace(ctx, &at, 10<<20)
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("pace waited %v under a context that had ended", d)
	}
}

// KV-R6: a UDP association goes through Server.Dial as a TCP stream does.
func TestUDPUsesServerDial(t *testing.T) {
	var got atomic.Value
	s := klServer()
	s.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		got.Store(network + " " + addr)
		return nil, errors.New("refused")
	}
	downR, downW := io.Pipe()
	upR, upW := io.Pipe()
	defer upW.Close()
	go func() { s.udp(context.Background(), "192.0.2.1:53", upR, downW, nil); downW.Close() }()
	if typ, _, err := readSkipPad(downR); err != nil || typ != FrameClose {
		t.Fatalf("frame %d, %v; want CLOSE", typ, err)
	}
	if g, _ := got.Load().(string); g != "udp 192.0.2.1:53" {
		t.Fatalf("Server.Dial got %q, want the UDP target", g)
	}
}
