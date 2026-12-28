package kilvater

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// A bond whose target has ended and whose client keeps its legs but never
// ends its own side is cut after closeEndWait; before, it stayed for as long
// as the client's connections lived.
func TestBondCutWhenClientNeverEndsAfterTarget(t *testing.T) {
	s := klServer()
	s.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		a, b := net.Pipe()
		b.Close() // the target ends at once
		return a, nil
	}
	oldIdle, oldWait := bondIdle.Load(), closeEndWait.Load()
	bondIdle.Store(int64(time.Hour))
	closeEndWait.Store(int64(150 * time.Millisecond))
	defer func() { bondIdle.Store(oldIdle); closeEndWait.Store(oldWait) }()

	var sid [SessionIDLen]byte
	copy(sid[:], "endwait-bond")
	body, _ := AppendJoin(nil, sid, JoinCreate, NetTCP, "example.com:443")
	upR, upW := io.Pipe() // the client's leg: open, silent, never closed by the client
	defer upW.Close()
	downR, downW := io.Pipe()
	go io.Copy(io.Discard, downR)
	done := make(chan struct{})
	cuts := bondEndCuts.Load()
	go func() { s.join("endwait", "t", body, upR, downW, nil); downW.Close(); close(done) }()

	deadline := time.After(5 * time.Second)
	for {
		bonds.mu.Lock()
		n := bonds.perKey["endwait"]
		bonds.mu.Unlock()
		if n == 0 && bondEndCuts.Load() > cuts {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("the bond is still held: %d in the table, cuts %d", n, bondEndCuts.Load()-cuts)
		case <-time.After(20 * time.Millisecond):
		}
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the leg's handler did not return after the bond was cut")
	}
}

type legPipe struct {
	io.Reader
	io.WriteCloser
}

// A client that reads the target's last megabyte slower than closeEndWait is
// not on that clock: the whole answer and a clean end reach it. One that has
// read it all and then never ends its side is cut.
func TestBondSlowReaderKeepsItsTail(t *testing.T) {
	const size = 1 << 20
	s := klServer()
	s.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { b.Write(make([]byte, size)); b.Close() }() // answers and ends
		return a, nil
	}
	oldIdle, oldWait := bondIdle.Load(), closeEndWait.Load()
	bondIdle.Store(int64(time.Hour))
	closeEndWait.Store(int64(200 * time.Millisecond))
	defer func() { bondIdle.Store(oldIdle); closeEndWait.Store(oldWait) }()

	var sid [SessionIDLen]byte
	copy(sid[:], "slow-reader")
	body, _ := AppendJoin(nil, sid, JoinCreate, NetTCP, "example.com:443")
	upR, upW := io.Pipe()
	downR, downW := io.Pipe()
	cuts := bondEndCuts.Load()
	done := make(chan struct{})
	go func() { s.join("slow", "t", body, upR, downW, nil); downW.Close(); close(done) }()
	defer func() { <-done }() // before bondIdle is put back: join reads it on its way out

	c := NewBond()
	defer upW.Close()
	defer c.Close()
	go c.RunLeg(legPipe{downR, upW}, false)
	got, p := 0, make([]byte, 64<<10)
	start := time.Now()
	for {
		n, err := c.Read(p)
		got += n
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("after %d of %d bytes: %v (cuts %d)", got, size, err, bondEndCuts.Load()-cuts)
		}
		time.Sleep(50 * time.Millisecond) // 16 reads: four times closeEndWait
	}
	if got != size || time.Since(start) < 3*time.Duration(closeEndWait.Load()) {
		t.Fatalf("read %d of %d in %v: the test did not outlast the wait", got, size, time.Since(start))
	}
	if n := bondEndCuts.Load() - cuts; n != 0 {
		t.Fatalf("cut %d times while the client was still reading", n)
	}
	// It has read everything and keeps its side open: now it is cut.
	deadline := time.After(5 * time.Second)
	for bondEndCuts.Load() == cuts {
		select {
		case <-deadline:
			t.Fatal("a client that read it all and never ended its side was not cut")
		case <-time.After(20 * time.Millisecond):
		}
	}
}
