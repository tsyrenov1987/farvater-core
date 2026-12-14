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
	oldIdle, oldWait := bondIdle, closeEndWait.Load()
	bondIdle = time.Hour
	closeEndWait.Store(int64(150 * time.Millisecond))
	defer func() { bondIdle = oldIdle; closeEndWait.Store(oldWait) }()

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
