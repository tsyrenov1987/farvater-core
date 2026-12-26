package kilvater

import (
	"bytes"
	"io"
	"os"
	"testing"
	"time"
)

// KIL_BOND_NO_NET=1 takes the slow tick away from every bond test: whatever
// then still passes is woken by kicks alone, so a move that forgets to kick
// shows as a test that hangs.
func init() {
	if os.Getenv("KIL_BOND_NO_NET") != "" {
		bondIdleTick = time.Hour
	}
}

func bondParked(b *Bond) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.parked
}

func waitParked(t *testing.T, what string, bs ...*Bond) {
	t.Helper()
	end := time.Now().Add(5 * time.Second)
	for _, b := range bs {
		for !bondParked(b) {
			if time.Now().After(end) {
				t.Fatalf("%s: the ticker never parked", what)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// A bond with nothing in flight stops ticking, and the first byte either way
// starts it again: the bytes arrive, are ACKed, and it parks once more. The
// slow tick is out of the way, so only kicks can do this.
func TestBondIdleParksAndWakes(t *testing.T) {
	old := bondIdleTick
	bondIdleTick = time.Hour
	defer func() { bondIdleTick = old }()
	a, b, _ := bondPair(t, 2, nil)
	waitParked(t, "fresh", a, b)

	msg := randBytes(100 << 10)
	for round := 0; round < 3; round++ {
		w, r := a, b
		if round%2 == 1 {
			w, r = b, a
		}
		go w.Write(msg)
		got := make([]byte, len(msg))
		done := make(chan error, 1)
		go func() { _, err := io.ReadFull(r, got); done <- err }()
		select {
		case err := <-done:
			if err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("round %d: err %v, equal %v", round, err, bytes.Equal(got, msg))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: the bytes did not arrive", round)
		}
		waitParked(t, "after a round", a, b)
		// All is ACKed both ways before it parks.
		for _, x := range []*Bond{a, b} {
			x.mu.Lock()
			if len(x.unacked) != 0 || x.rcvNext != x.ackRcv || x.read != x.ackRead {
				t.Errorf("round %d: parked with unacked=%d rcvNext=%d ackRcv=%d read=%d ackRead=%d",
					round, len(x.unacked), x.rcvNext, x.ackRcv, x.read, x.ackRead)
			}
			x.mu.Unlock()
		}
	}
}

// A parked bond still ends at once.
func TestBondIdleCloses(t *testing.T) {
	old := bondIdleTick
	bondIdleTick = time.Hour
	defer func() { bondIdleTick = old }()
	a, b, _ := bondPair(t, 1, nil)
	for a.Legs() == 0 || b.Legs() == 0 { // a bond without a leg is parked too, and has nobody to tell
		time.Sleep(time.Millisecond)
	}
	waitParked(t, "fresh", a, b)
	a.Close()
	end := time.Now().Add(3 * time.Second)
	for !b.Done() {
		if time.Now().After(end) {
			t.Fatal("the far end never learned of the close")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
