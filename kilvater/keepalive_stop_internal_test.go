package kilvater

import (
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

// slowWriter stands in for a ResponseWriter whose Flush takes a while.
type slowWriter struct {
	in     atomic.Bool
	writes atomic.Int64
}

func (w *slowWriter) Write(p []byte) (int, error) {
	w.in.Store(true)
	time.Sleep(20 * time.Millisecond)
	w.writes.Add(1)
	w.in.Store(false)
	return len(p), nil
}

// After stop returns, no PAD is mid-write and none starts: the handler is
// free to return and let net/http recycle its writer.
func TestKeepaliveStopWaitsOutPad(t *testing.T) {
	for i := 0; i < 5; i++ {
		w := &slowWriter{}
		k := newKeepalive(w, 3*time.Millisecond)
		deadline := time.Now().Add(2 * time.Second)
		for !w.in.Load() {
			if time.Now().After(deadline) {
				t.Fatal("keepalive never wrote a PAD")
			}
			time.Sleep(100 * time.Microsecond)
		}
		k.stop()
		if w.in.Load() {
			t.Fatal("stop returned while a PAD was still being written")
		}
		n := w.writes.Load()
		time.Sleep(30 * time.Millisecond)
		if got := w.writes.Load(); got != n {
			t.Fatalf("%d writes after stop", got-n)
		}
		if _, err := k.Write([]byte{1}); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("Write after stop: err %v, want io.ErrClosedPipe", err)
		}
		k.stop() // twice is harmless
	}
}
