package wire

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// A target the node cannot reach is told apart from a path that does not
// work, as on a plain stream (TestKilvaterTargetUnreachable). The flow still
// ends as failed, so the caller may try it on another path.
func TestBondTargetUnreachable(t *testing.T) {
	t.Run("quiet", func(t *testing.T) { bondTargetUnreachable(t, false) })
	t.Run("sending", func(t *testing.T) { bondTargetUnreachable(t, true) })
}

func bondTargetUnreachable(t *testing.T, sending bool) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // a port nothing listens on
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	w := bondOver(t, 2, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := w.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	up := make(chan []byte)
	if sending { // the app may meet the bond's end first, in its own write
		go func() {
			for {
				select {
				case up <- []byte("more"):
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	var down bytes.Buffer
	out, err := sess.Run(ctx, Target{Host: "127.0.0.1", Port: port}, []byte("hello"), up, &down, nopMeter{})
	if out != OutcomeError || !errors.Is(err, ErrTargetUnreachable) || errors.Is(err, ErrWireDead) {
		t.Fatalf("got %v, %v; want OutcomeError, ErrTargetUnreachable", out, err)
	}
}
