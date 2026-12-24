package wire

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// A flow lost before its first byte is counted by what became of it.
func TestBondLostFlowIsNamed(t *testing.T) {
	why := func(w *bondWire) map[string]int64 {
		for _, l := range w.BondStats() {
			if l.Leg == "*" {
				return l.Why
			}
		}
		return nil
	}
	want := func(t *testing.T, w *bondWire, cause string) {
		t.Helper()
		if got := why(w); len(got) != 1 || got[cause] != 1 {
			t.Fatalf("causes %v, want one %s", got, cause)
		}
	}
	// runFor gives a flow with a request on it 400 ms, then gives it up for cause.
	runFor := func(t *testing.T, w *bondWire, port int, cause error) {
		t.Helper()
		sess, err := w.Dial(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		defer time.AfterFunc(400*time.Millisecond, func() { cancel(cause) }).Stop()
		sess.Run(ctx, Target{Host: "127.0.0.1", Port: port}, []byte("hi"), make(chan []byte), io.Discard, nopMeter{})
	}
	run := func(t *testing.T, w *bondWire, port int) { t.Helper(); runFor(t, w, port, ErrFirstByteLate) }
	over := func(t *testing.T, h http.Handler) *bondWire {
		_, hexKey := kilTestKey(t)
		w, err := newKilWire(kilTestSpec(hexKey), func(context.Context) (net.Conn, error) {
			c, s := net.Pipe()
			t.Cleanup(func() { s.Close() })
			go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: h})
			return c, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		bw := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: []*kilWire{w}, stats: make([]legCount, 1),
			tune: &bondTune{retry: time.Millisecond, retryMax: time.Millisecond, tries: 1, rejoins: 1, alone: 1}}
		t.Cleanup(func() { bw.Close() })
		return bw
	}

	t.Run("noopen", func(t *testing.T) {
		w := bondOver(t, 2, map[int]bool{0: true, 1: true})
		if _, err := w.Dial(context.Background()); err == nil {
			t.Fatal("dialed over dead legs")
		}
		want(t, w, lostNoOpen)
	})
	t.Run("ended", func(t *testing.T) {
		w := over(t, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(200) }))
		run(t, w, 1)
		want(t, w, lostEnded)
	})
	t.Run("mute", func(t *testing.T) {
		w := over(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }))
		run(t, w, 1)
		want(t, w, lostMute)
	})
	t.Run("left", func(t *testing.T) { // the app's or a sweep's doing
		w := over(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }))
		runFor(t, w, 1, nil)
		if got := why(w); got != nil {
			t.Fatalf("a flow given up by its app left %v", got)
		}
	})
	t.Run("nobyte", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() { // takes connections, never answers
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close() // held: a dropped one is closed by the collector
			}
		}()
		w := bondOver(t, 1, nil)
		run(t, w, ln.Addr().(*net.TCPAddr).Port)
		want(t, w, lostNoByte)
	})
	t.Run("fine", func(t *testing.T) {
		w := bondOver(t, 1, nil)
		run(t, w, echoTCP(t))
		if got := why(w); got != nil {
			t.Fatalf("an answered flow left %v", got)
		}
	})
}

func TestLostNames(t *testing.T) {
	for _, c := range []struct {
		out                    Outcome
		answered, target, late bool
		want                   string
	}{
		{OutcomeError, false, false, false, lostEnded},
		{OutcomeError, true, false, false, lostCut},
		{OutcomeError, true, true, false, ""}, // the target's doing
		{OutcomeCanceled, false, false, true, lostMute},
		{OutcomeCanceled, true, false, true, lostNoByte},
		{OutcomeCanceled, false, false, false, ""},
		{OutcomeRemoteFin, true, false, false, ""},
	} {
		if got := lost(c.out, c.answered, c.target, c.late); got != c.want {
			t.Errorf("lost(%v, %v, %v, %v) = %q, want %q", c.out, c.answered, c.target, c.late, got, c.want)
		}
	}
}
