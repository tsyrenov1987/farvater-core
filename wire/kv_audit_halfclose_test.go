package wire

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// eofTarget reads its client to the end of the request, thinks for wait and
// only then answers: a peer that needs the client's FIN (KV-05).
func eofTarget(t *testing.T, wait time.Duration) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b, _ := io.ReadAll(c)
				time.Sleep(wait)
				c.Write([]byte("got " + strconv.Itoa(len(b))))
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func halfCloseOver(t *testing.T, w Wire) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sess, err := w.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	up := make(chan []byte, 1)
	pr, pw := io.Pipe()
	type res struct {
		o   Outcome
		err error
	}
	ended := make(chan res, 1)
	go func() {
		o, err := sess.Run(ctx, Target{Host: "127.0.0.1", Port: eofTarget(t, 3*time.Second)}, []byte("hello "), up, pw, nopMeter{})
		pw.CloseWithError(err)
		ended <- res{o, err}
	}()
	up <- []byte("world")
	close(up) // the app shut its writing side and waits for the answer
	got, _ := io.ReadAll(pr)
	r := <-ended
	if string(got) != "got 11" {
		t.Fatalf("answer %q (outcome %v, err %v), want %q", got, r.o, r.err, "got 11")
	}
}

func TestKilvaterHalfClose(t *testing.T) {
	old := KilvaterResume
	KilvaterResume = false
	defer func() { KilvaterResume = old }()
	key, hexKey := kilTestKey(t)
	w, err := newKilWire(kilTestSpec(hexKey), kilServerDial(t, key))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	halfCloseOver(t, w)
}

func TestKilvaterHalfCloseResumable(t *testing.T) {
	l, spec := newKilLab(t, 30*time.Second)
	w, err := newKilWire(spec, l.dial)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	halfCloseOver(t, w)
}

// KV-R1: a bond tells the far end the app is done sending and then gives the
// answer the same time a single stream does, not two seconds.
func TestKilvaterHalfCloseBond(t *testing.T) {
	halfCloseOver(t, bondOver(t, 3, nil))
}
