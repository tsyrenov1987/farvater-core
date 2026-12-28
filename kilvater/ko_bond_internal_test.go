package kilvater

import (
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// KO: a target that breaks off after the client has ended its own side and
// has had all that came so far: the reset must reach the client, not a clean end.
func TestKOBondResetAfterClientFin(t *testing.T) {
	bondsGone(t)
	const runs = 60
	clean := 0
	for i := 0; i < runs; i++ {
		addr, conn := resumeTarget(t)
		srv := &Server{AllowPrivate: true}
		var sid [SessionIDLen]byte
		rand.Read(sid[:]) // a bond that is over is remembered by its id
		join, err := AppendJoin(nil, sid, JoinCreate, NetTCP, addr)
		if err != nil {
			t.Fatal(err)
		}
		cl := NewBond()
		for leg := 0; leg < 2; leg++ {
			near, far := net.Pipe()
			go srv.join("k", "h", join, far, far, nil)
			go cl.RunLegNamed(near, false, "leg")
		}
		cl.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
		cl.CloseWrite()
		tc := conn().(*net.TCPConn)
		if _, err := io.ReadAll(tc); err != nil { // the request and the client's end
			t.Fatal(err)
		}
		tc.Write([]byte("half of the ans"))
		buf := make([]byte, 100)
		n, err := io.ReadFull(cl, buf[:15])
		if err != nil {
			t.Fatal(n, err)
		}
		time.Sleep(150 * time.Millisecond) // it is confirmed
		tc.SetLinger(0)
		tc.Close()
		_, err = cl.Read(buf)
		if err == io.EOF {
			clean++
		} else if !errors.Is(err, ErrTargetReset) {
			t.Logf("run %d: %v", i, err)
		}
		cl.Close()
	}
	t.Logf("%d of %d resets told as a clean end", clean, runs)
	if clean > 0 {
		t.Fail()
	}
}

// KO: the client never confirms the answer's tail. The server must end the
// bond with a reset: a clean CLOSE would pass a cut answer for a whole one.
func TestKOBondUnconfirmedTailIsNoCleanEnd(t *testing.T) {
	bondsGone(t)
	defer bondDrainWait.Store(bondDrainWait.Swap(int64(300 * time.Millisecond)))
	addr, conn := resumeTarget(t)
	srv := &Server{AllowPrivate: true}
	var sid [SessionIDLen]byte
	rand.Read(sid[:])
	join, err := AppendJoin(nil, sid, JoinCreate, NetTCP, addr)
	if err != nil {
		t.Fatal(err)
	}
	near, far := net.Pipe()
	defer near.Close()
	go srv.join("k", "h", join, far, far, nil)
	code := make(chan byte, 1)
	go func() { // a client that reads everything and confirms nothing
		defer close(code)
		for {
			typ, body, err := ReadFrame(near, nil)
			if err != nil {
				return
			}
			if typ == FrameClose && len(body) > 0 {
				code <- body[0]
				return
			}
		}
	}()
	tc := conn()
	tc.Write([]byte("the tail"))
	tc.Close()
	near.Write(AppendFrame(nil, FrameFin, make([]byte, 8))) // the client's own end, at 0
	select {
	case c, ok := <-code:
		if !ok {
			t.Fatal("the leg ended without a CLOSE")
		}
		if c != CloseReset {
			t.Fatalf("CLOSE %d, want CloseReset (%d)", c, CloseReset)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no CLOSE")
	}
}

// bondsGone waits, when the test is over, for its bonds to be buried: another
// test may change what the burying reads.
func bondsGone(t *testing.T) {
	t.Cleanup(func() {
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			bonds.mu.Lock()
			n := len(bonds.m)
			bonds.mu.Unlock()
			if n == 0 {
				return
			}
		}
		t.Error("a bond is left over")
	})
}
