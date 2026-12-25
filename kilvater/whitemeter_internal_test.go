package kilvater

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

func TestWhiteHostInBond(t *testing.T) {
	var s Server
	s.SetWhiteHosts(WhiteHosts{"k1.test": WhiteInBond, "st7.test": WhiteAlways})
	for _, tc := range []struct {
		host string
		bond bool
		want bool
	}{{"k1.test", true, true}, {"K1.test:443", true, true}, {"k1.test", false, false},
		{"st7.test", true, true}, {"st7.test", false, true}, {"k191.test", true, false}} {
		if got := s.whiteHost(tc.host, tc.bond); got != tc.want {
			t.Errorf("%s bond=%v: %v", tc.host, tc.bond, got)
		}
	}
}

// A bond's leg (JOIN) counts under a host metered for bonds, both ways.
func TestWhiteMeterBondLeg(t *testing.T) {
	const size = 50000
	for _, metered := range []bool{true, false} {
		s := klServer()
		remote, peer := newHalfPipe()
		s.Dial = func(context.Context, string, string) (net.Conn, error) { return remote, nil }
		go io.Copy(peer, peer) // echo
		if metered {
			s.SetWhiteHosts(WhiteHosts{"k1.test": WhiteInBond})
		}
		ks, _ := s.Metrics.openStream("leg", 0)
		var sid [SessionIDLen]byte
		rand.Read(sid[:]) // an ended bond's id is remembered
		body, _ := AppendJoin(nil, sid, JoinCreate, NetTCP, "example.com:443")
		upR, upW := io.Pipe()
		downR, downW := io.Pipe()
		go func() {
			s.frames(context.Background(), "k1.test", "l", upR, downW, ks)
			downW.Close()
		}()
		joined := make(chan struct{})
		go func() { WriteFrame(upW, FrameJoin, body); close(joined) }()
		c := NewBond()
		go c.RunLeg(legPipe{downR, afterJoin{upW, joined}}, false)
		go c.Write(bytes.Repeat([]byte("z"), size))
		late := time.AfterFunc(5*time.Second, func() { c.Close() })
		_, err := io.ReadFull(c, make([]byte, size))
		late.Stop()
		if err != nil {
			t.Fatal(err)
		}
		// A write is counted once it returns, just after the client read it.
		for i := 0; metered && i < 100 && ks.whiteDown.Load() < size; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		up, down := ks.whiteUp.Load(), ks.whiteDown.Load()
		if metered && (up < size || down < size || up > 2*size || down > 2*size) || !metered && (up != 0 || down != 0) {
			t.Errorf("metered=%v: up %d down %d", metered, up, down)
		}
		c.Close()
		peer.Close()
	}
}

// The refusal looks at the entrance as the meter does: a host metered in bonds
// refuses a blocked key's leg and serves its plain stream.
func TestWhiteRefusedByEntrance(t *testing.T) {
	s := klServer()
	s.SetWhiteHosts(WhiteHosts{"k1.test": WhiteInBond, "st7.test": WhiteAlways})
	ks, _ := s.Metrics.openStream("leg", 0)
	for _, blocked := range []bool{false, true, false} {
		s.Metrics.SetWhiteBlocked(map[string]bool{"leg": blocked})
		for _, tc := range []struct {
			host string
			bond bool
			paid bool
		}{{"k1.test", true, true}, {"k1.test", false, false}, {"st7.test", false, true}, {"st7.test", true, true}, {"relay.test", true, false}} {
			if got := s.whiteRefused(tc.host, tc.bond, ks); got != (blocked && tc.paid) {
				t.Errorf("blocked=%v %s bond=%v: refused=%v", blocked, tc.host, tc.bond, got)
			}
		}
	}
	// a key first seen after the list was set
	s.Metrics.SetWhiteBlocked(map[string]bool{"late": true})
	late, _ := s.Metrics.openStream("late", 0)
	if !s.whiteRefused("st7.test", false, late) || s.whiteRefused("st7.test", false, ks) {
		t.Error("the list does not hold for a key that came later")
	}
}

// afterJoin holds the leg's writes until its JOIN is out.
type afterJoin struct {
	*io.PipeWriter
	joined chan struct{}
}

func (w afterJoin) Write(p []byte) (int, error) { <-w.joined; return w.PipeWriter.Write(p) }

// A bond whose metered leg is refused carries the whole flow over its other
// leg.
func TestWhiteBlockRefusesOnlyItsLeg(t *testing.T) {
	const size = 300000
	s := klServer()
	remote, peer := newHalfPipe()
	s.Dial = func(context.Context, string, string) (net.Conn, error) { return remote, nil }
	go io.Copy(peer, peer) // echo
	s.SetWhiteHosts(WhiteHosts{"k1.test": WhiteInBond})
	s.Metrics.SetWhiteBlocked(map[string]bool{"leg": true})
	ks, _ := s.Metrics.openStream("leg", 0)
	var sid [SessionIDLen]byte
	rand.Read(sid[:])
	c := NewBond()
	served := map[string]chan bool{"k1.test": make(chan bool, 1), "relay.test": make(chan bool, 1)}
	for host, res := range served {
		body, _ := AppendJoin(nil, sid, JoinCreate, NetTCP, "example.com:443")
		upR, upW := io.Pipe()
		downR, downW := io.Pipe()
		go func() {
			res <- s.frames(context.Background(), host, "leg", upR, downW, ks)
			upR.Close()
			downW.Close()
		}()
		joined := make(chan struct{})
		go func() { WriteFrame(upW, FrameJoin, body); close(joined) }()
		go c.RunLeg(legPipe{downR, afterJoin{upW, joined}}, false)
	}
	data := make([]byte, size)
	rand.Read(data)
	got := make([]byte, size)
	late := time.AfterFunc(20*time.Second, func() { c.Close() })
	defer late.Stop()
	go c.Write(data)
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, data) {
		t.Fatal("the bond did not survive its metered leg", err)
	}
	if <-served["k1.test"] {
		t.Error("the metered leg was served")
	}
	c.Close()
	peer.Close()
	if !<-served["relay.test"] {
		t.Error("the relay leg was refused")
	}
	if up, down := ks.whiteUp.Load(), ks.whiteDown.Load(); up != 0 || down != 0 {
		t.Errorf("counted %d up, %d down at a refused entrance", up, down)
	}
}

// Under the block a flow comes back to a metered entrance only if one carried
// it before: one that ran over the relay alone would spend there anew.
func TestWhiteBlockedReturn(t *testing.T) {
	for _, bond := range []bool{false, true} {
		for _, from := range []string{"st7.test", "relay.test"} {
			s := klServer()
			s.ResumeGrace = 5 * time.Second
			remote, peer := newHalfPipe()
			s.Dial = func(context.Context, string, string) (net.Conn, error) { return remote, nil }
			s.SetWhiteHosts(WhiteHosts{"st7.test": WhiteAlways})
			label := "ret-" + from
			ks, _ := s.Metrics.openStream(label, 0)
			var sid SessionID
			rand.Read(sid[:])
			// stream sends one first frame and returns how it was served, once
			// the server has the flow and the stream is cut.
			stream := func(host string, typ byte, body []byte) bool {
				upR, upW := io.Pipe()
				downR, downW := io.Pipe()
				res := make(chan bool, 1)
				go func() { res <- s.frames(context.Background(), host, label, upR, downW, ks) }()
				go io.Copy(io.Discard, downR)
				go WriteFrame(upW, typ, body)
				select {
				case ok := <-res:
					return ok
				case <-time.After(300 * time.Millisecond): // served: cut it
				}
				upW.CloseWithError(io.ErrUnexpectedEOF)
				downR.CloseWithError(io.ErrClosedPipe)
				return <-res
			}
			first, back := FrameOpen, FrameOpen
			var body, again []byte
			if bond {
				first, back = FrameJoin, FrameJoin
				body, _ = AppendJoin(nil, sid, JoinCreate, NetTCP, "example.com:443")
				again, _ = AppendJoin(nil, sid, 0, NetTCP, "example.com:443")
			} else {
				body, _ = AppendAddr([]byte{NetTCP}, "example.com:443")
				body = AppendSessionExt(body, sid)
				again = AppendResume(nil, sid, 0)
			}
			if !stream(from, first, body) {
				t.Fatalf("bond=%v %s: refused with no block", bond, from)
			}
			s.Metrics.SetWhiteBlocked(map[string]bool{label: true})
			paid := from == "st7.test"
			if any := s.sess.anyWhite(label) || bonds.anyWhite(label); any != paid {
				t.Errorf("bond=%v %s: a flow that may return: %v", bond, from, any)
			}
			if got := stream("st7.test", back, again); got != paid {
				t.Errorf("bond=%v %s: return to the metered entrance served=%v", bond, from, got)
			}
			if !stream("relay.test", back, again) {
				t.Errorf("bond=%v %s: return to the relay refused", bond, from)
			}
			peer.Close()
		}
	}
}
