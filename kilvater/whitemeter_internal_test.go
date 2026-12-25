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
		go WriteFrame(upW, FrameJoin, body)
		c := NewBond()
		go c.RunLeg(legPipe{downR, upW}, false)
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
