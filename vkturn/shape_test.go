package vkturn

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// W-001 (W-010 on the server): the header runs like a video track, and old and new peers still
// read each other.
func TestW010Shape(t *testing.T) {
	s, _ := NewSealer(bytes.Repeat([]byte{7}, 32))
	st := NewStream()
	var sid SessionID
	full := make([]byte, 1200)
	var lastTS uint32
	var lastSeq uint16
	frames, markers, inFrame := 0, 0, 0
	for i := 0; i < 2000; i++ {
		p := full
		if i%11 == 10 {
			p = full[:300] // a short packet closes its frame
		}
		pkt := s.Seal(nil, st, sid, p)
		seq, ts := binary.BigEndian.Uint16(pkt[2:]), binary.BigEndian.Uint32(pkt[4:])
		if i > 0 {
			if seq != lastSeq+1 {
				t.Fatalf("seq %d after %d", seq, lastSeq)
			}
			d := int32(ts - lastTS)
			if d < 0 || (d != 0 && d%tsStep != 0) {
				t.Fatalf("ts step %d", d)
			}
			if d != 0 {
				frames++
				inFrame = 0
			}
		}
		inFrame++
		if inFrame > 9 {
			t.Fatalf("frame of %d packets", inFrame)
		}
		if pkt[1]&0x80 != 0 {
			markers++
			if len(p) == 300 && pkt[1]&0x7f != 0x60 {
				t.Fatal("payload type changed")
			}
		} else if len(p) == 300 {
			t.Fatal("short packet without marker")
		}
		lastSeq, lastTS = seq, ts
		if _, got, err := s.Open(pkt); err != nil || !bytes.Equal(got, p) {
			t.Fatalf("open: %v", err)
		}
	}
	if frames < 200 || markers < frames-1 || markers > frames+1 {
		t.Fatalf("frames %d markers %d", frames, markers)
	}
}

// Every keepalive is its own frame: a new timestamp each time (LL-06a needs
// the stream's timestamp to move for a channel to reopen from a new address).
func TestW010KeepaliveTS(t *testing.T) {
	s, _ := NewSealer(bytes.Repeat([]byte{7}, 32))
	st := NewStream()
	var sid SessionID
	var last uint32
	sizes := map[int]bool{}
	for i := 0; i < 200; i++ {
		pkt := s.SealPad(nil, st, sid, nil)
		ts := binary.BigEndian.Uint32(pkt[4:])
		if i > 0 && int32(ts-last) <= 0 {
			t.Fatalf("keepalive ts did not move: %d", int32(ts-last))
		}
		last = ts
		if pkt[1]&0x80 == 0 || pkt[0]&0x20 == 0 {
			t.Fatal("keepalive without marker or padding bit")
		}
		sizes[len(pkt)] = true
		_, payload, padded, err := s.OpenPad(pkt)
		if err != nil || len(payload) != 0 || !padded {
			t.Fatalf("open padded: %v %d %v", err, len(payload), padded)
		}
	}
	if len(sizes) < 20 {
		t.Fatalf("only %d keepalive sizes", len(sizes))
	}
	// Plain keepalive: 60 bytes, as every released client sends and reads.
	if pkt := s.Seal(nil, st, sid, nil); len(pkt) != Overhead || pkt[0] != 0x80 {
		t.Fatalf("plain keepalive %d bytes, first byte %#x", len(pkt), pkt[0])
	}
	// A padded packet cut or with a broken pad count is refused, not misread.
	pkt := s.SealPad(nil, st, sid, []byte("x"))
	pkt[len(pkt)-1] = 0
	if _, _, err := s.Open(pkt); err != ErrBad {
		t.Fatal("zero pad count accepted")
	}
	pkt[len(pkt)-1] = 255
	if _, _, err := s.Open(pkt); err != ErrBad {
		t.Fatal("oversized pad count accepted")
	}
}

// The reader in every released phone core and in the servers before W-010.
func oldOpen(s *Sealer, pkt []byte) ([]byte, error) {
	if len(pkt) < Overhead || pkt[0]&0xc0 != 0x80 {
		return nil, ErrBad
	}
	aead, _ := chacha20poly1305.NewX(s.key)
	nonce := pkt[rtpLen : rtpLen+chacha20poly1305.NonceSizeX]
	plain, err := aead.Open(nil, nonce, pkt[rtpLen+chacha20poly1305.NonceSizeX:], pkt[:rtpLen])
	if err != nil {
		return nil, ErrBad
	}
	return plain[sidLen:], nil
}

// Unpadded packets of the new shape are read by old peers; padded ones are
// not, which is why padding is sent only to a peer that sent it first.
func TestW010OldPeers(t *testing.T) {
	s, _ := NewSealer(bytes.Repeat([]byte{7}, 32))
	st := NewStream()
	var sid SessionID
	for i := 0; i < 50; i++ {
		p := bytes.Repeat([]byte{byte(i)}, i*20)
		got, err := oldOpen(s, s.Seal(nil, st, sid, p))
		if err != nil || !bytes.Equal(got, p) {
			t.Fatalf("old reader, packet %d: %v", i, err)
		}
	}
	if _, err := oldOpen(s, s.SealPad(nil, st, sid, nil)); err == nil {
		t.Fatal("old reader took a padded packet: the guard is no longer needed")
	}
}

// W-002: a session's channels are not opened in one burst, and it starts on
// the first that comes up.
func TestW002OpenSpread(t *testing.T) {
	fastHeal(t)
	gap := 300 * time.Millisecond
	openGap = func() time.Duration { return gap }
	psk := bytes.Repeat([]byte{7}, 32)
	srv := newTestServer(t, psk)
	addr := testTURN(t, "1:a", "1:b", "1:c")
	t0 := time.Now()
	tun, err := Open(context.Background(), Config{Server: srv.pc.LocalAddr().String(), PSK: psk,
		Creds: []Creds{{addr, "1:a", "p"}, {addr, "1:b", "p"}, {addr, "1:c", "p"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	if d := time.Since(t0); d > gap || tun.Channels() != 1 {
		t.Fatalf("open took %v with %d channels: it waited for the later ones", d, tun.Channels())
	}
	for dl := time.Now().Add(5 * time.Second); tun.Channels() < 3; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(dl) {
			t.Fatalf("channels %d, want 3", tun.Channels())
		}
	}
	if d := time.Since(t0); d < 2*gap {
		t.Fatalf("three channels up in %v: opened in one burst", d)
	}
	if tun.Heals() != 0 {
		t.Fatalf("heals %d: a joining channel is not a heal", tun.Heals())
	}
}

// W-002: a light load is shared by the channels' weights, not evenly, and no
// channel is left out.
func TestW002UnevenShares(t *testing.T) {
	s, _ := NewSealer(make([]byte, 32))
	c := &relayConn{sealer: s, server: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}}
	chans := make([]*channel, 3)
	for i, w := range []float64{1, 0.5, 0.25} {
		chans[i] = &channel{relay: &seqRecorder{}, st: NewStream(), pace: newPacer(1 << 40), weight: w}
	}
	c.chans.Store(&chans)
	got := map[*channel]int{}
	for i := 0; i < 7000; i++ {
		got[c.pick()]++
	}
	a, b, d := got[chans[0]], got[chans[1]], got[chans[2]]
	if a < 3600 || a > 4400 || b < 1700 || b > 2300 || d < 800 || d > 1200 {
		t.Fatalf("shares %d %d %d, want about 4000 2000 1000", a, b, d)
	}
	// A channel out of pacing room is passed over; with none left, the fullest sends.
	chans[0].pace = newPacer(8)
	for i := 0; i < 100; i++ {
		if c.pick() == chans[0] {
			t.Fatal("picked a channel with no pacing room")
		}
	}
}

// W-001/W-002: keepalives stop being one size once the server shows it reads
// RTP padding, and never go padded to a server that does not.
func TestW002KeepalivePadding(t *testing.T) {
	for _, reads := range []bool{false, true} {
		s, _ := NewSealer(make([]byte, 32))
		c := &relayConn{sealer: s, server: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}, done: make(chan struct{}),
			tm: timings{ka: 40 * time.Millisecond, kaJitter: 15 * time.Millisecond, kaAfterProbe: 20 * time.Millisecond}}
		c.echo.Store(true)
		rec := &sizeRecorder{}
		ch := &channel{relay: rec, st: NewStream(), pace: newPacer(1 << 40)}
		stopped := make(chan struct{})
		go func() { c.keepalive(ch); close(stopped) }()
		time.Sleep(300 * time.Millisecond)
		if reads {
			c.pad.Store(true) // what readLoop does on a padded echo
		}
		time.Sleep(1200 * time.Millisecond)
		close(c.done)
		<-stopped
		rec.mu.Lock()
		padded, sizes := 0, map[int]bool{}
		for _, p := range rec.pkts {
			if p[0]&0x20 != 0 {
				padded++
				sizes[len(p)] = true
			}
		}
		n := len(rec.pkts)
		rec.mu.Unlock()
		if n < 15 {
			t.Fatalf("reads %v: only %d keepalives", reads, n)
		}
		if !reads && (padded < 1 || padded > n/padProbe+1) {
			t.Fatalf("server without padding: %d of %d keepalives padded", padded, n)
		}
		if reads && (padded < n*2/3 || len(sizes) < 8) {
			t.Fatalf("server with padding: %d of %d padded, %d sizes", padded, n, len(sizes))
		}
	}
}

type sizeRecorder struct {
	net.PacketConn
	mu   sync.Mutex
	pkts [][]byte
}

func (r *sizeRecorder) WriteTo(p []byte, _ net.Addr) (int, error) {
	r.mu.Lock()
	r.pkts = append(r.pkts, append([]byte(nil), p...))
	r.mu.Unlock()
	return len(p), nil
}

// W-001: against a server that reads padding the session finds it out by a
// probe and pads its keepalives; against one that does not it stays plain and
// the stream lives through the probes that server dropped.
func TestW001PaddingProbe(t *testing.T) {
	for _, reads := range []bool{false, true} {
		testServerPads.Store(reads)
		old := []time.Duration{kaEvery, kaJitter, kaAfterProbe}
		kaEvery, kaJitter, kaAfterProbe = 100*time.Millisecond, 30*time.Millisecond, 50*time.Millisecond
		tun, _, c := openTest(t)
		kaEvery, kaJitter, kaAfterProbe = old[0], old[1], old[2]
		dl := time.Now().Add(4 * time.Second)
		for time.Now().Before(dl) && !tun.rc.pad.Load() {
			time.Sleep(20 * time.Millisecond)
		}
		ok := echoes(c, 5, 5*time.Second)
		pad, heals := tun.rc.pad.Load(), tun.Heals()
		tun.Close()
		testServerPads.Store(false)
		if pad != reads {
			t.Fatalf("server reads padding %v, session pads %v", reads, pad)
		}
		if !ok || heals != 0 {
			t.Fatalf("server reads padding %v: echo %v heals %d", reads, ok, heals)
		}
	}
}
