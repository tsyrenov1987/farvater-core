package kilvater

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// slowConn delays every write: a leg with a long, thin pipe.
type slowConn struct {
	net.Conn
	delay time.Duration
}

func (c *slowConn) Write(p []byte) (int, error) {
	time.Sleep(c.delay)
	return c.Conn.Write(p)
}

// bondPair joins two bonds by n legs; legs[i] holds both ends of leg i.
func bondPair(t *testing.T, n int, wrap func(i int, c net.Conn) net.Conn) (a, b *Bond, legs [][2]net.Conn) {
	t.Helper()
	a, b = NewBond(), NewBond()
	for i := 0; i < n; i++ {
		x, y := net.Pipe()
		if wrap != nil {
			x, y = wrap(i, x), wrap(i, y)
		}
		legs = append(legs, [2]net.Conn{x, y})
		go a.RunLeg(x, false)
		go b.RunLeg(y, true)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b, legs
}

// sendAll writes p and finishes; recvAll reads to the far end's FIN.
func sendAll(t *testing.T, w *Bond, p []byte, errs chan<- error) {
	go func() {
		for off := 0; off < len(p); {
			n := 7919
			if off+n > len(p) {
				n = len(p) - off
			}
			if _, err := w.Write(p[off : off+n]); err != nil {
				errs <- err
				return
			}
			off += n
		}
		errs <- w.CloseWrite()
	}()
}

func recvAll(r *Bond) ([]byte, error) {
	var out bytes.Buffer
	_, err := io.Copy(&out, r)
	return out.Bytes(), err
}

func randBytes(n int) []byte {
	p := make([]byte, n)
	rand.Read(p)
	return p
}

func TestBondBothWays(t *testing.T) {
	a, b, _ := bondPair(t, 3, nil)
	up, down := randBytes(5<<20), randBytes(3<<20)
	errs := make(chan error, 2)
	sendAll(t, a, up, errs)
	sendAll(t, b, down, errs)
	var wg sync.WaitGroup
	var gotUp, gotDown []byte
	var e1, e2 error
	wg.Add(2)
	go func() { defer wg.Done(); gotUp, e1 = recvAll(b) }()
	go func() { defer wg.Done(); gotDown, e2 = recvAll(a) }()
	wg.Wait()
	if e1 != nil || e2 != nil || !bytes.Equal(gotUp, up) || !bytes.Equal(gotDown, down) {
		t.Fatalf("up %d/%d %v, down %d/%d %v", len(gotUp), len(up), e1, len(gotDown), len(down), e2)
	}
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if !a.Drain(2*time.Second) || !b.Drain(2*time.Second) {
		t.Fatal("drain did not finish")
	}
}

// A leg dropping mid-flow loses nothing: its chunks go out on the others.
func TestBondLegDies(t *testing.T) {
	a, b, legs := bondPair(t, 3, nil)
	data := randBytes(6 << 20)
	errs := make(chan error, 1)
	sendAll(t, a, data, errs)
	go func() {
		time.Sleep(30 * time.Millisecond)
		legs[1][0].Close()
	}()
	got, err := recvAll(b)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("got %d/%d bytes, %v", len(got), len(data), err)
	}
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
}

// A slow leg does not hold the flow back to its pace.
func TestBondSlowLeg(t *testing.T) {
	a, b, _ := bondPair(t, 2, func(i int, c net.Conn) net.Conn {
		if i == 1 {
			return &slowConn{Conn: c, delay: 20 * time.Millisecond}
		}
		return c
	})
	data := randBytes(4 << 20)
	errs := make(chan error, 1)
	start := time.Now()
	sendAll(t, a, data, errs)
	got, err := recvAll(b)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("got %d/%d bytes, %v", len(got), len(data), err)
	}
	// 4 MiB in 16 KiB frames over the slow leg alone would take ~5 s.
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %v", d)
	}
}

// A far end that fails closes the flow with ErrBondFailed, not EOF.
func TestBondAbort(t *testing.T) {
	a, b, _ := bondPair(t, 2, nil)
	if _, err := a.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	p := make([]byte, 1)
	if _, err := io.ReadFull(b, p); err != nil {
		t.Fatal(err)
	}
	b.Abort(1, io.ErrUnexpectedEOF)
	done := make(chan error, 1)
	go func() { _, err := a.Read(p); done <- err }()
	select {
	case err := <-done:
		if err != ErrBondFailed {
			t.Fatalf("read %v, want ErrBondFailed", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the abort did not reach the other end")
	}
}

func TestJoinRoundTrip(t *testing.T) {
	var id [SessionIDLen]byte
	rand.Read(id[:])
	body, err := AppendJoin(nil, id, JoinCreate, NetTCP, "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	gid, f, n, addr, err := ParseJoin(body)
	if err != nil || gid != id || f != JoinCreate || n != NetTCP || addr != "example.com:443" {
		t.Fatalf("%x %d %d %q %v", gid, f, n, addr, err)
	}
	if _, _, _, _, err := ParseJoin(body[:10]); err == nil {
		t.Fatal("short JOIN parsed")
	}
}

// Legs of one name ending together: the stats handed to OnLegEnd are the
// caller's own, not the map the bond keeps adding to (kilvaterd died on this
// with "concurrent map iteration and map write").
func TestBondLegEndStatsNotShared(t *testing.T) {
	a, b := NewBond(), NewBond()
	b.OnLegEnd = func(st LegStats) {
		for i := 0; i < 2000; i++ {
			for range st.Ends {
			}
		}
	}
	var wg sync.WaitGroup
	var xs []net.Conn
	for i := 0; i < 16; i++ {
		x, y := net.Pipe()
		xs = append(xs, x)
		wg.Add(2)
		go func() { defer wg.Done(); a.RunLegNamed(x, false, "r") }()
		go func() { defer wg.Done(); b.RunLegNamed(y, true, "r") }()
	}
	time.Sleep(50 * time.Millisecond)
	for _, x := range xs {
		go x.Close()
	}
	wg.Wait()
	a.Close()
	b.Close()
}

// A leg's records give no size away (KV-07): a small SEQ among its first
// earlyWrites carries a PAD as the opening of a stream does, an ACK and a
// FIN never go as 28 and 12 bytes, a bulk SEQ stays one record, and PadOff
// writes the bare frames. A reader gets the same frames either way.
func TestBondRecordPadded(t *testing.T) {
	frames := func(b []byte) (typs []byte, first []byte) {
		r := bytes.NewReader(b)
		for r.Len() > 0 {
			typ, body, err := ReadFrame(r, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(typs) == 0 {
				first = body
			}
			typs = append(typs, typ)
		}
		return
	}
	small := append(make([]byte, 8), bytes.Repeat([]byte{7}, 517)...)
	early := earlyWrites
	sizes := map[int]bool{}
	for i := 0; i < earlyWrites; i++ {
		rec := bondRecord(PadModerate, &early, FrameSeq, small)
		typs, first := frames(rec)
		if len(typs) != 2 || typs[0] != FrameSeq || typs[1] != FramePad || !bytes.Equal(first, small) {
			t.Fatalf("early SEQ %d: frames %v", i, typs)
		}
		if len(rec) < earlyFloor {
			t.Fatalf("early SEQ record of %d bytes, want at least %d", len(rec), earlyFloor)
		}
		sizes[len(rec)] = true
	}
	if len(sizes) < 2 {
		t.Fatalf("early records all of one size: %v", sizes)
	}
	if rec := bondRecord(PadModerate, &early, FrameSeq, small); len(rec) != len(small)+4 {
		t.Fatalf("SEQ after the opening: %d bytes, want the bare frame", len(rec))
	}
	// a bulk SEQ is one bare frame and uses the opening up all the same: a
	// short tail after eight of them is not an opening
	early = earlyWrites
	bulk := make([]byte, 8+bondChunk)
	for i := 0; i < earlyWrites; i++ {
		if rec := bondRecord(PadModerate, &early, FrameSeq, bulk); len(rec) != len(bulk)+4 {
			t.Fatalf("bulk SEQ: %d bytes", len(rec))
		}
	}
	if rec := bondRecord(PadModerate, &early, FrameSeq, small); early != 0 || len(rec) != len(small)+4 {
		t.Fatalf("a tail after the bulk: %d bytes, early %d", len(rec), early)
	}
	for _, c := range []struct {
		typ  byte
		body int
	}{{FrameAck, 24}, {FrameFin, 8}} {
		sizes := map[int]bool{}
		for i := 0; i < 40; i++ {
			rec := bondRecord(PadModerate, &early, c.typ, make([]byte, c.body))
			typs, _ := frames(rec)
			if len(typs) != 2 || typs[0] != c.typ || typs[1] != FramePad {
				t.Fatalf("frame %d: %v", c.typ, typs)
			}
			sizes[len(rec)] = true
		}
		if len(sizes) < 5 {
			t.Fatalf("frame %d: sizes %v", c.typ, sizes)
		}
		if rec := bondRecord(PadOff, &early, c.typ, make([]byte, c.body)); len(rec) != c.body+4 {
			t.Fatalf("PadOff frame %d: %d bytes", c.typ, len(rec))
		}
	}
	early = earlyWrites
	if rec := bondRecord(PadOff, &early, FrameSeq, small); len(rec) != len(small)+4 {
		t.Fatalf("PadOff SEQ: %d bytes", len(rec))
	}
}
