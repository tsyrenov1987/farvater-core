package kilvater

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// recConn keeps what one end of a leg writes, write by write.
type recConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *recConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// frames of every write: types and body lengths.
func (c *recConn) frames(t *testing.T) (out [][][2]int) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, w := range c.writes {
		var fs [][2]int
		for r := bytes.NewReader(w); r.Len() > 0; {
			typ, body, err := ReadFrame(r, nil)
			if err != nil {
				t.Fatalf("a write does not end on a frame: %v", err)
			}
			fs = append(fs, [2]int{int(typ), len(body)})
		}
		out = append(out, fs)
	}
	return out
}

// pipeLeg joins a and b by one leg over a pipe, a's end in the given mode,
// and gives back what a writes on it. When the test ends the bonds and both
// ends of the pipe are closed and the leg's goroutines waited for: a bond
// does not close a leg's connection, and a reader left on a pipe would
// outlive the test (KV-R4).
func pipeLeg(t *testing.T, a, b *Bond, spare bool, mode PadMode) *recConn {
	t.Helper()
	x, y := net.Pipe()
	rc := &recConn{Conn: x}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); a.RunLegPad(rc, false, "", spare, mode) }()
	go func() { defer wg.Done(); b.RunLeg(y, true) }()
	t.Cleanup(func() {
		a.Close()
		b.Close()
		x.Close()
		y.Close()
		wg.Wait()
	})
	return rc
}

// idlePadEvery sets the idle PAD's interval for the bonds the test makes
// after it.
func idlePadEvery(t *testing.T, d time.Duration) {
	t.Helper()
	old := bondIdlePad
	bondIdlePad = d
	t.Cleanup(func() { bondIdlePad = old })
}

// shapedLeg sends data over one leg in the given mode and gives back what the
// sender wrote; the far end must have read data whole.
func shapedLeg(t *testing.T, mode PadMode, data []byte, closeFirst bool) *recConn {
	t.Helper()
	a, b := NewBond(), NewBond()
	t.Cleanup(func() { a.Close(); b.Close() })
	if closeFirst {
		if _, err := a.Write(data); err != nil {
			t.Fatal(err)
		}
		a.CloseWrite()
	} else {
		errs := make(chan error, 1)
		sendAll(t, a, data, errs)
		defer func() {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}()
	}
	rc := pipeLeg(t, a, b, false, mode)
	got, err := recvAll(b)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%v: got %d/%d bytes, %v", mode, len(got), len(data), err)
	}
	return rc
}

// A leg sizes a bulk flow as a Shaper in its mode sizes a stream (KV-07):
// PadModerate and PadHeavy send SEQs of many sizes with a PAD between two now
// and then, PadSite and PadOff full ones and no PAD of their own.
func TestBondLegSizedByMode(t *testing.T) {
	data := randBytes(4 << 20)
	for _, mode := range []PadMode{PadModerate, PadHeavy, PadSite, PadOff} {
		rc := shapedLeg(t, mode, data, false)
		sizes := map[int]int{}
		seqs, full, pads := 0, 0, 0
		for _, w := range rc.frames(t) {
			for i, f := range w {
				switch byte(f[0]) {
				case FrameSeq:
					seqs++
					sizes[f[1]-8]++
					if f[1]-8 >= 7919 { // sendAll writes 7919 at a time
						full++
					}
				case FramePad:
					if i == 0 {
						pads++ // a record of its own
					}
				}
			}
		}
		t.Logf("%v: %d SEQ, %d sizes, %d full, %d PAD records", mode, seqs, len(sizes), full, pads)
		switch mode {
		case PadModerate, PadHeavy:
			if len(sizes) < 50 || full*10 > seqs*9 {
				t.Fatalf("%v: %d sizes among %d SEQ, %d of them whole writes", mode, len(sizes), seqs, full)
			}
			if pads == 0 {
				t.Fatalf("%v: no PAD between the SEQs", mode)
			}
		default:
			// the window cuts a write short now and then; nothing else does
			if full*10 < seqs*9 || pads != 0 {
				t.Fatalf("%v: sizes %v, %d PAD records", mode, sizes, pads)
			}
		}
	}
}

// The last bytes of a flow and its FIN are one write, in every mode.
func TestBondFinWithTheLastBytes(t *testing.T) {
	for _, mode := range []PadMode{PadModerate, PadHeavy, PadSite, PadOff} {
		rc := shapedLeg(t, mode, randBytes(300), true)
		ws := rc.frames(t)
		var last [][2]int
		for _, w := range ws {
			for _, f := range w {
				if byte(f[0]) == FrameFin {
					last = w
				}
			}
		}
		if last == nil || byte(last[0][0]) != FrameSeq {
			t.Fatalf("%v: the FIN went in a write of %v; all: %v", mode, last, ws)
		}
		n := 0
		for _, w := range ws {
			for _, f := range w {
				if byte(f[0]) == FrameFin {
					n++
				}
			}
		}
		if n != 1 {
			t.Fatalf("%v: %d FINs", mode, n)
		}
	}
}

// A chunk a leg cut to its mode's size is the same chunk on the leg that
// sends it again: with legs dying mid-flow nothing is lost and nothing stalls.
func TestBondCutChunksSurviveLegs(t *testing.T) {
	a, b := NewBond(), NewBond()
	t.Cleanup(func() { a.Close(); b.Close() })
	var xs []net.Conn
	for i, mode := range []PadMode{PadHeavy, PadModerate, PadSite, PadHeavy} {
		x, y := net.Pipe()
		xs = append(xs, x)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			a.RunLegPad(&slowConn{Conn: x, delay: time.Duration(i) * 200 * time.Microsecond}, false, "", false, mode)
		}()
		go func() { defer wg.Done(); b.RunLeg(y, true) }()
		t.Cleanup(func() { a.Close(); b.Close(); x.Close(); y.Close(); wg.Wait() })
	}
	data := randBytes(8 << 20)
	errs := make(chan error, 1)
	sendAll(t, a, data, errs)
	got := make([]byte, 0, len(data))
	p := make([]byte, 64<<10)
	kill := []int{0, 2, 1}
	for {
		n, err := b.Read(p)
		got = append(got, p[:n]...)
		if len(kill) > 0 && len(got) >= (4-len(kill))<<20 { // at 1, 2 and 3 MiB read
			xs[kill[0]].Close()
			kill = kill[1:]
		}
		if err != nil {
			break
		}
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("got %d/%d bytes", len(got), len(data))
	}
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
	retx := 0
	for _, l := range a.Stats().Legs {
		retx += l.Retx
	}
	t.Logf("chunks sent again: %d", retx)
	if retx == 0 {
		t.Fatal("no chunk was sent again: the legs died with nothing on them")
	}
}

// The idle PAD of a bond goes on one leg, and not on one to be spared.
func TestBondHeavyPadsOneLeg(t *testing.T) {
	idlePadEvery(t, 20*time.Millisecond)
	a, b := NewBond(), NewBond()
	var rcs []*recConn
	for i := 0; i < 3; i++ {
		rcs = append(rcs, pipeLeg(t, a, b, i == 0, PadHeavy)) // leg 0 is the spared one
	}
	if _, err := a.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(b, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	a.Close()
	b.Close()
	var pads [3]int
	for i, rc := range rcs {
		for _, w := range rc.frames(t) {
			if len(w) == 1 && byte(w[0][0]) == FramePad {
				pads[i]++
			}
		}
	}
	t.Logf("idle PADs by leg: %v", pads)
	if pads[0] != 0 || min(pads[1], pads[2]) > 2 || pads[1]+pads[2] < 3 || pads[1]+pads[2] > 18 {
		t.Fatalf("idle PADs by leg: %v, want them on one leg that is not spared", pads)
	}
}

// A PadHeavy leg in a lull sends small PADs; the others stay silent.
func TestBondHeavyLegPadsALull(t *testing.T) {
	idlePadEvery(t, 20*time.Millisecond)
	for _, mode := range []PadMode{PadHeavy, PadModerate} {
		a, b := NewBond(), NewBond()
		rc := pipeLeg(t, a, b, false, mode)
		if _, err := a.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		p := make([]byte, 5)
		if _, err := b.Read(p); err != nil {
			t.Fatal(err)
		}
		time.Sleep(250 * time.Millisecond)
		pads := 0
		for _, w := range rc.frames(t) {
			if len(w) == 1 && byte(w[0][0]) == FramePad {
				if w[0][1] < 16 || w[0][1] > 96 {
					t.Fatalf("idle PAD of %d bytes", w[0][1])
				}
				pads++
			}
		}
		a.Close()
		b.Close()
		if mode == PadHeavy && (pads < 3 || pads > 16) {
			t.Fatalf("heavy: %d idle PADs in 250 ms at 20-30 ms", pads)
		}
		if mode != PadHeavy && pads != 0 {
			t.Fatalf("%v: %d idle PADs", mode, pads)
		}
	}
}

// heavyLegs is a bond of PadHeavy legs that has passed its first bytes; leg
// 0 is the spared one when spare is set.
func heavyLegs(t *testing.T, n int, spare bool) (a, b *Bond, rcs []*recConn) {
	t.Helper()
	a, b = NewBond(), NewBond()
	for i := 0; i < n; i++ {
		rcs = append(rcs, pipeLeg(t, a, b, spare && i == 0, PadHeavy))
	}
	if _, err := a.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(b, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	return a, b, rcs
}

func idlePads(t *testing.T, rc *recConn) (n int) {
	t.Helper()
	for _, w := range rc.frames(t) {
		if len(w) == 1 && byte(w[0][0]) == FramePad {
			n++
		}
	}
	return n
}

// The spared leg takes the idle PAD over when it is the only one left.
func TestBondHeavySparedLegPadsAlone(t *testing.T) {
	idlePadEvery(t, 20*time.Millisecond)
	a, b, rcs := heavyLegs(t, 2, true)
	defer a.Close()
	defer b.Close()
	time.Sleep(100 * time.Millisecond)
	if n := idlePads(t, rcs[0]); n != 0 {
		t.Fatalf("%d idle PADs on the spared leg while the other lives", n)
	}
	rcs[1].Close()
	time.Sleep(300 * time.Millisecond)
	if n := idlePads(t, rcs[0]); n < 3 {
		t.Fatalf("%d idle PADs on the spared leg left alone in 300 ms at 20-30 ms", n)
	}
}

// A leg that rests after a stall gives the idle PAD to one that does not.
func TestBondHeavyPadLeavesARestingLeg(t *testing.T) {
	idlePadEvery(t, 20*time.Millisecond)
	a, b, rcs := heavyLegs(t, 2, false)
	defer a.Close()
	defer b.Close()
	time.Sleep(100 * time.Millisecond)
	a.mu.Lock()
	p := a.padLeg
	if p == nil {
		a.mu.Unlock()
		t.Fatal("no leg has the idle PAD")
	}
	p.restTill = a.now().Add(time.Hour)
	a.mu.Unlock()
	was, other := 0, 1
	if p.rw == io.ReadWriteCloser(rcs[1]) {
		was, other = 1, 0
	}
	for i := 0; ; i++ { // the other's clock comes round
		a.mu.Lock()
		moved := a.padLeg != nil && a.padLeg != p
		a.mu.Unlock()
		if moved {
			break
		}
		if i > 400 {
			t.Fatal("the job stays on the resting leg")
		}
		time.Sleep(5 * time.Millisecond)
	}
	n0, m0 := idlePads(t, rcs[was]), idlePads(t, rcs[other])
	time.Sleep(300 * time.Millisecond)
	n1, m1 := idlePads(t, rcs[was]), idlePads(t, rcs[other])
	t.Logf("resting leg %d -> %d, the other %d -> %d", n0, n1, m0, m1)
	if n1-n0 > 1 || m1-m0 < 3 {
		t.Fatalf("resting leg %d -> %d, the other %d -> %d: the job did not move", n0, n1, m0, m1)
	}
}

// A spared PadHeavy leg sends no idle PAD while a leg of another mode that
// is not spared can send.
func TestBondHeavySparedLegQuietByOthers(t *testing.T) {
	idlePadEvery(t, 20*time.Millisecond)
	a, b := NewBond(), NewBond()
	defer a.Close()
	defer b.Close()
	var rcs []*recConn
	for i, mode := range []PadMode{PadHeavy, PadModerate} {
		rcs = append(rcs, pipeLeg(t, a, b, i == 0, mode))
	}
	if _, err := a.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(b, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	if n, m := idlePads(t, rcs[0]), idlePads(t, rcs[1]); n > 1 || m != 0 {
		t.Fatalf("idle PADs: %d on the spared heavy leg, %d on the moderate one", n, m)
	}
}

// sealedLeg is a leg's connection as a split leg has it: each write sealed.
// It keeps the size of each write and of each sealed record on the wire.
type sealedLeg struct {
	net.Conn
	sw     *SealWriter
	mu     sync.Mutex
	writes []int
	wire   []int
}

type sealedWire struct{ l *sealedLeg }

func (w sealedWire) Write(p []byte) (int, error) {
	w.l.mu.Lock()
	w.l.wire = append(w.l.wire, len(p))
	w.l.mu.Unlock()
	return w.l.Conn.Write(p)
}

func (l *sealedLeg) Write(p []byte) (int, error) {
	l.mu.Lock()
	l.writes = append(l.writes, len(p))
	l.mu.Unlock()
	return l.sw.Write(p)
}

type unsealedLeg struct {
	net.Conn
	r *SealReader
}

func (l unsealedLeg) Read(p []byte) (int, error) { return l.r.Read(p) }

// KV-R5: a flow's last chunk and its FIN never leave a sealed leg as a full
// record and a few bytes after it. The FIN joins a chunk it fits beside, its
// PAD cut to the room; past that it goes as a record of its own.
func TestBondFinNeverSplitsASealedRecord(t *testing.T) {
	var key Key
	sid := []byte("0123456789abcdef")
	for _, mode := range []PadMode{PadOff, PadModerate, PadHeavy, PadSite} {
		for _, n := range []int{bondChunk, bondChunk - 1, bondChunk - finFrameLen + 1, bondChunk - finFrameLen,
			bondChunk - finFrameLen - 3, bondChunk - finFrameLen - 4, bondChunk - 100, bondChunk - 160, bondChunk + 5} {
			for round := 0; round < 4; round++ { // the FIN's PAD is drawn anew
				data := randBytes(n)
				a, b := NewBond(), NewBond()
				x, y := net.Pipe()
				sl := &sealedLeg{Conn: x}
				sl.sw = NewSealWriter(sealedWire{sl}, key, sid, SealUp)
				if _, err := a.Write(data); err != nil {
					t.Fatal(err)
				}
				a.CloseWrite()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); a.RunLegPad(sl, false, "", false, mode) }()
				go func() { defer wg.Done(); b.RunLeg(unsealedLeg{y, NewSealReader(y, key, sid, SealUp)}, true) }()
				got, err := recvAll(b)
				sl.mu.Lock()
				flow := len(sl.writes) // the writes of the flow and its FIN; the CLOSE comes after
				sl.mu.Unlock()
				a.Close()
				b.Close()
				x.Close()
				y.Close()
				wg.Wait()
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("%v, %d bytes: got %d, %v", mode, n, len(got), err)
				}
				for _, w := range sl.writes {
					if w > bondRecMax {
						t.Fatalf("%v, %d bytes: a write of %d, over %d; writes %v", mode, n, w, bondRecMax, sl.writes)
					}
				}
				for _, w := range sl.wire {
					if w > MaxFrame {
						t.Fatalf("%v, %d bytes: a sealed record of %d on the wire; %v", mode, n, w, sl.wire)
					}
				}
				if len(sl.wire) != len(sl.writes) {
					t.Fatalf("%v, %d bytes: %d writes went as %d sealed records %v: one was cut", mode, n, len(sl.writes), len(sl.wire), sl.wire)
				}
				// In the modes that send chunks whole the count is exact:
				// one write where the FIN fits beside the chunk, two where
				// it does not (or the flow is two chunks).
				if mode == PadSite || mode == PadOff {
					want := 1
					if n > bondChunk-finFrameLen {
						want = 2
					}
					if flow != want {
						t.Fatalf("%v, %d bytes: writes %v, %d of the flow, want %d", mode, n, sl.writes, flow, want)
					}
				}
			}
		}
	}
}
