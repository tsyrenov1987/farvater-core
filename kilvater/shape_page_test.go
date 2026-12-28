package kilvater

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
	"time"
)

// cutRec records what a writer that cuts is given: one entry a record.
type cutRec struct {
	mu   sync.Mutex
	recs [][]byte
	cut  int // how many records WriteCut made
	off  bool
	end  chan struct{}
}

func (c *cutRec) add(p []byte) { c.recs = append(c.recs, bytes.Clone(p)) }

func (c *cutRec) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.add(p)
	return len(p), nil
}

func (c *cutRec) CutsWrites() bool { return !c.off }

func (c *cutRec) WriteCut(p []byte, next func() int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(p) > 0 {
		k := min(len(p), next())
		c.add(p[:k])
		p = p[k:]
		c.cut++
	}
	return nil
}

// Read holds a bond's leg open until the test ends.
func (c *cutRec) Read([]byte) (int, error) { <-c.end; return 0, io.EOF }
func (c *cutRec) Close() error             { return nil }

func (c *cutRec) payload(t *testing.T, typ byte, skip int) (data []byte) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	r := bytes.NewReader(bytes.Join(c.recs, nil))
	for {
		ft, body, err := ReadFrame(r, nil)
		if errors.Is(err, io.EOF) {
			return data
		}
		if err != nil {
			t.Fatal(err)
		}
		if ft == typ {
			data = append(data, body[skip:]...)
		}
	}
}

// lengths are the records' as they go out, TLS and HTTP/2 included.
func (c *cutRec) lengths() (n []int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range c.recs {
		n = append(n, len(r)+recordOver)
	}
	return n
}

var pageLongest = int(slices.Max(pageRecords[:]))

// The opening of a stream goes up in records of a page's lengths and comes out
// whole: a short write as one record, a long one as a run (KO-009).
func TestSiteOpeningLooksLikeAPage(t *testing.T) {
	var small []int
	for _, hello := range []int{0, 1, 80, 517, 1750, earlyMax} {
		runs := 0
		for range 200 {
			w := &cutRec{}
			s := NewShaper(w, PadSite)
			want := randBytes(hello + 80)
			open := AppendFrame(nil, FrameOpen, []byte("a target"))
			if err := s.WriteOpening(open, want[:hello]); err != nil {
				t.Fatal(err)
			}
			first := len(w.lengths())
			if err := s.WriteData(want[hello:]); err != nil { // the inner Finished
				t.Fatal(err)
			}
			s.Close()
			if got := w.payload(t, FrameData, 0); !bytes.Equal(got, want) {
				t.Fatalf("hello %d: %d bytes came out of %d, or not the same", hello, len(got), len(want))
			}
			n := w.lengths()
			for _, m := range n {
				if !slices.Contains(pageRecords[:], uint16(m)) {
					t.Fatalf("hello %d: a record of %d bytes, no page has it", hello, m)
				}
			}
			if first > 1 {
				runs++
			}
			if hello <= 517 && first != 1 {
				t.Fatalf("hello %d went out in %d records", hello, first)
			}
			small = append(small, n[len(n)-1])
		}
		if hello == earlyMax && runs != 200 || hello == 1750 && runs < 150 {
			t.Fatalf("hello %d went out as a run %d times of 200", hello, runs)
		}
	}
	// The inner Finished is not brought up to a floor of its own.
	slices.Sort(small)
	if m := small[len(small)/2]; m > 700 {
		t.Fatalf("the median short record is %d bytes", m)
	}
}

// Whatever a short write's length, its record has one of a page's, and is one
// piece of its own.
func TestPageFormShortWrite(t *testing.T) {
	if !slices.IsSorted(pageRecords[:]) {
		t.Fatal("pageRecords is not sorted")
	}
	for size := 4; size <= pageWhole; size++ {
		w := &cutRec{}
		pad, write := pageForm(PadSite, w, size)
		if err := write(make([]byte, size+4+pad)); err != nil {
			t.Fatal(err)
		}
		n := w.lengths()
		if len(n) != 1 || w.cut != 1 || !slices.Contains(pageRecords[:], uint16(n[0])) {
			t.Fatalf("%d bytes went out as %v (cut %d)", size, n, w.cut)
		}
	}
}

// The FIN that leaves with a leg's last bytes is counted into the record's
// length, and the far end reads both.
func TestSiteBondFinInRecord(t *testing.T) {
	fin := make([]byte, 9)
	for _, n := range []int{1, 80, 1388, 1389, 1750, earlyMax} {
		for range 100 {
			w := &cutRec{}
			l := &bondLeg{rw: w, pad: PadSite, early: earlyWrites}
			rec, write := l.record(FrameSeq, make([]byte, 8+n), fin)
			if write == nil {
				t.Fatal("the form does not apply")
			}
			if err := write(rec); err != nil {
				t.Fatal(err)
			}
			for _, m := range w.lengths() {
				if !slices.Contains(pageRecords[:], uint16(m)) {
					t.Fatalf("%d bytes and a FIN: a record of %d bytes, no page has it", n, m)
				}
			}
			if d, f := w.payload(t, FrameSeq, 8), w.payload(t, FrameFin, 0); len(d) != n || !bytes.Equal(f, fin) {
				t.Fatalf("%d bytes and a FIN came out as %d and % x", n, len(d), f)
			}
		}
	}
}

// A run has about as many long records as a page's lengths have, not one at its
// end more often than not, and says how long the write was no closer than the
// 256 bytes of the PAD.
func TestPageFormRunIsNotEndHeavy(t *testing.T) {
	const tries = 4000
	long, least, most := 0, 1<<20, 0
	for range tries {
		w := &cutRec{}
		pad, write := pageForm(PadSite, w, 1850)
		if err := write(make([]byte, 1850+4+pad)); err != nil {
			t.Fatal(err)
		}
		if n := w.lengths(); n[len(n)-1] >= 1200 {
			long++
		}
		least, most = min(least, pad), max(most, pad)
	}
	if long > tries/4 {
		t.Fatalf("%d runs of %d end in a long record", long, tries)
	}
	if least > 16 || most < 240 || most > 255 {
		t.Fatalf("the PAD is %d to %d bytes", least, most)
	}
}

// Where the writer does not cut (a server's answer, HTTP/1.1) and in the other
// modes an early write stays one record.
func TestEarlyWriteStaysWholeElsewhere(t *testing.T) {
	for _, c := range []struct {
		mode PadMode
		off  bool
	}{{PadSite, true}, {PadModerate, false}, {PadHeavy, false}} {
		w := &cutRec{off: c.off}
		s := NewShaper(w, c.mode)
		if err := s.WriteOpening(AppendFrame(nil, FrameOpen, []byte("a target")), randBytes(1750)); err != nil {
			t.Fatal(err)
		}
		s.Close()
		if w.cut != 0 || len(w.recs[0]) < 1750 {
			t.Fatalf("mode %v off %v: cut %d, first record %d", c.mode, c.off, w.cut, len(w.recs[0]))
		}
	}
}

// A bond's leg opens the same way.
func TestSiteBondLegLooksLikeAPage(t *testing.T) {
	w := &cutRec{end: make(chan struct{})}
	defer close(w.end)
	b := NewBond()
	defer b.Close()
	go b.RunLegPad(w, true, "leg", false, PadSite)
	want := randBytes(earlyMax)
	if _, err := b.Write(want); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); len(w.payload(t, FrameSeq, 8)) < len(want); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the leg did not carry the write")
		}
	}
	if got := w.payload(t, FrameSeq, 8); !bytes.Equal(got, want) {
		t.Fatal("not the same bytes")
	}
	for _, n := range w.lengths() {
		if n > pageLongest {
			t.Fatalf("a record of %d bytes, a page's longest is %d", n, pageLongest)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cut < 2 {
		t.Fatalf("%d records cut", w.cut)
	}
}
