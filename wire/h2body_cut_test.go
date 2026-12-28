package wire

import (
	"bytes"
	"io"
	"testing"
)

// Each piece of a WriteCut leaves the body as a read, so a DATA frame, of its
// own; what is written around it is neither joined to it nor lost.
func TestH2BodyWriteCut(t *testing.T) {
	b := newH2Body(1000)
	src := make([]byte, 6200)
	for i := range src {
		src[i] = byte(i * 7)
	}
	if _, err := b.Write(src[:500]); err != nil {
		t.Fatal(err)
	}
	sizes := []int{40, 90, 33}
	i := -1
	if err := b.WriteCut(src[500:1200], func() int { i++; return sizes[i%3] }); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write(src[1200:]); err != nil {
		t.Fatal(err)
	}
	b.Close()
	var got []byte
	var reads []int
	p := make([]byte, 16384)
	for {
		n, err := h2BodyReader{b}.Read(p)
		got = append(got, p[:n]...)
		if n > 0 {
			reads = append(reads, n)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(got, src) {
		t.Fatalf("%d bytes of %d, or not the same", len(got), len(src))
	}
	if reads[0] != 500 {
		t.Fatalf("the write before the cut came out as %d bytes, want 500", reads[0])
	}
	left := 700
	for k := 0; left > 0; k++ {
		if want := min(left, sizes[k%3]); reads[1+k] != want {
			t.Fatalf("piece %d is %d bytes, want %d (reads %v)", k, reads[1+k], want, reads)
		}
		left -= reads[1+k]
	}
	if len(b.segs) != 0 {
		t.Fatalf("%d stretches left of an empty body", len(b.segs))
	}
}

// A body whose reader has gone says so to a WriteCut as to a Write.
func TestH2BodyWriteCutAfterClose(t *testing.T) {
	b := newH2Body(1000)
	h2BodyReader{b}.Close()
	if err := b.WriteCut([]byte("abc"), func() int { return 1 }); err == nil {
		t.Fatal("no error")
	}
}
