package wire

import (
	"bytes"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// KS-009: the last bytes of a gathered body come out with io.EOF, so the
// Transport puts END_STREAM on that DATA frame and sends no empty one.
func TestH2BodyLastBytesCarryEOF(t *testing.T) {
	b := newH2Body(16384 - 9)
	if err := b.WriteClose([]byte("end")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := (h2BodyReader{b}).Read(buf)
	if n != 3 || err != io.EOF {
		t.Fatalf("Read = %d, %v; want 3, EOF", n, err)
	}
	// Bytes written, then a Close: the Read that takes them sees the end too.
	b = newH2Body(16384 - 9)
	b.Write([]byte("abc"))
	b.Close()
	if n, err = (h2BodyReader{b}).Read(buf); n != 3 || err != io.EOF {
		t.Fatalf("after Close: Read = %d, %v; want 3, EOF", n, err)
	}
	// More than a piece: only the last piece carries the end.
	b = newH2Body(4)
	b.WriteClose([]byte("abcdef"))
	if n, err = (h2BodyReader{b}).Read(buf); n != 4 || err != nil {
		t.Fatalf("first piece: %d, %v", n, err)
	}
	if n, err = (h2BodyReader{b}).Read(buf); n != 2 || err != io.EOF {
		t.Fatalf("last piece: %d, %v", n, err)
	}
	if err := b.WriteClose(nil); err != io.ErrClosedPipe {
		t.Fatalf("WriteClose after the end: %v", err)
	}
}

// The END a client sends is a PAD and an END in one piece, of a length that
// changes, and a reader of frames finds END after skipping the PAD.
func TestEndFramesPadded(t *testing.T) {
	lens := map[int]bool{}
	for i := 0; i < 32; i++ {
		b := kilvater.EndFrames()
		lens[len(b)] = true
		if len(b) < 32 {
			t.Fatalf("END piece of %d bytes", len(b))
		}
		r := bytes.NewReader(b)
		typ, _, err := kilvater.ReadFrame(r, nil)
		if err != nil || typ != kilvater.FramePad {
			t.Fatalf("first frame %d, %v; want PAD", typ, err)
		}
		typ, body, err := kilvater.ReadFrame(r, nil)
		if err != nil || typ != kilvater.FrameEnd || len(body) != 0 || r.Len() != 0 {
			t.Fatalf("second frame %d (%d bytes), %v; want an empty END and nothing after", typ, len(body), err)
		}
	}
	if len(lens) < 4 {
		t.Fatalf("END pieces of %d lengths only", len(lens))
	}
}

type lockedConn struct {
	shaperConn
	mu sync.Mutex
}

func (c *lockedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.shaperConn.Write(p)
}

func (c *lockedConn) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.writes)
}

// A request's HEADERS wait for the first DATA and leave in one write with
// it; HEADERS that end the stream, and HEADERS no DATA follows, are not kept.
func TestH2ShaperHeadersJoinFirstData(t *testing.T) {
	c := &lockedConn{}
	s := newH2Shaper(c, chromeH2)
	g := newGoClient()
	s.Write(g.open())
	base := c.count()

	s.Write(g.request(1, false, 16384, goRequest("POST", "/connect", "u=1, i")...))
	if c.count() != base {
		t.Fatal("HEADERS of a request with a body went out alone")
	}
	g.fr.WriteData(1, false, []byte("open"))
	s.Write(g.take())
	if c.count() != base+1 {
		t.Fatalf("%d writes for HEADERS and DATA, want 1", c.count()-base)
	}
	var types []byte
	for w := c.writes[base]; len(w) >= 9; {
		n := int(w[0])<<16 | int(w[1])<<8 | int(w[2])
		types = append(types, w[3])
		w = w[9+n:]
	}
	if !bytes.Equal(types, []byte{h2FrameHeaders, 0}) {
		t.Fatalf("the joined write holds frames of types %v, want HEADERS then DATA", types)
	}

	// A GET ends its stream with its HEADERS: nothing to wait for.
	s.Write(g.request(3, true, 16384, goRequest("GET", "/a.js", "u=1")...))
	if c.count() != base+2 {
		t.Fatal("HEADERS that end the stream were held")
	}

	// No DATA comes: the HEADERS leave alone after the hold.
	s.Write(g.request(5, false, 16384, goRequest("POST", "/connect", "u=1, i")...))
	deadline := time.Now().Add(time.Second)
	for c.count() != base+3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if c.count() != base+3 {
		t.Fatal("held HEADERS never left")
	}
}
