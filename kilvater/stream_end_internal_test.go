package kilvater

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"syscall"
	"testing"
	"time"
)

// halfPipe is an in-memory bidirectional net.Conn that supports independent TCP-like half-close (CloseWrite)
// and simulated ECONNRESET on Read, without opening any OS sockets.
type halfPipeEnd struct {
	r       *io.PipeReader
	w       *io.PipeWriter
	peerR   *io.PipeReader
	peerW   *io.PipeWriter
	closedW bool
	mu      sync.Mutex
}

func newHalfPipe() (*halfPipeEnd, *halfPipeEnd) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	a := &halfPipeEnd{r: r1, w: w2, peerR: r2, peerW: w1}
	b := &halfPipeEnd{r: r2, w: w1, peerR: r1, peerW: w2}
	return a, b
}

func (c *halfPipeEnd) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *halfPipeEnd) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *halfPipeEnd) CloseWrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closedW = true
	return c.w.Close()
}
func (c *halfPipeEnd) ResetPeerRead(err error) {
	_ = c.w.CloseWithError(err)
}
func (c *halfPipeEnd) Close() error {
	_ = c.w.Close()
	_ = c.r.Close()
	return nil
}
func (c *halfPipeEnd) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *halfPipeEnd) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *halfPipeEnd) SetDeadline(t time.Time) error      { return nil }
func (c *halfPipeEnd) SetReadDeadline(t time.Time) error  { return nil }
func (c *halfPipeEnd) SetWriteDeadline(t time.Time) error { return nil }

type streamRespWriter struct {
	hdr  http.Header
	code int
	pw   *io.PipeWriter
}

func (w *streamRespWriter) Header() http.Header         { return w.hdr }
func (w *streamRespWriter) WriteHeader(statusCode int)  { w.code = statusCode }
func (w *streamRespWriter) Write(p []byte) (int, error) { return w.pw.Write(p) }
func (w *streamRespWriter) Flush()                      {}

// kilStream is one tunnel stream on a server whose target is an in-memory
// connection: what the client writes to up, and reads from down.
type kilStream struct {
	up     *io.PipeWriter
	down   *io.PipeReader
	target *halfPipeEnd
	done   chan struct{} // the server is through with the stream
}

func newKilStream(t *testing.T, grace time.Duration) *kilStream {
	t.Helper()
	k, _ := ParseKey("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	remote, target := newHalfPipe()
	srv := &Server{
		Verifier:    NewVerifier([]Key{k}),
		Decoy:       http.NotFoundHandler(),
		ResumeGrace: grace,
		Dial:        func(context.Context, string, string) (net.Conn, error) { return remote, nil },
	}
	upR, upW := io.Pipe()
	downR, downW := io.Pipe()
	req := httptest.NewRequest(http.MethodPost, "https://example.com/connect", upR)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: NewTag(k, "/connect", time.Now())})
	s := &kilStream{up: upW, down: downR, target: target, done: make(chan struct{})}
	go func() {
		defer close(s.done)
		defer downW.Close()
		defer upR.Close()
		srv.ServeHTTP(&streamRespWriter{hdr: http.Header{}, pw: downW}, req)
	}()
	t.Cleanup(func() { upW.Close(); downR.Close(); target.Close(); remote.Close() })
	return s
}

// open is an OPEN for a TCP target; resumable names a session.
func openFrame(resumable bool) []byte {
	body, _ := AppendAddr([]byte{NetTCP}, "example.com:443")
	if resumable {
		body = AppendSessionExt(body, SessionID{0x42})
	}
	return AppendFrame(nil, FrameOpen, body)
}

// untilClose reads down to the CLOSE: the bytes before it and its code.
func (s *kilStream) untilClose(t *testing.T) (data []byte, code byte) {
	t.Helper()
	for {
		typ, body, err := ReadFrame(s.down, nil)
		if err != nil {
			t.Fatalf("the stream ended with no CLOSE: %v", err)
		}
		switch typ {
		case FrameData:
			data = append(data, body...)
		case FrameClose:
			if len(body) != 1 {
				t.Fatalf("CLOSE with a body of %d bytes", len(body))
			}
			return data, body[0]
		}
	}
}

func waitFor(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: not in 10 s", what)
	}
}

// The upload a client ended with END reaches a target that takes it late
// (AG-002): END ends the flow, not what was sent before it.
func TestResumeEndDeliversQueuedUpload(t *testing.T) {
	s := newKilStream(t, 30*time.Second)
	go io.Copy(io.Discard, s.down)
	var got bytes.Buffer
	taken := make(chan struct{})
	go func() {
		defer close(taken)
		time.Sleep(30 * time.Millisecond)
		io.Copy(&got, s.target)
	}()
	payload := bytes.Repeat([]byte("A"), 16384)
	b := openFrame(true)
	for i := 0; i < 4; i++ {
		b = AppendFrame(b, FrameData, payload)
	}
	b = append(b, CloseFrames(0)...)
	b = append(b, EndFrames()...)
	if _, err := s.up.Write(b); err != nil {
		t.Fatal(err)
	}
	s.up.Close()
	waitFor(t, "the target's end of input", taken)
	if got.Len() != 4*len(payload) {
		t.Fatalf("the target got %d bytes of %d", got.Len(), 4*len(payload))
	}
}

// A target that ends its side goes on being sent the client's (AG-004), on a
// plain stream and on a resumable one.
func TestTargetHalfCloseKeepsUpload(t *testing.T) {
	for name, grace := range map[string]time.Duration{"plain": 0, "resumable": 30 * time.Second} {
		t.Run(name, func(t *testing.T) {
			s := newKilStream(t, grace)
			var got bytes.Buffer
			taken := make(chan struct{})
			go func() {
				defer close(taken)
				s.target.Write([]byte("220 READY\r\n"))
				s.target.CloseWrite()
				io.Copy(&got, s.target)
			}()
			go s.up.Write(openFrame(grace > 0))
			if data, code := s.untilClose(t); string(data) != "220 READY\r\n" || code != CloseOK {
				t.Fatalf("got %q, CLOSE %d", data, code)
			}
			go io.Copy(io.Discard, s.down)
			time.Sleep(5 * time.Millisecond)
			upload := "sent after the target's end"
			s.up.Write(AppendFrame(nil, FrameData, []byte(upload)))
			s.up.Write(CloseFrames(0))
			waitFor(t, "the target's end of input", taken)
			if got.String() != upload {
				t.Fatalf("the target got %q, want %q", got.String(), upload)
			}
		})
	}
}

// A target's reset is told apart from its clean end (AG-003).
func TestTargetResetCode(t *testing.T) {
	for name, grace := range map[string]time.Duration{"plain": 0, "resumable": 30 * time.Second} {
		t.Run(name, func(t *testing.T) {
			s := newKilStream(t, grace)
			go func() {
				s.target.Write([]byte("CUT"))
				s.target.ResetPeerRead(syscall.ECONNRESET)
			}()
			go s.up.Write(openFrame(grace > 0))
			if data, code := s.untilClose(t); string(data) != "CUT" || code != CloseReset {
				t.Fatalf("got %q, CLOSE %d; want CLOSE %d", data, code, CloseReset)
			}
		})
	}
}

// A bond's FIN says how the far end's source ended.
func TestBondFinTellsReset(t *testing.T) {
	for _, reset := range []bool{false, true} {
		a, b, _ := bondPair(t, 2, nil)
		want := randBytes(100_000)
		go func() {
			a.Write(want)
			if reset {
				a.CloseWriteReset()
			} else {
				a.CloseWrite()
			}
		}()
		got, err := io.ReadAll(b)
		if !bytes.Equal(got, want) {
			t.Fatalf("reset %v: %d bytes of %d", reset, len(got), len(want))
		}
		if reset != errors.Is(err, ErrTargetReset) || !reset && err != nil {
			t.Fatalf("reset %v: err %v", reset, err)
		}
	}
}

// A bond closed short of its FIN does not pass for a whole one.
func TestBondClosedShortOfFin(t *testing.T) {
	b := NewBond()
	defer b.Close()
	near, far := net.Pipe()
	go b.RunLegNamed(near, false, "leg")
	go io.Copy(io.Discard, far)
	far.Write(AppendFrame(nil, FrameFin, []byte{0, 0, 0, 0, 0, 0, 3, 232})) // 1000 bytes that never come
	far.Write(CloseFrames(CloseOK))
	if _, err := io.ReadAll(b); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err %v, want %v", err, io.ErrUnexpectedEOF)
	}
}

// A chunk that covers one held out of order leaves nothing of it in the
// window (AG-005).
func TestBondOverlapFreesWindow(t *testing.T) {
	b := NewBond()
	defer b.Close()
	l := &bondLeg{}
	b.recv(l, 10, make([]byte, 10))
	b.recv(l, 0, make([]byte, 25))
	b.mu.Lock()
	next, held, n := b.rcvNext, b.oooBytes, len(b.ooo)
	b.mu.Unlock()
	if next != 25 || held != 0 || n != 0 {
		t.Fatalf("rcvNext %d, %d bytes in %d chunks held; want 25, 0, 0", next, held, n)
	}
}

// A target that neither reads nor closes holds an ended bond for
// bondTailWait and no longer.
func TestBondStuckTargetIsLetGo(t *testing.T) {
	defer func(d time.Duration) { bondTailWait = d }(bondTailWait)
	bondTailWait = 100 * time.Millisecond
	s := klServer()
	remote, peer := newHalfPipe()
	defer peer.Close()
	s.Dial = func(context.Context, string, string) (net.Conn, error) { return remote, nil }
	var sid [SessionIDLen]byte
	copy(sid[:], "stuck-target")
	body, _ := AppendJoin(nil, sid, JoinCreate, NetTCP, "example.com:443")
	upR, upW := io.Pipe()
	defer upW.Close()
	downR, downW := io.Pipe()
	go func() { s.join("stuck", "t", body, upR, downW, nil); downW.Close() }()
	c := NewBond()
	go c.RunLeg(legPipe{downR, upW}, false)
	if _, err := c.Write([]byte("never read")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the server is in its write to the target
	c.Close()
	// The peer writes: it fails once the server has closed its end.
	gone := make(chan struct{})
	go func() {
		for {
			if _, err := peer.Write([]byte("x")); err != nil {
				close(gone)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Fatal("the target's connection is still held")
	}
}

// A key cannot hold more ended flows than its share: past it a flow is closed
// at once, and the count goes back to nothing.
func TestResumeTailsPerKey(t *testing.T) {
	defer func(n, d int64) { drainKeyMax = n; drainWait.Store(d) }(drainKeyMax, drainWait.Load())
	drainKeyMax = 2
	drainWait.Store(int64(200 * time.Millisecond))
	var tab sessions
	for i := 0; i < 3; i++ {
		remote, peer := newHalfPipe()
		defer peer.Close()
		se := tab.add(sessKey{label: "k", sid: SessionID{byte(i)}}, remote, 1<<20, 0)
		if err := se.enqueue([]byte("tail")); err != nil {
			t.Fatal(err)
		}
		se.finish()
		if draining := se.tail.Load() != 0; draining != (i < 2) {
			t.Fatalf("flow %d: draining %v, want the first two to and the third not", i, draining)
		}
	}
	time.Sleep(500 * time.Millisecond)
	tab.mu.Lock()
	defer tab.mu.Unlock()
	if len(tab.keys) != 0 {
		t.Fatalf("the key's counts are kept: %v", tab.keys)
	}
}

// A target that ends its own side while the upload's tail is still queued goes
// on reading: the tail reaches it whole, whichever of the two comes first.
func TestResumeTailOutlivesTargetsEnd(t *testing.T) {
	for _, first := range []string{"client", "target"} {
		var tab sessions
		remote, peer := newHalfPipe()
		se := tab.add(sessKey{label: "k", sid: SessionID{1}}, remote, 1<<20, 0)
		for i := 0; i < 4; i++ {
			if err := se.enqueue(make([]byte, 16<<10)); err != nil {
				t.Fatal(err)
			}
		}
		if first == "client" {
			se.finish()
			time.Sleep(20 * time.Millisecond)
			peer.CloseWrite()
		} else {
			peer.CloseWrite()
			time.Sleep(20 * time.Millisecond)
			se.finish()
		}
		time.Sleep(50 * time.Millisecond)
		if got, _ := io.ReadAll(peer); len(got) != 64<<10 {
			t.Errorf("%s ended first: the target got %d bytes of %d", first, len(got), 64<<10)
		}
		peer.Close()
	}
}
