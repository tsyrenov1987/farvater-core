package kilvater

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// A client usually gives its target by name and the server finds the address.
// An address comes from a client that had it elsewhere: a line in a hosts file,
// a browser's own DNS. Such an address may be long dead while the site is well,
// and the client's first message, a TLS ClientHello, names the site. So a target
// given as an address that does not answer is also looked for by that name.
//
// The address has the first word all the same: the name in a hello need not be
// the server's own (Telegram's proxies give another site's). Only TLS is looked
// at: there the client checks who answered.

// dialTimeout bounds a dial, and the address and the name together.
const dialTimeout = 10 * time.Second

// byNameAfter is how long an address may take to answer before the name is
// tried too, and the first to answer is taken. A client on a quick path leaves
// it after 1.5 s without a byte (brain: three times the path's usual wait, 1.5 s
// at the least), and after this there are still a DNS lookup, the connection and
// the client's own round trip to fit in. No address is half a second away.
var byNameAfter = waitVar(500 * time.Millisecond)

// addrAgain is when an address that has not answered is dialed once more: a
// lost SYN is sent again only after a second, and a live address must not lose
// to the name for that.
var addrAgain = waitVar(300 * time.Millisecond)

// byNameLate is how long the name has once the address has failed. A client
// that would have been told at once that the target is dead must not be kept in
// silence instead: it would put that down to the path.
var byNameLate = waitVar(time.Second)

var errNoName = errors.New("kilvater: the client's first message names no site")

// dialTCP connects to the target of a flow that begins with start.
func (s *Server) dialTCP(ctx context.Context, addr string, start *flowStart) (net.Conn, error) {
	defer start.end()
	dial := s.dialer().DialContext
	if s.Dial != nil {
		dial = s.Dial
	}
	if ap, err := netip.ParseAddrPort(addr); err != nil || ap.Port() != 443 {
		return dial(ctx, "tcp", addr)
	}

	parent := ctx
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	nameCtx, cancelName := context.WithTimeout(ctx, dialTimeout)
	defer cancelName()

	type result struct {
		c   net.Conn
		err error
	}
	done := make(chan struct{})
	defer close(done)
	try := func(ch chan<- result, open func() (net.Conn, error)) {
		go func() {
			c, err := open()
			select {
			case ch <- result{c, err}:
			case <-done: // the other one was first
				if c != nil {
					c.Close()
				}
			}
		}()
	}

	toAddr := func() (net.Conn, error) { return dial(ctx, "tcp", addr) }
	byAddr := make(chan result)
	var byRepeat, byName chan result
	try(byAddr, toAddr)
	again := time.NewTimer(time.Duration(addrAgain.Load()))
	defer again.Stop()
	after := time.NewTimer(time.Duration(byNameAfter.Load()))
	defer after.Stop()
	wait := after.C // nil once the name is being tried
	var late <-chan time.Time
	var failed error
	for byAddr != nil || byName != nil || wait != nil {
		select {
		case r := <-byAddr:
			if r.err == nil || errors.Is(r.err, errForbiddenTarget) || parent.Err() != nil {
				return r.c, r.err
			}
			byAddr, failed = nil, r.err
			if wait != nil {
				after.Reset(0)
			}
			late = time.After(time.Duration(byNameLate.Load()))
		case <-again.C:
			if byAddr != nil {
				byRepeat = make(chan result)
				try(byRepeat, toAddr)
			}
		case r := <-byRepeat:
			if r.err == nil {
				return r.c, nil
			}
			byRepeat = nil // whether the address has failed is for the first dial to say
		case <-wait:
			wait = nil
			names := start.name()
			byName = make(chan result)
			try(byName, func() (net.Conn, error) {
				select {
				case name := <-names:
					if name == "" {
						return nil, errNoName
					}
					// Rooted: the host's search domains are not the client's.
					return dial(nameCtx, "tcp", net.JoinHostPort(name+".", "443"))
				case <-nameCtx.Done():
					return nil, nameCtx.Err()
				}
			})
		case r := <-byName:
			if r.err == nil {
				s.Metrics.dialedByName()
				return r.c, nil
			}
			byName = nil
		case <-late:
			return nil, failed
		}
	}
	return nil, failed // the address's own failure: what a client is told does not change
}

// flowStart is the start of a flow as the client's side brings it: on one
// stream, or on the legs of a bond, which may each have a piece of one hello.
// It is read ahead only once the name is asked for, and not after the dial.
type flowStart struct {
	mu    sync.Mutex
	legs  []*headReader // to be read ahead when the name is asked for
	names chan string   // gets the answer, once; nil until the name is asked for
	over  bool          // answered, or the dial is over: no further read begins

	reads int          // begun, on all of them
	data  []byte       // the payload from the first byte on
	early []startPiece // what has come ahead of a gap in it
}

type startPiece struct {
	off uint64
	p   []byte
}

// headMax and headReads bound what is read ahead, of a leg and of the flow. A
// hello is some 2 KB in a few reads; it is parsed again as more of it comes, so
// a client that sends it byte by byte must not set their number.
const (
	headMax   = 2 * MaxFrame
	headReads = 32
)

// leg is r, one of the flow's streams, as its reader is to read it.
func (f *flowStart) leg(r io.Reader) *headReader {
	h := &headReader{r: r, start: f}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.over:
	case f.names != nil:
		f.aheadLocked(h)
	default:
		f.legs = append(f.legs, h)
	}
	return h
}

// name asks for the site the flow's start names and gets one answer, "" for
// none; if the dial is over first, it may get no answer.
func (f *flowStart) name() <-chan string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.names = make(chan string, 1)
	for _, h := range f.legs {
		f.aheadLocked(h)
	}
	f.legs = nil
	return f.names
}

// end tells that the dial is over.
func (f *flowStart) end() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.endLocked()
}

func (f *flowStart) endLocked() {
	f.over, f.legs, f.data, f.early = true, nil, nil, nil
}

func (f *flowStart) answerLocked(name string) {
	if !f.over {
		f.names <- name
		f.endLocked()
	}
}

func (f *flowStart) aheadLocked(h *headReader) {
	h.ahead = make(chan struct{})
	go func() {
		defer close(h.ahead)
		buf := make([]byte, 4096)
		for f.more(h) {
			n, err := h.r.Read(buf)
			f.got(h, buf[:n], err)
		}
	}()
}

// more tells whether h is to be read on; if not, its reading ahead has ended.
func (f *flowStart) more(h *headReader) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.over && h.err == nil && f.reads < headReads && len(h.head) < headMax {
		f.reads++
		return true
	}
	if h.err == nil { // enough: a leg that broke leaves the hello to another
		f.answerLocked("")
	}
	return false
}

// got takes in what a read of h gave.
func (f *flowStart) got(h *headReader, b []byte, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h.head, h.err = append(h.head, b...), err
	if f.over {
		return
	}
	had := len(f.data)
	for r := bytes.NewReader(h.head[h.parsed:]); ; h.parsed = len(h.head) - r.Len() {
		typ, body, err := ReadFrame(r, nil)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			f.answerLocked("")
			return
		}
		switch {
		case typ == FrameData:
			f.putLocked(h.payload, body)
			h.payload += uint64(len(body))
		case typ == FrameSeq && len(body) >= 8:
			f.putLocked(binary.BigEndian.Uint64(body), body[8:])
		}
	}
	if len(f.data) == had {
		return
	}
	name, whole := HelloName(f.data)
	if _, err := netip.ParseAddr(name); err == nil {
		name = "" // an address again
	}
	if whole {
		f.answerLocked(name)
	}
}

// putLocked puts a piece of the payload in its place.
func (f *flowStart) putLocked(off uint64, p []byte) {
	if len(f.early) < headReads { // as many as a hello may come in
		f.early = append(f.early, startPiece{off, p})
	}
	for i := 0; i < len(f.early); i++ {
		e, have := f.early[i], uint64(len(f.data))
		if e.off > have {
			continue
		}
		if skip := have - e.off; skip < uint64(len(e.p)) {
			f.data = append(f.data, e.p[skip:]...)
		}
		f.early = slices.Delete(f.early, i, i+1)
		i = -1 // the gap before another one may be gone
	}
}

// headReader is one stream of a flow, whose start may have been read ahead of
// its reader, who then gets the same bytes. It is read once the dial is over.
type headReader struct {
	r       io.Reader
	start   *flowStart
	ahead   chan struct{} // closed when the reading ahead has ended; nil if there was none
	head    []byte        // read ahead, not yet given to the reader
	err     error         // what ended the reading ahead, if the client's side did
	parsed  int           // of head, the frames taken in
	payload uint64        // the DATA in them
}

func (h *headReader) Read(p []byte) (int, error) {
	if h.ahead != nil {
		// What is here is given before the read under way is waited for: that
		// one ends when the client sends more, which on this leg may be never.
		if n := h.take(p); n > 0 {
			return n, nil
		}
		<-h.ahead
		if n := h.take(p); n > 0 {
			return n, nil
		}
		if h.err != nil {
			return 0, h.err
		}
		h.ahead = nil
	}
	return h.r.Read(p)
}

func (h *headReader) take(p []byte) int {
	h.start.mu.Lock()
	defer h.start.mu.Unlock()
	n := copy(p, h.head)
	h.head = h.head[n:]
	return n
}

func (h *headReader) Close() error {
	closeBody(h.r)
	return nil
}

// HelloName is the server name in the TLS ClientHello that b, a client's first
// bytes, begins with; "" if b is something else or the hello has none. whole is
// false while more of it may be coming.
func HelloName(b []byte) (name string, whole bool) {
	if len(b) == 0 {
		return "", false
	}
	if b[0] != 0x16 { // not a TLS handshake record
		return "", true
	}
	err := tls.Server(helloConn{r: bytes.NewReader(b)}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			name, whole = h.ServerName, true
			return nil, net.ErrClosed // read, not answered
		},
	}).Handshake()
	// Cut short, more of it may come; anything else wrong with it stays wrong.
	cut := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
	return name, whole || !cut
}

// helloConn gives a TLS server the bytes already read and drops its answer.
type helloConn struct {
	net.Conn // nil: the handshake asks for nothing more
	r        io.Reader
}

func (h helloConn) Read(p []byte) (int, error)  { return h.r.Read(p) }
func (h helloConn) Write(p []byte) (int, error) { return len(p), nil }
func (h helloConn) Close() error                { return nil }
