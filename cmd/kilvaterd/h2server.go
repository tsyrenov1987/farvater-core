package main

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// The server side of the HTTP/2 fingerprint, the counterpart of the client
// shaping in the wire package. A visitor without a key still finishes TLS and
// starts HTTP/2, and the server's SETTINGS and connection WINDOW_UPDATE go out
// before the first request — before any key is checked — so an active prober
// reads them without a key. Go's x/net/http2 server has a shape all its own:
// SETTINGS in the order MAX_FRAME_SIZE, MAX_CONCURRENT_STREAMS,
// MAX_HEADER_LIST_SIZE, HEADER_TABLE_SIZE, INITIAL_WINDOW_SIZE, a trailing
// NO_RFC7540_PRIORITIES, a ~1 MiB stream window — nothing like the nginx a real
// site runs.
//
// This matters behind a TLS-terminating proxy (the -h2c path, KILVATERD.md §9):
// there the TLS an observer sees is the proxy's OpenSSL, but the HTTP/2 is still
// kilvaterd's, so a Go HTTP/2 under an OpenSSL TLS is a mismatch of its own.
// nginxH2Server configures the server so the values it enforces are a stock
// nginx's, and shapeServerSettings reorders the SETTINGS frame to nginx's order
// and drops the settings nginx does not send. The wire result is nginx's
// server fingerprint, measured 2026-10-11 from stock public nginx sites
// (e.g. kernel.org), identical across them:
//
//	SETTINGS MAX_CONCURRENT_STREAMS=128, INITIAL_WINDOW_SIZE=65536,
//	MAX_FRAME_SIZE=16777215, then a connection WINDOW_UPDATE of 2147418112
//	(the window grown to 2^31-1).
//
// Only the -h2c path is shaped. On the direct-TLS path kilvaterd's TLS is Go's
// too, so a Go HTTP/2 there is consistent; faking nginx's HTTP/2 over Go's TLS
// would be a fresh mismatch, so that path keeps Go's HTTP/2 untouched.

// nginxSettings are the SETTINGS a stock nginx sends, in order. The shaper
// emits exactly these, each with the value the Go server actually enforces (set
// in nginxH2Server), so an advertised value never outruns the real one; it
// drops every other setting Go sends (HEADER_TABLE_SIZE 4096, which is the
// protocol default a peer assumes anyway, and MAX_HEADER_LIST_SIZE, which the
// server still enforces when decoding whether it announces it or not).
var nginxSettings = []http2.SettingID{
	http2.SettingMaxConcurrentStreams, // 0x3
	http2.SettingInitialWindowSize,    // 0x4
	http2.SettingMaxFrameSize,         // 0x5
}

const h2FrameSettings = 0x4

// nginxH2Server is the HTTP/2 server configured so the values it enforces are a
// stock nginx's. shapeServerSettings then puts the SETTINGS frame into nginx's
// order and set; together they present nginx's server fingerprint.
func nginxH2Server(idle time.Duration) *http2.Server {
	return &http2.Server{
		IdleTimeout:                  idle,
		MaxConcurrentStreams:         128,           // SETTINGS_MAX_CONCURRENT_STREAMS
		MaxUploadBufferPerStream:     65536,         // SETTINGS_INITIAL_WINDOW_SIZE
		MaxReadFrameSize:             1<<24 - 1,     // SETTINGS_MAX_FRAME_SIZE (16777215)
		MaxUploadBufferPerConnection: math.MaxInt32, // WINDOW_UPDATE grows the window to 2^31-1
		// nginx uses RFC 7540 priorities and so does not send
		// SETTINGS_NO_RFC7540_PRIORITIES; Go's default RFC 9218 scheduler does.
		// The RFC 7540 scheduler was x/net's own default for years.
		//
		// MaxClosedNodesInTree is 0, not the default 10: x/net (v0.61.0 and
		// v0.62.0) CloseStream hands a copy of the stream's write queue to its
		// pool while a closed node kept in the tree still points at the same
		// arrays, so a stream closed with frames queued later pops a zero
		// FrameWriteRequest and startFrameWrite panics on it (prod: "http: panic
		// serving … nil pointer dereference", audit 17.11, lab repro). A closed
		// node is then dropped at once; the SETTINGS frame does not change.
		NewWriteScheduler: func() http2.WriteScheduler {
			return http2.NewPriorityWriteScheduler(&http2.PriorityWriteSchedulerConfig{
				MaxClosedNodesInTree: 0,
				MaxIdleNodesInTree:   10,
			})
		},
	}
}

// shapeServerSettings wraps a listener so each connection's first SETTINGS frame
// goes out in nginx's order and set (see nginxSettings).
func shapeServerSettings(ln net.Listener) net.Listener {
	return &shapedListener{Listener: ln}
}

type shapedListener struct{ net.Listener }

func (l *shapedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &settingsShaper{Conn: c}, nil
}

// settingsShaper reorders the server's own initial SETTINGS frame — the first
// thing the server writes — and then hands every Write to its headerShaper,
// which rewrites the header blocks and passes a record without one as it is,
// so the tunnel's data frames are not copied. The connection WINDOW_UPDATE that follows needs no reshaping; its
// value already comes out right from nginxH2Server's MaxUploadBufferPerConnection.
type settingsShaper struct {
	net.Conn
	trailers *time.Timer // running while Read is inside a request's trailers
	mu       sync.Mutex
	done     bool
	buf      []byte
	hdr      headerShaper
	h1       *h1Shaper // set once the first write shows HTTP/1.1 (h1shape.go)
	h1q      []h1Asked // requests announced before that
	in       h1In      // what the visitor sends, followed while it is HTTP/1.1; Read's alone

	refused atomic.Bool // in has refused a head or broken a line: Close lingers
	shut    atomic.Bool // CloseWrite has been called
	closing sync.Once
	closed  error
}

type closeWriter interface{ CloseWrite() error }

// nginx's lingering_time and lingering_timeout, as on the nodes (the
// defaults): after a refused head it reads what the visitor still sends
// and drops it, so that the close is no reset taking its answer away.
var (
	nginxLingeringTime    = 30 * time.Second
	nginxLingeringTimeout = 5 * time.Second
)

// lingering counts the connections being read to their close; past
// lingerMax one is closed at once.
var lingering atomic.Int32

const lingerMax = 1024

// CloseWrite ends the write side of the connection, which net/http does
// before it closes one after an answer that says so: nginx's FIN goes out
// with its answer too.
func (s *settingsShaper) CloseWrite() error {
	cw, ok := s.Conn.(closeWriter)
	if !ok {
		return errors.ErrUnsupported
	}
	err := cw.CloseWrite()
	s.shut.Store(err == nil)
	return err
}

// Close closes the connection; after a refused head as nginx does, with
// its write side first and the rest read and dropped for a while.
func (s *settingsShaper) Close() error {
	s.closing.Do(func() { s.closed = s.close() })
	return s.closed
}

func (s *settingsShaper) close() error {
	// refused is read once: a Read beside this Close may set it between two
	// reads, and the count would be taken back without having been added.
	if !s.refused.Load() {
		return s.Conn.Close()
	}
	if lingering.Add(1) > lingerMax {
		lingering.Add(-1)
		return s.Conn.Close()
	}
	if !s.shut.Load() && s.CloseWrite() != nil {
		lingering.Add(-1)
		return s.Conn.Close()
	}
	go func() {
		defer lingering.Add(-1)
		defer s.Conn.Close()
		end := time.Now().Add(nginxLingeringTime)
		buf := make([]byte, 4<<10)
		for {
			next := time.Now().Add(nginxLingeringTimeout)
			if next.After(end) {
				next = end
			}
			s.Conn.SetReadDeadline(next)
			if _, err := s.Conn.Read(buf); err != nil {
				return
			}
		}
	}()
	return nil
}

// Read hands on what the visitor sent, an HTTP/1.1 request head as nginx
// would read it (h1In).
func (s *settingsShaper) Read(p []byte) (int, error) {
	in := &s.in
	if in.off && len(in.out) == 0 && in.err == nil && len(in.line) == 0 {
		return s.Conn.Read(p)
	}
	for len(in.out) == 0 {
		if in.dead {
			// After a refused head nginx reads nothing and closes: what net/http
			// would still read of its body is not waited for.
			return 0, io.EOF
		}
		if err := in.err; err != nil {
			in.err = nil
			return 0, err
		}
		n, err := s.Conn.Read(p)
		in.take(p[:n])
		s.timeTrailers(in.part == h1InTrailer && !in.off && !in.dead)
		if in.dead || in.broke {
			s.refused.Store(true) // an answer that closes the connection, as nginx's
		}
		if err != nil {
			// A deadline (net/http ends its background read with one) is
			// not the end: the line held waits for the rest of it.
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				in.flush()
				s.timeTrailers(false)
			}
			in.err = err
		}
	}
	n := copy(p, in.out)
	if in.out = in.out[n:]; len(in.out) == 0 {
		in.out = nil
	}
	return n, nil
}

// timeTrailers ends the connection if the trailers it is in do not end in
// h1TrailerWait: take judges the time only when bytes come. The deadline is
// net/http's to set, so a timer of its own does it.
func (s *settingsShaper) timeTrailers(on bool) {
	switch {
	case on && s.trailers == nil:
		s.trailers = time.AfterFunc(time.Duration(h1TrailerWait.Load()), func() { s.Conn.Close() })
	case !on && s.trailers != nil:
		s.trailers.Stop()
		s.trailers = nil
	}
}

// h1Request notes an HTTP/1.1 request the handler is about to answer.
func (s *settingsShaper) h1Request(a h1Asked) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.h1 != nil {
		s.h1.request(a)
	} else if !s.done {
		s.h1q = append(s.h1q, a)
	}
}

// h1Seen reports whether the connection has had an HTTP/1.1 request.
func (s *settingsShaper) h1Seen() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.h1 != nil || len(s.h1q) > 0
}

func (s *settingsShaper) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.h1 != nil {
		return s.writeOut(s.h1.frames(p), len(p))
	}
	if s.done {
		return s.writeFrames(p)
	}
	s.buf = append(s.buf, p...)
	if s.buf[0] != 0 {
		// Not an HTTP/2 server preface, whose SETTINGS length is far below
		// 64 KiB so its first byte is 0: an HTTP/1.1 response ("HTTP/1.1 ..."),
		// since h2c.NewHandler serves HTTP/1.1 too when the proxy offers ALPN
		// http/1.1. Read as a frame header, those bytes give a multi-megabyte
		// length, and waiting for "the whole frame" would hold the response
		// forever. It goes out as nginx's HTTP/1.1 (h1shape.go); the two
		// never mix on a connection, since nothing here answers 101.
		s.done, s.hdr.raw = true, true
		s.h1 = &h1Shaper{asked: s.h1q}
		out := s.h1.frames(s.buf)
		s.buf, s.h1q = nil, nil
		return s.writeOut(out, len(p))
	}
	if len(s.buf) < 9 {
		return len(p), nil // not even a frame header yet
	}
	n := int(s.buf[0])<<16 | int(s.buf[1])<<8 | int(s.buf[2])
	if len(s.buf) < 9+n {
		return len(p), nil // the whole SETTINGS frame has not arrived
	}
	// The server's first frame is its SETTINGS (the HTTP/2 server preface).
	var out []byte
	if typ, flags := s.buf[3], s.buf[4]; typ == h2FrameSettings && flags&0x1 == 0 {
		out = reorderSettings(s.buf[9 : 9+n])
	} else {
		out = append(out, s.buf[:9+n]...) // not what we expected: leave it be
	}
	rest, err := s.hdr.frames(s.buf[9+n:]) // anything coalesced after it
	if err != nil {
		if err == errHeadTooLarge {
			s.goAway(append(out, rest...))
		}
		return 0, err
	}
	out = append(out, rest...)
	s.buf = nil
	s.done = true
	if _, err := s.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// writeFrames is Write once the SETTINGS frame has passed: the frames go out
// as they are but for the header blocks (see headerShaper).
func (s *settingsShaper) writeFrames(p []byte) (int, error) {
	out, err := s.hdr.frames(p)
	if err != nil {
		if err == errHeadTooLarge {
			s.goAway(out)
		}
		return 0, err
	}
	if len(out) > 0 {
		if _, err := s.Conn.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// goAway sends out, which ends in a GOAWAY; the caller's error has the server
// close the connection, which then lingers so that the GOAWAY arrives.
func (s *settingsShaper) goAway(out []byte) {
	s.refused.Store(true)
	s.Conn.Write(out)
}

// writeOut sends out, what n bytes of the server's became; called with s.mu
// held.
func (s *settingsShaper) writeOut(out []byte, n int) (int, error) {
	if len(out) > 0 {
		if _, err := s.Conn.Write(out); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// reorderSettings rebuilds a SETTINGS frame with only nginxSettings, in that
// order, each taking its value from payload (so the value stays the one the
// server enforces). Settings not in the list are dropped.
func reorderSettings(payload []byte) []byte {
	val := map[http2.SettingID]uint32{}
	for i := 0; i+6 <= len(payload); i += 6 {
		val[http2.SettingID(binary.BigEndian.Uint16(payload[i:]))] = binary.BigEndian.Uint32(payload[i+2:])
	}
	var body []byte
	for _, id := range nginxSettings {
		if v, ok := val[id]; ok {
			body = binary.BigEndian.AppendUint16(body, uint16(id))
			body = binary.BigEndian.AppendUint32(body, v)
		}
	}
	out := []byte{byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body)), h2FrameSettings, 0, 0, 0, 0, 0}
	return append(out, body...)
}

// headerShaper rewrites the header blocks of the server's frames the way nginx
// writes them (KV-06). Go's server sends a response's headers sorted by name
// with content-length and date last, and names them from a dynamic table it
// keeps filling; a visitor without a key gets those bytes for a page of the
// decoy and can tell them from any nginx's. nginx 1.26.3 serving the same
// files (measured on the frame bytes, 2026-12-19) sends
//
//	:status, server, date, content-type, content-length, last-modified,
//	location, vary, then etag, expires, cache-control, content-range,
//	accept-ranges
//
// each as a literal with incremental indexing over the static name (0x40|idx)
// for those up to vary and as a literal with a new name (0x00) for the rest,
// never an index into the dynamic table, values Huffman-coded when that is
// shorter, content-length as plain digits, and a status outside the static
// table as 0x48 with three digits. The shaper decodes each block Go wrote and
// writes it again that way; every other frame passes through untouched, and
// a write with no header block in it without a copy.
type headerShaper struct {
	raw   bool   // not HTTP/2 (an HTTP/1.1 response): pass everything
	skip  int    // bytes of the frame under way that pass as they are
	fr    []byte // a frame header, or a whole HEADERS/CONTINUATION, being gathered
	block []byte // the header block so far (HEADERS and its CONTINUATIONs)
	open  bool   // inside a header block that END_HEADERS has not closed
	head  [5]byte
	dec   *hpack.Decoder

	// keyed is set once the connection has carried a valid key. A proxy that
	// puts its visitors on one connection then has a stranger's flows there
	// as well, and a head too large is refused alone (AG-001).
	keyed atomic.Bool
}

const (
	h2FrameHeaders      = 0x1
	h2FrameContinuation = 0x9
	h2FramePushPromise  = 5
	h2FrameGoAway       = 0x7
	h2FlagEndStream     = 0x1
	h2FlagEndHeaders    = 0x4
	h2FlagPadded        = 0x8
	h2FlagPriority      = 0x20
	h2MaxHeaderFrame    = 16384
)

// errHeadTooLarge ends a connection after the GOAWAY for a request head past
// nginx's room (rewrite).
var errHeadTooLarge = errors.New("kilvaterd: a request head too large")

var errHeaderShape = errors.New("kilvaterd: a header frame the shaper cannot rewrite")

// frames takes the next bytes the server writes and returns what goes on the
// wire for them: p itself while no header block is in them, so the tunnel's
// DATA frames are not copied.
func (h *headerShaper) frames(p []byte) ([]byte, error) {
	if h.raw {
		return p, nil
	}
	var out []byte
	mark := 0 // p[mark:pos] is passing as it is and is not in out yet
	at := -1  // where in p the frame being gathered began; -1: in an earlier write
	for pos := 0; pos < len(p); {
		if h.skip > 0 {
			n := min(h.skip, len(p)-pos)
			pos, h.skip = pos+n, h.skip-n
			continue
		}
		if len(h.fr) == 0 {
			at = pos
		}
		need := 9
		if len(h.fr) >= 9 {
			need = 9 + (int(h.fr[0])<<16 | int(h.fr[1])<<8 | int(h.fr[2]))
		}
		n := min(need-len(h.fr), len(p)-pos)
		h.fr = append(h.fr, p[pos:pos+n]...)
		pos += n
		if len(h.fr) < 9 {
			break
		}
		size, typ, flags := int(h.fr[0])<<16|int(h.fr[1])<<8|int(h.fr[2]), h.fr[3], h.fr[4]
		if (typ == h2FrameContinuation) != h.open && (typ == h2FrameContinuation || h.open) {
			return nil, errHeaderShape
		}
		if typ == h2FramePushPromise {
			return nil, errHeaderShape // a block from the same encoder that this does not read
		}
		if typ != h2FrameHeaders && typ != h2FrameContinuation {
			if at < 0 { // its first bytes were held back from an earlier write
				out, mark = append(out, h.fr...), pos
			}
			h.skip, h.fr = size, h.fr[:0]
			continue
		}
		if len(h.fr) < 9+size {
			continue
		}
		if at >= 0 {
			out = append(out, p[mark:at]...)
		}
		mark = pos
		if typ == h2FrameHeaders {
			if flags&(h2FlagPadded|h2FlagPriority) != 0 {
				return nil, errHeaderShape // Go's server sends neither
			}
			copy(h.head[:], h.fr[4:9])
			h.open = true
		}
		h.block = append(h.block, h.fr[9:]...)
		h.fr = h.fr[:0]
		if flags&h2FlagEndHeaders == 0 {
			continue
		}
		var err error
		if out, err = h.rewrite(out); err != nil {
			return out, err // out is what goes before errHeadTooLarge
		}
		h.block, h.open = h.block[:0], false
	}
	end := len(p)
	if len(h.fr) > 0 { // the start of a frame, held back until the rest comes
		end = max(at, 0)
		if at < 0 {
			mark = 0
		}
	}
	if out == nil && mark == 0 && end == len(p) {
		return p, nil
	}
	return append(out, p[mark:end]...), nil
}

// nginxNamed are the headers nginx's HTTP/2 filter writes itself, in its
// order, with the static-table index it names each by; nginxListed are the
// ones the modules behind it add, in the order they do.
var (
	nginxNamed = []struct {
		name string
		idx  byte
	}{{"server", 54}, {"date", 33}, {"content-type", 31}, {"content-length", 28}, {"last-modified", 44}, {"location", 46}, {"vary", 59}}
	nginxListed = []string{"etag", "expires", "cache-control", "content-range", "accept-ranges"}
	nginxStatus = map[string]byte{"200": 8, "204": 9, "206": 10, "304": 11, "400": 12, "404": 13, "500": 14}
)

// rewrite appends the gathered header block to out as nginx would write it.
func (h *headerShaper) rewrite(out []byte) ([]byte, error) {
	if h.dec == nil {
		h.dec = hpack.NewDecoder(4096, nil)
		h.dec.SetAllowedMaxDynamicTableSize(1 << 20)
	}
	// A dynamic table size update at the head of the block answers the
	// client's SETTINGS_HEADER_TABLE_SIZE. Go says there what its table
	// holds; nginx, in the first block after that setting, says 0 in one
	// byte, whatever the client offered — and 0 is the truth here, since
	// nothing this writes refers to the table.
	b, lead := h.block, 0
	for lead < len(b) && b[lead]&0xe0 == 0x20 {
		i := lead + 1
		if b[lead]&0x1f == 0x1f {
			for i < len(b) && b[i]&0x80 != 0 {
				i++
			}
			i++
		}
		if i > len(b) {
			return nil, errHeaderShape
		}
		lead = i
	}
	fields, err := h.dec.DecodeFull(b)
	if err != nil {
		return nil, err
	}
	if len(fields) > 0 && fields[0].Name == ":status" && fields[0].Value == "431" && h.keyed.Load() {
		fields[0].Value = "400" // nginx's status for it in HTTP/1.1
	} else if len(fields) > 0 && fields[0].Name == ":status" && fields[0].Value == "431" {
		// A request head past the room, by the decoy's count or x/net's own.
		// nginx answers none of it: it ends the connection.
		out = append(out, 0, 0, 8, h2FrameGoAway, 0, 0, 0, 0, 0)
		out = append(out, h.head[1:5]...) // the last stream it has taken
		return binary.BigEndian.AppendUint32(out, uint32(http2.ErrCodeEnhanceYourCalm)), errHeadTooLarge
	}
	var enc []byte
	if lead > 0 {
		enc = append(enc, 0x20)
	}
	used := make([]bool, len(fields))
	take := func(name string, f func(hpack.HeaderField)) {
		for i, hf := range fields {
			if !used[i] && hf.Name == name {
				used[i] = true
				f(hf)
			}
		}
	}
	take(":status", func(hf hpack.HeaderField) {
		if idx, ok := nginxStatus[hf.Value]; ok {
			enc = append(enc, 0x80|idx)
		} else {
			enc = append(append(enc, 0x48, byte(len(hf.Value))), hf.Value...)
		}
	})
	for _, n := range nginxNamed {
		take(n.name, func(hf hpack.HeaderField) {
			enc = append(enc, 0x40|n.idx)
			if n.name == "content-length" {
				enc = append(appendHpackInt(enc, 0, 7, uint64(len(hf.Value))), hf.Value...)
			} else {
				enc = appendHpackString(enc, hf.Value)
			}
		})
	}
	other := func(hf hpack.HeaderField) {
		enc = appendHpackString(appendHpackString(append(enc, 0), hf.Name), hf.Value)
	}
	for _, n := range nginxListed {
		take(n, other)
	}
	for i, hf := range fields {
		if !used[i] {
			other(hf)
		}
	}
	// One HEADERS frame, and CONTINUATIONs if the block outgrew it.
	typ, flags := byte(h2FrameHeaders), h.head[0]&h2FlagEndStream
	for first := true; first || len(enc) > 0; first = false {
		n := min(len(enc), h2MaxHeaderFrame)
		fl := flags
		if n == len(enc) {
			fl |= h2FlagEndHeaders
		}
		out = append(out, byte(n>>16), byte(n>>8), byte(n), typ, fl)
		out = append(out, h.head[1:5]...)
		out = append(out, enc[:n]...)
		enc, typ, flags = enc[n:], h2FrameContinuation, 0
	}
	return out, nil
}

// appendHpackString is a string literal, Huffman-coded when that is shorter.
func appendHpackString(b []byte, s string) []byte {
	if n := hpack.HuffmanEncodeLength(s); n < uint64(len(s)) {
		return hpack.AppendHuffmanString(appendHpackInt(b, 0x80, 7, n), s)
	}
	return append(appendHpackInt(b, 0, 7, uint64(len(s))), s...)
}

// appendHpackInt is an HPACK integer with an n-bit prefix under the flag bits.
func appendHpackInt(b []byte, flag byte, n uint, v uint64) []byte {
	k := uint64(1)<<n - 1
	if v < k {
		return append(b, flag|byte(v))
	}
	b = append(b, flag|byte(k))
	for v -= k; v >= 128; v >>= 7 {
		b = append(b, byte(v&0x7f)|0x80)
	}
	return append(b, byte(v))
}
