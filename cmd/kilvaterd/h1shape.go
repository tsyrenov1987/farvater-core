package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"github.com/tsyrenov1987/farvater-core/kilvater"
	"golang.org/x/net/http/httpguts"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// The HTTP/1.1 side of the -h2c listener. The proxy in front ends TLS and
// hands on whatever the visitor's ALPN chose, so one that offers http/1.1
// alone is answered by Go's net/http under nginx's TLS, and Go's HTTP/1.1 is
// its own: header names in its canonical case ("Etag"), headers sorted by
// name, no "Connection: keep-alive", "405 Method Not Allowed" where nginx
// says "405 Not Allowed", a 101 to "Upgrade: h2c", which nginx does not
// speak, and for a request it cannot read (no Host, a broken request line) a
// text/plain "400 Bad Request: missing required Host header" written before
// any handler runs. All of it is readable without a key (KV-R2).
//
// h1Shaper rewrites the head of each HTTP/1.1 response into what a stock
// nginx sends, as measured on nginx 1.31.8 (19.12.2026):
//
//	HTTP/1.1 200 OK                     HTTP/1.1 400 Bad Request
//	Server, Date, Content-Type,         Server, Date, Content-Type: text/html,
//	Content-Length, Last-Modified,      Content-Length, Connection: close
//	Location, Connection,               + nginx's CRLF page
//	ETag, …, Content-Range | Accept-Ranges
//
// The bodies pass as they are; the shaper only follows their length to know
// where the next head begins.
type h1Shaper struct {
	head  []byte    // the head being gathered
	asked []h1Asked // requests given to the handler and not answered yet
	state int       // h1Head …
	left  int64     // h1Body: bytes of the body to come; h1Chunk: of the chunk and its CRLF
	line  []byte    // h1ChunkSize, h1Trailer: the line being gathered
}

// h1Asked is what of a request shapes its answer.
type h1Asked struct {
	head  bool // HEAD: the answer has no body
	close bool // nginx closes after it and says so: HTTP/1.0 with no keep-alive
}

const (
	h1Head      = iota // gathering a response head
	h1Body             // a body of a known length
	h1ChunkSize        // a chunked body: the size line
	h1Chunk            // … the chunk and the CRLF after it
	h1Trailer          // … the trailer lines after the last chunk
	h1Raw              // a body that ends with the connection: all passes
	h1Drop             // after an error page of ours: Go's own body is dropped
)

// h1HeadMax is past any head the server writes; one that long is not ours to
// rewrite.
const h1HeadMax = 64 << 10

// request notes a request the handler is about to answer. Go answers the
// requests of an HTTP/1.1 connection one at a time, in order, so the heads
// written match these one to one; a head with no request behind it is an
// error net/http answered on its own.
func (h *h1Shaper) request(a h1Asked) { h.asked = append(h.asked, a) }

// frames takes the next bytes the server writes and returns what goes on the
// wire for them.
func (h *h1Shaper) frames(p []byte) []byte {
	var out []byte
	for len(p) > 0 {
		switch h.state {
		case h1Raw:
			return append(out, p...)
		case h1Drop:
			return out
		case h1Head:
			h.head = append(h.head, p...)
			p = nil
			i := bytes.Index(h.head, []byte("\r\n\r\n"))
			if i < 0 {
				if len(h.head) > h1HeadMax {
					out, h.head, h.state = append(out, h.head...), nil, h1Raw
				}
				break
			}
			head, rest := h.head[:i+2], h.head[i+4:]
			h.head = nil
			out = h.rewrite(out, head)
			p = rest
		case h1Body:
			n := int(min(h.left, int64(len(p))))
			out, p = append(out, p[:n]...), p[n:]
			if h.left -= int64(n); h.left == 0 {
				h.state = h1Head
			}
		case h1Chunk:
			n := int(min(h.left, int64(len(p))))
			out, p = append(out, p[:n]...), p[n:]
			if h.left -= int64(n); h.left == 0 {
				h.state = h1ChunkSize
			}
		case h1ChunkSize, h1Trailer:
			i := bytes.IndexByte(p, '\n')
			if i < 0 {
				h.line = append(h.line, p...)
				out, p = append(out, p...), nil
				break
			}
			line := strings.TrimRight(string(append(h.line, p[:i]...)), "\r")
			h.line = h.line[:0]
			out, p = append(out, p[:i+1]...), p[i+1:]
			if h.state == h1Trailer {
				if line == "" {
					h.state = h1Head
				}
				break
			}
			if j := strings.IndexByte(line, ';'); j >= 0 {
				line = line[:j]
			}
			n, err := strconv.ParseInt(strings.TrimSpace(line), 16, 63)
			switch {
			case err != nil:
				h.state = h1Raw // not a chunk size: no longer ours to follow
			case n == 0:
				h.state = h1Trailer
			default:
				h.state, h.left = h1Chunk, n+2
			}
		}
	}
	return out
}

// h1In follows the HTTP/1.1 requests a visitor sends, for the headers
// net/http and nginx read apart before any handler runs. An Expect
// that is not "100-continue" is a 417 to Go and nothing to nginx, which
// serves the request (nginx 1.26.3 on ams1, 20.12.2026 UTC). Such a line is handed on
// under a name Go does not know. A second Expect line is a 400 to nginx
// whatever the two say: it is handed on broken, which is a 400 to Go. So are
// a second Content-Length or Transfer-Encoding, a Content-Length beside
// "chunked" and a Transfer-Encoding below HTTP/1.1: nginx refuses them with
// 400, where net/http serves the request or answers 501. An encoding that
// is not "chunked" is a 501 to both, with a Content-Length or without. A
// folded header line is a 400 to nginx too, and is handed on broken.
//
// The lines of a request head are held until whole and then handed on; a
// body passes by its Content-Length or by its chunks. A head has nginx's
// room and no more (room): a request line that does not fit is a 414 there
// and a header line a 400 with a page of its own, the connection closed.
// Such a head is ended where it stands with a header naming the refusal
// (h1RefuseHeader), which serveH2CAs answers, and nothing after it is read.
// Empty lines before a request line are nothing to nginx and are not handed
// on, Go taking them for a request; nor are the trailers of a chunked body,
// which nginx reads past whatever their length. A chunk size that is none
// ends the following: the rest of the connection passes as it is, as HTTP/2
// does from its preface on.
type h1In struct {
	off      bool      // all passes
	dead     bool      // a head was refused: nothing more is read
	broke    bool      // a line was handed on broken, or held for a refusal of Go's own
	long     bool      // a line too long is passing to its end
	drop     bool      // … and is not handed on
	hosted   bool      // the head being read has had a Host line
	split    bool      // … and a split piece's header (kilvater.SplitHeader)
	over     bool      // … and more than nginx's room, which only a key excuses (h1OverHeader)
	size     int       // bytes of the head's lines after its request line
	used     int       // bytes of the head in nginx's buffer in use
	large    int       // nginx's large header buffers taken for the head
	part     int       // h1InHead, or where in a chunked body
	begun    bool      // the first line that is not empty has been seen
	blank    bool      // … and empty lines came before it
	mid      bool      // inside a head: its request line has been seen
	v11      bool      // … and said HTTP/1.1
	expect   bool      // the head being read has had an Expect line
	coded    bool      // … and a Transfer-Encoding
	chunked  bool      // … that said chunked
	sized    bool      // … and a Content-Length
	length   int64     // … and this Content-Length
	left     int64     // bytes of a body still to pass
	trailed  int       // bytes of trailers so far
	trailEnd time.Time // when they must have ended
	line     []byte    // the head line being gathered
	late     []byte    // lines of the head nginx judges only at its end, held to it
	out      []byte    // read and not yet handed on
	err      error     // what the connection said after out
}

// What the line being gathered is part of.
const (
	h1InHead    = iota // a request head
	h1InSize           // a chunk's size line, or the CRLF after a chunk
	h1InTrailer        // the trailers after the last chunk
)

// nginx reads a request head into a buffer of client_header_buffer_size and,
// that full, into large_client_header_buffers: four of 8k by default, as on
// the nodes. A line lies whole in one buffer.
const (
	h1LineMax   = 8 << 10
	h1HeadFirst = 1 << 10
	h1HeadLarge = 4
	// A split piece's head is let past that room only so far: the client's
	// largest piece is 54 KB of base64 in its headers (splitGetPiece), and
	// the CDNs in front add a few lines of their own. Past this it is no
	// tunnel's and is refused at once, as nginx would have long before.
	h1SplitHead = 80 << 10
	// Trailers are dropped as nginx drops them, but not for ever: no client
	// sends any, and a visitor without a key would hold the connection.
	h1TrailerMax = 32 << 10
)

// h1TrailerWait is how long a request's trailers may take in all.
var h1TrailerWait atomic.Int64

func init() { h1TrailerWait.Store(int64(2 * time.Minute)) }

// h1RefuseHeader names, in a head h1In has ended, the refusal nginx would
// answer it with. No visitor knows the name.
var h1RefuseHeader = func() string {
	var b [12]byte
	rand.Read(b[:])
	return "Kv-" + hex.EncodeToString(b[:])
}()

// h1OverHeader marks a split piece's head that took more than nginx's room.
// The tunnel reads it, up to h1SplitHead; the decoy, which a head without a
// valid key reaches, answers it nginx's 400 for a header too large, so that
// the name of the split header opens no larger room to a visitor without a
// key (audit OA-04, 20.12.2026; what is left: docs/AUDIT.md, Known limits).
// No visitor knows the name.
var h1OverHeader = func() string {
	var b [12]byte
	rand.Read(b[:])
	return "Kv-" + hex.EncodeToString(b[:])
}()

// nginxRequestLine reports whether a request line is one nginx reads on,
// as far as it goes (whole, without its CRLF, or the start of one): a
// method of capital letters, '_' and '-', one space, a target that is a
// path or an absolute URI with no space or control byte in it, and after
// it only what can begin "HTTP/". Its version nginx reads further, and so
// does Go.
func nginxRequestLine(line []byte, whole bool) bool {
	method, rest, spaced := bytes.Cut(line, []byte(" "))
	if len(method) == 0 && (spaced || whole || len(line) > 0) {
		return false
	}
	for _, c := range method {
		if !(c >= 'A' && c <= 'Z' || c == '_' || c == '-') {
			return false
		}
	}
	if !spaced {
		return !whole
	}
	target, version, versioned := bytes.Cut(rest, []byte(" "))
	if len(target) > 0 && !(target[0] == '/' || target[0]|0x20 >= 'a' && target[0]|0x20 <= 'z') {
		return false
	}
	if len(target) == 0 && (versioned || whole) {
		return false
	}
	for _, c := range target {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	if !versioned || whole {
		return true // the version is Go's to read as well
	}
	const v = "HTTP/"
	if n := min(len(version), len(v)); string(version[:n]) != v[:n] {
		return false
	}
	return len(version) < 16
}

// room takes nginx's buffer space for a head line of n bytes and reports
// whether there was any: a line that does not fit in what is left of the
// buffer in use goes to the next large one.
func (h *h1In) room(n int) bool {
	size := h1HeadFirst
	if h.large > 0 {
		size = h1LineMax
	}
	if h.used+n <= size {
		h.used += n
		return true
	}
	h.large++
	h.used = n
	return h.large <= h1HeadLarge && n <= h1LineMax
}

// refuse ends the head being read as one nginx refuses for its size.
func (h *h1In) refuse() {
	code := "400"
	h.late = nil                                                                  // a head too large is refused before these are judged
	if !h.mid && !nginxRequestLine(h.line[:min(len(h.line), h1LineMax)], false) { // what nginx's buffer holds of it
		// nginx refuses a request line as it reads it, before it fills
		// its buffer: the plain 400, which a broken line is to Go too.
		h.out = append(h.out, "( / HTTP/1.1\r\n\r\n"...)
		h.line, h.dead = nil, true
		return
	}
	if !h.mid {
		code = "414"
		method := "GET"
		if bytes.HasPrefix(h.line, []byte("HEAD ")) {
			method = "HEAD"
		}
		h.out = append(h.out, method+" / HTTP/1.1\r\n"...)
	}
	if !h.hosted {
		h.out = append(h.out, "Host: _\r\n"...)
	}
	h.out = append(h.out, h1RefuseHeader+": "+code+"\r\n\r\n"...)
	h.line, h.dead = nil, true
}

// take follows the bytes p read off the connection and adds to out what is
// handed on for them.
func (h *h1In) take(p []byte) {
	for len(p) > 0 {
		if h.dead {
			return
		}
		if h.off {
			h.out = append(h.out, p...)
			return
		}
		if h.part == h1InTrailer && (h.trailed > h1TrailerMax || time.Now().After(h.trailEnd)) {
			h.line, h.dead = nil, true
			return
		}
		if h.left > 0 {
			n := int(min(h.left, int64(len(p))))
			h.out, p = append(h.out, p[:n]...), p[n:]
			h.left -= int64(n)
			continue
		}
		i := bytes.IndexByte(p, '\n')
		if h.part == h1InTrailer {
			if h.trailed += len(p); i >= 0 {
				h.trailed -= len(p) - i - 1
			}
		}
		if h.long {
			if i < 0 {
				i = len(p) - 1
			} else {
				h.long = false
			}
			if !h.drop {
				h.out = append(h.out, p[:i+1]...)
			}
			p = p[i+1:]
			continue
		}
		head := h.part == h1InHead
		if i < 0 {
			h.line = append(h.line, p...)
			switch {
			case head && len(h.line) >= h1LineMax: // and its end not here yet
				h.refuse()
			case head && h.mid && !h.split && h.large >= h1HeadLarge && h.used+len(h.line) >= h1LineMax:
				// The last large buffer is full and the line not ended:
				// nginx refuses the head without waiting for the rest. A
				// split piece's head goes on past it (h1OverHeader).
				h.refuse()
			case head && h.split && h.size+len(h.line) > h1SplitHead:
				h.refuse()
			case len(h.line) > h1LineMax:
				h.pass()
			}
			return
		}
		h.line = append(h.line, p[:i+1]...)
		p = p[i+1:]
		if head && h.mid {
			h.size += len(h.line)
		}
		switch {
		case head && !h.mid && len(bytes.TrimRight(h.line, "\r\n")) == 0:
			// Empty lines before a request line fill the first buffer, which
			// nginx empties once they fill it to its end (ams1, 19.12.2026:
			// 900 bytes of them take its room, 1100 do not).
			if h.large == 0 {
				h.used = (h.used + len(h.line)) % h1HeadFirst
			}
		case head && h.mid && len(h.line) <= h1LineMax && (h.split || len(h.line) >= len(kilvater.SplitHeader) && bytes.EqualFold(h.line[:len(kilvater.SplitHeader)], []byte(kilvater.SplitHeader))):
			// A split piece's headers, up to 54 KB of them through the
			// CDN's HTTP/1.1, come as they are: nginx's room is no limit
			// for them, nor for the rest of their head: what it would have
			// refused is marked for the decoy (h1OverHeader). A line past
			// nginx's longest is none of theirs (the client cuts them at
			// 4096 characters, splitHeaderChars) and is refused below, as a
			// line that long is wherever it is read.
			h.split = true
			if h.size > h1SplitHead { // past any piece the client sends: no tunnel's
				h.refuse()
				return
			}
			if !h.room(len(h.line)) {
				h.over = true
			}
		case head && !h.room(len(h.line)):
			h.refuse()
			return
		}
		if len(h.line) > h1LineMax {
			h.pass()
			h.long = false // it ends here
			continue
		}
		if h.headLine(h.line) {
			h.out = append(h.out, h.line...)
		}
		h.line = h.line[:0]
		if head && h.mid && !h.split && h.large >= h1HeadLarge && h.used >= h1LineMax {
			h.refuse() // the head goes on and there is no byte of room left for it
			return
		}
	}
}

// flush hands on what is held and ends the following.
func (h *h1In) flush() {
	h.out, h.line, h.off = append(h.out, h.line...), nil, true
}

// pass lets by a line too long to hold that is no head's: a trailer is not
// handed on, and a chunk size that long is one not known.
func (h *h1In) pass() {
	if h.long, h.drop = true, h.part == h1InTrailer; h.drop {
		h.line = h.line[:0]
		return
	}
	h.out, h.line, h.off = append(h.out, h.line...), h.line[:0], true
}

// headLine follows one line of a request head, changing it in place where
// Go would not read it as nginx does, and reports whether it is handed on.
func (h *h1In) headLine(line []byte) (keep bool) {
	keep = true
	if !h.begun && len(line) > 0 && line[0] != '\r' && line[0] != '\n' {
		h.begun = true
		if bytes.HasPrefix(line, []byte("PRI * HTTP/2")) {
			if !h.blank {
				h.off = true
				return
			}
			// After empty lines it is no preface, and to nginx a bad
			// request; Go would take it for one.
			line[0], h.broke = '(', true
			return
		}
	}
	l := bytes.TrimRight(line, "\r\n")
	switch h.part {
	case h1InSize:
		if len(l) == 0 { // the CRLF after a chunk
			return
		}
		if i := bytes.IndexAny(l, "; \t"); i >= 0 {
			l = l[:i]
		}
		switch n, err := strconv.ParseInt(string(l), 16, 62); {
		case err != nil:
			h.off = true
		case n == 0:
			h.part, h.trailed, h.trailEnd = h1InTrailer, 0, time.Now().Add(time.Duration(h1TrailerWait.Load()))
		default:
			h.left = n
		}
		return
	case h1InTrailer:
		if len(l) == 0 {
			h.part = h1InHead
			return
		}
		return false
	}
	if !h.mid && len(l) == 0 {
		h.blank = !h.begun
		return false
	}
	if len(l) == 0 { // the head ends
		if h.over { // refused for its size before what is held is judged
			if h.late = nil; !h.hosted {
				h.out = append(h.out, "Host: _\r\n"...)
			}
			h.out = append(h.out, h1OverHeader+": 400\r\n"...)
		}
		h.out, h.late = append(h.out, h.late...), nil
		if h.chunked {
			h.part, h.length = h1InSize, 0
		}
		h.left, h.length, h.expect, h.coded, h.chunked, h.sized, h.mid = h.length, 0, false, false, false, false, false
		h.hosted, h.split, h.over, h.size, h.used, h.large = false, false, false, 0, 0, 0
		return
	}
	if !h.mid {
		if !nginxRequestLine(l, true) {
			// A request line nginx does not read (a method in small
			// letters, a target that is no path, a control byte) is its
			// plain 400, where Go serves any token and "*".
			line[0], h.broke = '(', true
		}
		n := len(l) // HTTP/1.1 and the minors after it
		h.mid, h.v11 = true, n > 9 && string(l[n-9:n-1]) == " HTTP/1." && l[n-1] >= '1' && l[n-1] <= '9'
		return
	}
	if h.over {
		// nginx has refused this head for its size already: it judges
		// nothing after that, so no line of the rest may have Go answer in
		// the decoy's place (the head goes on only for the key in it). A
		// line Go would refuse, or one that names the body or the host, is
		// not handed on; the host is put in at the end if it was not there.
		colon := bytes.IndexByte(l, ':')
		if colon <= 0 || !httpguts.ValidHeaderFieldName(string(l[:colon])) || !httpguts.ValidHeaderFieldValue(string(l[colon+1:])) {
			return false
		}
		// A length or a coding is not handed on either: a head without a key
		// would have Go wait for its body before the decoy's close, where
		// nginx closes at once. A tunnel's pieces in headers have no body.
		for _, n := range [...]string{"Host", "Content-Length", "Transfer-Encoding", "Expect", "Trailer"} {
			if bytes.EqualFold(l[:colon], []byte(n)) {
				return false
			}
		}
		return
	}
	if l[0] == ' ' || l[0] == '\t' {
		// A folded line: 400 to nginx, where net/http joins it to the
		// line before. No header name begins so, which is a 400 to Go.
		line[0], h.broke = '(', true
		return
	}
	colon := bytes.IndexByte(l, ':')
	if colon < 0 {
		return
	}
	switch name, value := l[:colon], bytes.TrimSpace(l[colon+1:]); {
	case bytes.EqualFold(name, []byte("Expect")):
		if h.expect {
			line[colon], h.broke = ' ', true // no header line: 400
		} else if !bytes.EqualFold(value, []byte("100-continue")) {
			line[0] = 'X'
		}
		h.expect = true
	case bytes.EqualFold(name, []byte("Content-Length")):
		if h.sized { // a second one: nginx's 400 on the line
			line[colon], h.broke = ' ', true
			return
		}
		h.sized = true
		n, err := strconv.ParseInt(string(value), 10, 63)
		if h.chunked || err != nil || len(value) == 0 || value[0] == '+' || value[0] == '-' {
			line[colon], h.broke = ' ', true // beside "chunked", or no length: 400 to nginx at the end
			return h.hold(line)
		}
		h.length = n
	case bytes.EqualFold(name, []byte("Host")):
		h.hosted = true
	case bytes.EqualFold(name, []byte("Transfer-Encoding")):
		chunked := bytes.EqualFold(value, []byte("chunked"))
		if h.coded { // a second one: nginx's 400 on the line
			line[colon], h.broke = ' ', true
			return
		}
		h.coded = true
		if !h.v11 || chunked && h.sized {
			line[colon], h.broke = ' ', true // 400 to nginx at the end
			return h.hold(line)
		}
		if h.chunked = chunked; !chunked {
			return h.hold(line) // 501 to both, at the end
		}
	}
	return
}

// hold keeps a line of the head nginx judges only at its end, which a
// head too large for its buffers is refused before.
func (h *h1In) hold(line []byte) (keep bool) {
	h.late, h.broke = append(h.late, line...), true
	return false
}

// nginx's reason phrases where they are not Go's.
var nginxReason = map[int]string{
	302: "Moved Temporarily",
	405: "Not Allowed",
	413: "Request Entity Too Large",
	414: "Request-URI Too Large",
}

// nginxH1Named are the headers nginx's HTTP/1.1 filter writes itself, in its
// order; nginxH1Listed are the ones the modules behind it add, in the order
// they do. Names are in nginx's case.
var (
	nginxH1Named  = []string{"Server", "Date", "Content-Type", "Content-Length", "Last-Modified", "Location", "Transfer-Encoding", "Connection", "Keep-Alive", "Vary"}
	nginxH1Listed = []string{"ETag", "Expires", "Cache-Control", "Content-Range", "Accept-Ranges"}
)

// rewrite appends to out the response head (its lines, without the empty one
// that ends it) as nginx writes it and sets the state for the body after it.
func (h *h1Shaper) rewrite(out, head []byte) []byte {
	lines := strings.Split(strings.TrimSuffix(string(head), "\r\n"), "\r\n")
	status := strings.SplitN(lines[0], " ", 3)
	code := 0
	if len(status) >= 2 {
		code, _ = strconv.Atoi(status[1])
	}
	if !strings.HasPrefix(lines[0], "HTTP/1.") || code < 100 {
		h.state = h1Raw // not a response head: leave the connection be
		return append(append(out, head...), "\r\n"...)
	}
	if code < 200 {
		// 100 Continue: nginx writes the same bare line, and the answer to
		// the request is still to come.
		return append(append(out, head...), "\r\n"...)
	}
	if len(h.asked) == 0 {
		// No handler ran: net/http refused the request itself and closes the
		// connection after its text. nginx's page goes out in its place.
		h.state = h1Drop
		return appendNginxRefusal(out, code, time.Now())
	}
	asked := h.asked[0]
	h.asked = h.asked[1:]

	type field struct{ name, value string }
	fields := make([]field, 0, len(lines))
	var length int64 = -1
	chunked, hasConn := false, false
	for _, l := range lines[1:] {
		name, value, _ := strings.Cut(l, ":")
		value = strings.TrimSpace(value)
		switch strings.ToLower(name) {
		case "etag":
			name = "ETag" // Go's canonical form is "Etag"
		case "content-length":
			length, _ = strconv.ParseInt(value, 10, 64)
		case "transfer-encoding":
			chunked = strings.EqualFold(value, "chunked")
		case "connection":
			hasConn = true
		}
		fields = append(fields, field{name, value})
	}
	if !hasConn {
		// nginx says which on each answer; Go says nothing of a connection
		// it keeps, nor of one it closes after an HTTP/1.0 request.
		conn := "keep-alive"
		if asked.close {
			conn = "close"
		}
		fields = append(fields, field{"Connection", conn})
	}
	reason := http.StatusText(code)
	if r, ok := nginxReason[code]; ok {
		reason = r
	}
	// nginx answers HTTP/1.1 whatever version asked.
	out = append(out, "HTTP/1.1 "+strconv.Itoa(code)+" "+reason+"\r\n"...)
	used := make([]bool, len(fields))
	take := func(name string) {
		for i, f := range fields {
			if !used[i] && f.name == name {
				used[i] = true
				out = append(out, f.name+": "+f.value+"\r\n"...)
			}
		}
	}
	for _, n := range nginxH1Named {
		take(n)
	}
	for _, n := range nginxH1Listed {
		take(n)
	}
	for i, f := range fields {
		if !used[i] {
			out = append(out, f.name+": "+f.value+"\r\n"...)
		}
	}
	out = append(out, "\r\n"...)

	switch {
	case asked.head || code == http.StatusNoContent || code == http.StatusNotModified:
		h.state = h1Head
	case chunked:
		h.state = h1ChunkSize
	case length > 0:
		h.state, h.left = h1Body, length
	case length == 0:
		h.state = h1Head
	default:
		h.state = h1Raw // the body ends with the connection
	}
	return out
}

// appendNginxRefusal appends nginx's answer to a request it could not take:
// the status line, its five headers and its page, the connection closed.
// Headers too large are a 400 there, with a page of their own.
func appendNginxRefusal(out []byte, code int, now time.Time) []byte {
	code, body := nginxRefusalPage(code)
	heading := strconv.Itoa(code) + " " + http.StatusText(code)
	if r, ok := nginxReason[code]; ok {
		heading = strconv.Itoa(code) + " " + r
	}
	out = append(out, "HTTP/1.1 "+heading+"\r\nServer: nginx\r\nDate: "+now.UTC().Format(http.TimeFormat)+
		"\r\nContent-Type: text/html\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\nConnection: close\r\n\r\n"...)
	return append(out, body...)
}

// nginxRefusalPage is the status nginx answers with where net/http refuses
// with code, and its page.
func nginxRefusalPage(code int) (int, string) {
	title, heading, note := "", "", ""
	switch code {
	case http.StatusRequestHeaderFieldsTooLarge:
		code, title, heading = 400, "400 Request Header Or Cookie Too Large", "400 Bad Request"
		note = "<center>Request Header Or Cookie Too Large</center>\r\n"
	case http.StatusNotImplemented, http.StatusHTTPVersionNotSupported, http.StatusRequestURITooLong, http.StatusRequestEntityTooLarge:
		reason := http.StatusText(code)
		if r, ok := nginxReason[code]; ok {
			reason = r
		}
		title = strconv.Itoa(code) + " " + reason
		heading = title
	default:
		code, title, heading = 400, "400 Bad Request", "400 Bad Request"
	}
	body := "<html>\r\n<head><title>" + title + "</title></head>\r\n<body>\r\n<center><h1>" + heading + "</h1></center>\r\n" +
		note + "<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n" // nginx400Body when it is the plain 400
	return code, body
}

type shaperKey struct{}

// serveH2CAs sets httpSrv up to serve h on the -h2c listener
// (shapeServerSettings): HTTP/2 with prior knowledge as nginx's, and
// HTTP/1.1 with each answer announced to the connection's shaper, so that it
// can tell the handler's answers from net/http's own refusals.
func serveH2CAs(httpSrv *http.Server, h http.Handler, h2s *http2.Server) {
	if srv, ok := h.(*kilvater.Server); ok {
		srv.KeySeen = func(r *http.Request) {
			if s, _ := r.Context().Value(shaperKey{}).(*settingsShaper); s != nil {
				s.hdr.keyed.Store(true)
			}
		}
	}
	inner := h2c.NewHandler(h, h2s)
	httpSrv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, shaperKey{}, c)
	}
	// "OPTIONS *" comes to the handler below and not to net/http's own
	// answer, which is 200 and closes nothing.
	httpSrv.DisableGeneralOptionsHandler = true
	// x/net's room for an HTTP/2 head too (its default is 1 MB): past any
	// tunnel request's, whose largest is a split piece's.
	httpSrv.MaxHeaderBytes = h1SplitHead
	httpSrv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := r.Context().Value(shaperKey{}).(*settingsShaper)
		switch {
		case r.ProtoMajor == 1:
			// nginx has no h2c upgrade: it answers such a request in
			// HTTP/1.1, where x/net's handler would answer 101.
			r.Header.Del("Upgrade")
			r.Header.Del("Http2-Settings")
			a := h1Asked{head: r.Method == http.MethodHead,
				close: !r.ProtoAtLeast(1, 1)} // kept, Go says "keep-alive" itself
			if code := r.Header.Get(h1RefuseHeader); code != "" { // h1In: the head had no room
				a.close = true
				s.h1Request(a)
				status := http.StatusRequestHeaderFieldsTooLarge
				if code == "414" {
					status = http.StatusRequestURITooLong
				}
				status, body := nginxRefusalPage(status)
				w.Header().Set("Server", "nginx")
				w.Header().Set("Connection", "close")
				writeNginxError(w, status, body, a.head)
				return
			}
			if r.RequestURI == "*" { // nginx: 400, and the connection closed
				a.close = true
				s.h1Request(a)
				nginxRefuse(w, a.head)
				return
			}
			s.h1Request(a)
		case s.h1Seen():
			// An HTTP/2 preface on a connection that has spoken HTTP/1.1 is
			// one more request to nginx, and a bad one. Handed on, it would
			// start HTTP/2 under the HTTP/1.1 shaper.
			s.h1Request(h1Asked{close: true})
			nginxRefuse(w, false)
			return
		}
		inner.ServeHTTP(w, r)
	})
}

// nginxRefuse answers 400 with nginx's page from the handler, for what
// net/http lets through and nginx does not; the connection closes after it.
func nginxRefuse(w http.ResponseWriter, head bool) {
	w.Header().Set("Server", "nginx")
	w.Header().Set("Connection", "close")
	writeNginxError(w, http.StatusBadRequest, nginx400Body, head)
}
