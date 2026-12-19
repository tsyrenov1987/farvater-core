package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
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
	out = append(out, "HTTP/1.1 "+heading+"\r\nServer: nginx\r\nDate: "+now.UTC().Format(http.TimeFormat)+
		"\r\nContent-Type: text/html\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\nConnection: close\r\n\r\n"...)
	return append(out, body...)
}

type shaperKey struct{}

// serveH2CAs sets httpSrv up to serve h on the -h2c listener
// (shapeServerSettings): HTTP/2 with prior knowledge as nginx's, and
// HTTP/1.1 with each answer announced to the connection's shaper, so that it
// can tell the handler's answers from net/http's own refusals.
func serveH2CAs(httpSrv *http.Server, h http.Handler, h2s *http2.Server) {
	inner := h2c.NewHandler(h, h2s)
	httpSrv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, shaperKey{}, c)
	}
	// "OPTIONS *" comes to the handler below and not to net/http's own
	// answer, which is 200 and closes nothing.
	httpSrv.DisableGeneralOptionsHandler = true
	httpSrv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := r.Context().Value(shaperKey{}).(*settingsShaper)
		switch {
		case r.ProtoMajor == 1:
			// nginx has no h2c upgrade: it answers such a request in
			// HTTP/1.1, where x/net's handler would answer 101.
			r.Header.Del("Upgrade")
			r.Header.Del("Http2-Settings")
			a := h1Asked{head: r.Method == http.MethodHead,
				close: !r.ProtoAtLeast(1, 1) && !strings.EqualFold(r.Header.Get("Connection"), "keep-alive")}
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
