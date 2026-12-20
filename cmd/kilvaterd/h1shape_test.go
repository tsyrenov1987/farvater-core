package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// h1Site serves the -h2c listener with the shipped decoy over a directory
// holding a page and an asset.
func h1Site(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>a real site</html>\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "a.css"), []byte("body{margin:0}\n"), 0o644)
	os.Mkdir(filepath.Join(dir, "docs"), 0o755)
	os.WriteFile(filepath.Join(dir, "docs", "index.html"), []byte("docs\n"), 0o644)
	key, _ := h2cTestKey(t)
	return serveH2C(t, &kilvater.Server{
		Verifier: kilvater.NewVerifier([]kilvater.Key{key}),
		Decoy:    newNginxDecoy(&nginxFiles{root: http.Dir(dir), scheme: "https"}),
	})
}

// h1Answer is one HTTP/1.1 response as it came off the wire: the status
// line, the header names in order and in the case sent, and the body.
type h1Answer struct {
	status string
	names  []string
	value  map[string]string
	body   string
}

// h1Read reads one response off a raw connection; noBody for the answer to a
// HEAD.
func h1Read(t *testing.T, br *bufio.Reader, noBody bool) h1Answer {
	t.Helper()
	a := h1Answer{value: map[string]string{}}
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("status line: %v (got %q)", err, line)
	}
	if !strings.HasSuffix(line, "\r\n") {
		t.Fatalf("status line %q does not end in CRLF", line)
	}
	a.status = strings.TrimSuffix(line, "\r\n")
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("headers of %q: %v", a.status, err)
		}
		if line == "\r\n" {
			break
		}
		name, value, ok := strings.Cut(strings.TrimSuffix(line, "\r\n"), ": ")
		if !ok {
			t.Fatalf("header line %q", line)
		}
		a.names = append(a.names, name)
		a.value[name] = value
	}
	if n, _ := strconv.Atoi(a.value["Content-Length"]); n > 0 && !noBody {
		b := make([]byte, n)
		if _, err := io.ReadFull(br, b); err != nil {
			t.Fatalf("body of %q: %v", a.status, err)
		}
		a.body = string(b)
	}
	return a
}

func h1Dial(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return c, bufio.NewReader(c)
}

// KV-R2: over HTTP/1.1 the -h2c listener answers as a stock nginx does: its
// header names, in its order, "Connection: keep-alive", its reason phrases,
// and no 101 to an h2c upgrade. Checked against nginx 1.31.8, 19.12.2026.
func TestH2CHTTP1AnswersLikeNginx(t *testing.T) {
	c, br := h1Dial(t, h1Site(t))
	for _, tc := range []struct {
		name, req string
		head      bool
		status    string
		names     string
		body      string
	}{
		{"a file", "GET /a.css HTTP/1.1\r\nHost: site.test\r\n\r\n", false, "HTTP/1.1 200 OK",
			"Server Date Content-Type Content-Length Last-Modified Connection ETag Cache-Control Accept-Ranges", "body{margin:0}\n"},
		{"HEAD", "HEAD /a.css HTTP/1.1\r\nHost: site.test\r\n\r\n", true, "HTTP/1.1 200 OK",
			"Server Date Content-Type Content-Length Last-Modified Connection ETag Cache-Control Accept-Ranges", ""},
		{"a range", "GET /a.css HTTP/1.1\r\nHost: site.test\r\nRange: bytes=0-3\r\n\r\n", false, "HTTP/1.1 206 Partial Content",
			"Server Date Content-Type Content-Length Last-Modified Connection ETag Cache-Control Content-Range", "body"},
		{"a directory", "GET /docs HTTP/1.1\r\nHost: site.test\r\n\r\n", false, "HTTP/1.1 301 Moved Permanently",
			"Server Date Content-Type Content-Length Location Connection", ""},
		{"a miss", "GET /nope HTTP/1.1\r\nHost: site.test\r\n\r\n", false, "HTTP/1.1 404 Not Found",
			"Server Date Content-Type Content-Length Connection", nginx404Body},
		{"POST", "POST / HTTP/1.1\r\nHost: site.test\r\nContent-Length: 0\r\n\r\n", false, "HTTP/1.1 405 Not Allowed",
			"Server Date Content-Type Content-Length Connection", nginx405Body},
		{"an h2c upgrade", "GET /a.css HTTP/1.1\r\nHost: site.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n\r\n", false, "HTTP/1.1 200 OK",
			"Server Date Content-Type Content-Length Last-Modified Connection ETag Cache-Control Accept-Ranges", "body{margin:0}\n"},
	} {
		// All on one connection: each head is found after the body before it.
		if _, err := io.WriteString(c, tc.req); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		a := h1Read(t, br, tc.head)
		if a.status != tc.status {
			t.Errorf("%s: status line %q, want %q", tc.name, a.status, tc.status)
		}
		if got := strings.Join(a.names, " "); got != tc.names {
			t.Errorf("%s: headers\n got %s\nwant %s", tc.name, got, tc.names)
		}
		if a.value["Server"] != "nginx" || a.value["Connection"] != "keep-alive" {
			t.Errorf("%s: Server %q, Connection %q", tc.name, a.value["Server"], a.value["Connection"])
		}
		if tc.name != "a directory" && a.body != tc.body {
			t.Errorf("%s: body %q, want %q", tc.name, a.body, tc.body)
		}
	}
}

// KV-R2: a request net/http refuses before any handler runs (no Host, a
// request line that is none, a version it does not speak) gets nginx's page
// and nginx's five headers, and the connection is closed after it, with
// nothing of Go's text on the wire.
func TestH2CHTTP1RefusalsLikeNginx(t *testing.T) {
	addr := h1Site(t)
	page := func(title string) string {
		return "<html>\r\n<head><title>" + title + "</title></head>\r\n<body>\r\n<center><h1>" + title +
			"</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
	}
	for _, tc := range []struct{ name, req, status string }{
		{"no Host", "GET / HTTP/1.1\r\n\r\n", "400 Bad Request"},
		{"no Host after a good request", "GET /a.css HTTP/1.1\r\nHost: site.test\r\n\r\nGET / HTTP/1.1\r\n\r\n", "400 Bad Request"},
		{"not a request", "garbage\r\n\r\n", "400 Bad Request"},
		{"a broken header", "GET / HTTP/1.1\r\nHost: site.test\r\nno colon here\r\n\r\n", "400 Bad Request"},
		{"a version of no one's", "GET / HTTP/9.9\r\nHost: site.test\r\n\r\n", "505 HTTP Version Not Supported"},
		{"OPTIONS *", "OPTIONS * HTTP/1.1\r\nHost: site.test\r\n\r\n", "400 Bad Request"},
		{"an HTTP/2 preface after a good request", "GET /a.css HTTP/1.1\r\nHost: site.test\r\n\r\nPRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "400 Bad Request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, br := h1Dial(t, addr)
			io.WriteString(c, tc.req)
			if strings.Contains(tc.name, "after") {
				if a := h1Read(t, br, false); a.status != "HTTP/1.1 200 OK" {
					t.Fatalf("the good request: %q", a.status)
				}
			}
			a := h1Read(t, br, false)
			if a.status != "HTTP/1.1 "+tc.status {
				t.Errorf("status line %q, want %q", a.status, "HTTP/1.1 "+tc.status)
			}
			if got := strings.Join(a.names, " "); got != "Server Date Content-Type Content-Length Connection" {
				t.Errorf("headers %s", got)
			}
			if a.value["Server"] != "nginx" || a.value["Content-Type"] != "text/html" || a.value["Connection"] != "close" {
				t.Errorf("Server %q, Content-Type %q, Connection %q", a.value["Server"], a.value["Content-Type"], a.value["Connection"])
			}
			if _, err := http.ParseTime(a.value["Date"]); err != nil {
				t.Errorf("Date %q: %v", a.value["Date"], err)
			}
			if a.body != page(tc.status) {
				t.Errorf("body %q\nwant %q", a.body, page(tc.status))
			}
			// The page is all there is: then the connection ends.
			if rest, err := io.ReadAll(br); err != nil || len(rest) != 0 {
				t.Errorf("after the page: %q, %v; want the connection closed", rest, err)
			}
		})
	}
}

// KV-R2: to HTTP/1.0 nginx answers in HTTP/1.1 and says the connection is
// closed, unless the request asked to keep it.
func TestH2CHTTP10LikeNginx(t *testing.T) {
	addr := h1Site(t)
	for req, conn := range map[string]string{
		"GET /a.css HTTP/1.0\r\n\r\n":                           "close",
		"GET /a.css HTTP/1.0\r\nConnection: keep-alive\r\n\r\n": "keep-alive",
	} {
		c, br := h1Dial(t, addr)
		io.WriteString(c, req)
		a := h1Read(t, br, false)
		if a.status != "HTTP/1.1 200 OK" || a.value["Connection"] != conn || a.body != "body{margin:0}\n" {
			t.Errorf("%q: %q, Connection %q, body %q; want HTTP/1.1 200 OK and %q", req, a.status, a.value["Connection"], a.body, conn)
		}
		if conn == "close" {
			if rest, err := io.ReadAll(br); err != nil || len(rest) != 0 {
				t.Errorf("%q: after the answer %q, %v; want the connection closed", req, rest, err)
			}
		}
	}
}

// KV-R2: the shaper follows bodies of each kind to the next head, however
// the server's writes are cut.
func TestH1ShaperFollowsBodies(t *testing.T) {
	stream := "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nDate: D\r\nEtag: \"e\"\r\nServer: nginx\r\n\r\nhello" +
		"HTTP/1.1 200 OK\r\nDate: D\r\nServer: nginx\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nHTTP/\r\n3;x=y\r\n1.1\r\n0\r\nT: v\r\n\r\n" +
		"HTTP/1.1 100 Continue\r\n\r\n" +
		"HTTP/1.1 304 Not Modified\r\nDate: D\r\nEtag: \"e\"\r\nServer: nginx\r\n\r\n" +
		"HTTP/1.0 200 OK\r\nContent-Length: 9\r\nDate: D\r\nServer: nginx\r\n\r\n" + // to a HEAD: no body
		"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 2\r\nDate: D\r\nServer: nginx\r\n\r\nno"
	want := "HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: D\r\nContent-Length: 5\r\nConnection: keep-alive\r\nETag: \"e\"\r\n\r\nhello" +
		"HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: D\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nHTTP/\r\n3;x=y\r\n1.1\r\n0\r\nT: v\r\n\r\n" +
		"HTTP/1.1 100 Continue\r\n\r\n" +
		"HTTP/1.1 304 Not Modified\r\nServer: nginx\r\nDate: D\r\nConnection: keep-alive\r\nETag: \"e\"\r\n\r\n" +
		"HTTP/1.1 200 OK\r\nServer: nginx\r\nDate: D\r\nContent-Length: 9\r\nConnection: keep-alive\r\n\r\n" +
		"HTTP/1.1 405 Not Allowed\r\nServer: nginx\r\nDate: D\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno"
	asked := []h1Asked{{}, {}, {}, {head: true}, {}}
	for _, cut := range []int{1, 2, 3, 7, 64, len(stream)} {
		h := &h1Shaper{asked: append([]h1Asked(nil), asked...)}
		var got []byte
		for p := []byte(stream); len(p) > 0; {
			n := min(cut, len(p))
			got = append(got, h.frames(p[:n])...)
			p = p[n:]
		}
		if string(got) != want {
			t.Fatalf("writes of %d bytes:\n got %q\nwant %q", cut, got, want)
		}
		if h.state != h1Head || len(h.asked) != 0 {
			t.Fatalf("writes of %d bytes: state %d, %d requests unanswered", cut, h.state, len(h.asked))
		}
	}
}

// The pages nginx writes for what it refuses before a handler, as read off
// nginx 1.31.8 on a raw socket (19.12.2026; server_tokens and charset aside):
// a header past the buffers is a 400 with a page of its own.
func TestNginxRefusalPages(t *testing.T) {
	now := time.Date(2026, 12, 19, 23, 33, 58, 0, time.UTC)
	page := func(title, heading, note string) string {
		return "<html>\r\n<head><title>" + title + "</title></head>\r\n<body>\r\n<center><h1>" + heading + "</h1></center>\r\n" +
			note + "<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
	}
	for _, c := range []struct {
		code         int
		status, body string
	}{
		{431, "400 Bad Request", page("400 Request Header Or Cookie Too Large", "400 Bad Request", "<center>Request Header Or Cookie Too Large</center>\r\n")},
		{414, "414 Request-URI Too Large", page("414 Request-URI Too Large", "414 Request-URI Too Large", "")},
		{501, "501 Not Implemented", page("501 Not Implemented", "501 Not Implemented", "")},
		{413, "413 Request Entity Too Large", page("413 Request Entity Too Large", "413 Request Entity Too Large", "")},
		{400, "400 Bad Request", nginx400Body},
		{417, "400 Bad Request", nginx400Body},
	} {
		want := "HTTP/1.1 " + c.status + "\r\nServer: nginx\r\nDate: Sat, 19 Dec 2026 23:33:58 GMT\r\nContent-Type: text/html\r\nContent-Length: " +
			strconv.Itoa(len(c.body)) + "\r\nConnection: close\r\n\r\n" + c.body
		if got := string(appendNginxRefusal(nil, c.code, now)); got != want {
			t.Errorf("%d:\n got %q\nwant %q", c.code, got, want)
		}
	}
}

// An Expect that is not "100-continue" is nothing to nginx, which serves the
// request and keeps the connection; net/http answers 417 before any handler
// runs. Two Expect lines are a 400 to nginx. Checked against nginx 1.26.3,
// 20.12.2026.
func TestH2CHTTP1ExpectLikeNginx(t *testing.T) {
	c, br := h1Dial(t, h1Site(t))
	const names = "Server Date Content-Type Content-Length Last-Modified Connection ETag Cache-Control Accept-Ranges"
	for _, tc := range []struct{ name, req, status, conn, body string }{
		{"an unknown expectation", "GET /a.css HTTP/1.1\r\nHost: site.test\r\nExpect: foo\r\n\r\n", "HTTP/1.1 200 OK", "keep-alive", "body{margin:0}\n"},
		{"one beside 100-continue", "GET /a.css HTTP/1.1\r\nHost: site.test\r\nexpect:foo, 100-continue\r\n\r\n", "HTTP/1.1 200 OK", "keep-alive", "body{margin:0}\n"},
		{"100-continue with no body", "GET /a.css HTTP/1.1\r\nHost: site.test\r\nExpect: 100-Continue\r\n\r\n", "HTTP/1.1 200 OK", "keep-alive", "body{margin:0}\n"},
		{"an unknown one with a body", "POST / HTTP/1.1\r\nHost: site.test\r\nExpect: foo\r\nContent-Length: 13\r\n\r\nExpect: foo\r\n", "HTTP/1.1 405 Not Allowed", "keep-alive", nginx405Body},
		{"a chunked body", "POST / HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", "HTTP/1.1 405 Not Allowed", "keep-alive", nginx405Body},
		{"an unknown one after it", "GET /a.css HTTP/1.1\r\nHost: site.test\r\nExpect: foo\r\n\r\n", "HTTP/1.1 200 OK", "keep-alive", "body{margin:0}\n"},
		{"two of them", "GET /a.css HTTP/1.1\r\nHost: site.test\r\nExpect: 100-continue\r\nExpect: foo\r\n\r\n", "HTTP/1.1 400 Bad Request", "close", nginx400Body},
	} {
		if _, err := io.WriteString(c, tc.req); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		a := h1Read(t, br, false)
		if a.status != tc.status || a.value["Connection"] != tc.conn || a.body != tc.body {
			t.Errorf("%s: %q, Connection %q, body %q; want %q, %q, %q", tc.name, a.status, a.value["Connection"], a.body, tc.status, tc.conn, tc.body)
		}
		if got := strings.Join(a.names, " "); tc.conn == "keep-alive" && strings.HasSuffix(tc.status, "200 OK") && got != names {
			t.Errorf("%s: headers\n got %s\nwant %s", tc.name, got, names)
		}
	}
}

// The lengths net/http reads past and nginx refuses with 400, closing
// (nginx 1.26.3 on ams1, 20.12.2026 UTC): each on a connection of its own.
func TestH2CHTTP1LengthsLikeNginx(t *testing.T) {
	addr := h1Site(t)
	nginx501Body := strings.ReplaceAll(nginx400Body, "400 Bad Request", "501 Not Implemented")
	for _, tc := range []struct{ name, req, status, conn, body string }{
		{"Transfer-Encoding in HTTP/1.0", "POST / HTTP/1.0\r\nHost: site.test\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "HTTP/1.1 400 Bad Request", "close", nginx400Body},
		{"Content-Length, then Transfer-Encoding", "POST / HTTP/1.1\r\nHost: site.test\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "HTTP/1.1 400 Bad Request", "close", nginx400Body},
		{"Transfer-Encoding, then Content-Length", "POST / HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: chunked\r\ncontent-length: 0\r\n\r\n0\r\n\r\n", "HTTP/1.1 400 Bad Request", "close", nginx400Body},
		{"Content-Length twice", "GET /a.css HTTP/1.1\r\nHost: site.test\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 400 Bad Request", "close", nginx400Body},
		{"Transfer-Encoding twice", "POST / HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "HTTP/1.1 400 Bad Request", "close", nginx400Body},
		{"Transfer-Encoding twice, neither chunked", "POST / HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: gzip\r\n\r\n", "HTTP/1.1 400 Bad Request", "close", nginx400Body},
		{"Content-Length, then an encoding not chunked", "POST / HTTP/1.1\r\nHost: site.test\r\nContent-Length: 0\r\nTransfer-Encoding: gzip\r\n\r\n", "HTTP/1.1 501 Not Implemented", "close", nginx501Body},
		{"an encoding not chunked, then Content-Length", "POST / HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: identity\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 501 Not Implemented", "close", nginx501Body},
		{"chunked in HTTP/1.2", "POST / HTTP/1.2\r\nHost: site.test\r\nTransfer-Encoding: Chunked\r\n\r\n0\r\n\r\n", "HTTP/1.1 405 Not Allowed", "keep-alive", nginx405Body},
		{"a folded Transfer-Encoding", "POST / HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding:\r\n chunked\r\n\r\n0\r\n\r\n", "HTTP/1.1 400 Bad Request", "close", nginx400Body},
		{"a folded header with a colon", "GET / HTTP/1.1\r\nHost: site.test\r\nX-A: a\r\n\tb: c\r\n\r\n", "HTTP/1.1 400 Bad Request", "close", nginx400Body},
		{"one Content-Length", "GET /a.css HTTP/1.1\r\nHost: site.test\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 200 OK", "keep-alive", "body{margin:0}\n"},
	} {
		c, br := h1Dial(t, addr)
		if _, err := io.WriteString(c, tc.req); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		a := h1Read(t, br, false)
		if a.status != tc.status || a.value["Connection"] != tc.conn || a.body != tc.body {
			t.Errorf("%s: %q, Connection %q, body %q; want %q, %q, %q", tc.name, a.status, a.value["Connection"], a.body, tc.status, tc.conn, tc.body)
		}
		c.Close()
	}
}

// h1In hands on every byte it is given, changed only in the Expect lines of
// a request head, however the bytes are cut into reads.
func TestH1InFollowsRequests(t *testing.T) {
	long := strings.Repeat("a", h1LineMax)
	req := "POST /a HTTP/1.1\r\nHost: x\r\nExpect: foo\r\nContent-Length: 15\r\n\r\nExpect: bar\r\n\r\n" +
		"GET /b HTTP/1.1\r\nExpect: 100-continue\r\n\r\n" +
		"GET /c HTTP/1.1\r\nEXPECT:  nope \r\nExpect: 100-continue\r\n\r\n" +
		"POST /d HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nd;x=1\r\nExpect: foo\r\n\r\n1\r\n\n\r\n0\r\nExpect: tr\r\n\r\n" +
		"GET /e HTTP/1.1\r\nX-Long: " + long + "\r\nExpect: foo\r\n\r\n" + // after a chunked body and a line too long to hold
		"POST /o HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n" + // nginx's 400: handed on broken
		"GET /p HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"POST /q HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n" +
		"POST /f HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" +
		"GET /g HTTP/1.1\r\nExpect: foo\r\n\r\n" // after a chunk size that is none: not followed
	want := "POST /a HTTP/1.1\r\nHost: x\r\nXxpect: foo\r\nContent-Length: 15\r\n\r\nExpect: bar\r\n\r\n" +
		"GET /b HTTP/1.1\r\nExpect: 100-continue\r\n\r\n" +
		"GET /c HTTP/1.1\r\nXXPECT:  nope \r\nExpect  100-continue\r\n\r\n" +
		"POST /d HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nd;x=1\r\nExpect: foo\r\n\r\n1\r\n\n\r\n0\r\nExpect: tr\r\n\r\n" +
		"GET /e HTTP/1.1\r\nX-Long: " + long + "\r\nXxpect: foo\r\n\r\n" +
		"POST /o HTTP/1.0\r\nTransfer-Encoding  chunked\r\n\r\n" +
		"GET /p HTTP/1.1\r\nContent-Length: 0\r\nContent-Length  0\r\nTransfer-Encoding  chunked\r\n\r\n" +
		"POST /q HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length  0\r\n\r\n0\r\n\r\n" +
		"POST /f HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" +
		"GET /g HTTP/1.1\r\nExpect: foo\r\n\r\n"
	for _, cut := range []int{1, 2, 7, 64, len(req)} {
		var h h1In
		for p := []byte(req); len(p) > 0; {
			n := min(cut, len(p))
			h.take(p[:n])
			p = p[n:]
		}
		h.flush()
		if got := string(h.out); got != want {
			t.Errorf("cut %d:\n got %q\nwant %q", cut, got, want)
		}
	}
	// HTTP/2 passes from its preface on, and so does a length that is none.
	for _, in := range []string{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\nExpect: foo\r\n", "POST / HTTP/1.1\r\nContent-Length: x\r\n\r\nGET / HTTP/1.1\r\nExpect: foo\r\n\r\n"} {
		var h h1In
		h.take([]byte(in))
		h.flush()
		if string(h.out) != in {
			t.Errorf("changed what is not an HTTP/1.1 head of ours: %.40q…", in)
		}
	}
	// What the connection reads comes out whole when it ends inside a line.
	a, b := net.Pipe()
	go func() { a.Write([]byte("GET / HTTP/1.1\r\nExpe")); a.Close() }()
	got, _ := io.ReadAll(&settingsShaper{Conn: b})
	if string(got) != "GET / HTTP/1.1\r\nExpe" {
		t.Errorf("read to the end: %q", got)
	}
}
