package main

import (
	"bufio"
	"fmt"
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

// A request head has the room nginx gives it (nginx 1.26.3 on ams1,
// 20.12.2026 UTC): a line of 8192 bytes is served and one of 8193 is a 414
// as the request line and a 400 with its own page as a header; so is a head
// past four large buffers. Empty lines before a request and trailers of any
// length are read past.
// splitHeads are the headers a split GET carries a piece of n bytes in, as
// the client cuts it (kilvater.SplitHeader, 4096 characters a header).
func splitHeads(n int) string {
	b := strings.Repeat("A", (n*4+2)/3)
	var out strings.Builder
	for i := 0; len(b) > 0; i++ {
		c := b[:min(len(b), 4096)]
		b = b[len(c):]
		fmt.Fprintf(&out, "%s%d: %s\r\n", kilvater.SplitHeader, i, c)
	}
	return out.String()
}

func TestH2CHTTP1HeadRoomLikeNginx(t *testing.T) {
	addr := h1Site(t)
	line := func(n int) string { return "X: " + strings.Repeat("a", n-len("X: \r\n")) + "\r\n" }
	uri := func(n int) string {
		return "GET /a.css?" + strings.Repeat("a", n-len("GET /a.css? HTTP/1.1\r\n")) + " HTTP/1.1\r\n"
	}
	const get = "GET /a.css HTTP/1.1\r\nHost: site.test\r\n"
	// A request line and a Host line of 100 bytes each.
	first := "GET /" + strings.Repeat("a", 100-len("GET / HTTP/1.1\r\n")) + " HTTP/1.1\r\n" + "Host: site.test" + strings.Repeat("x", 100-len("Host: site.test\r\n")) + "\r\n"
	big := strings.ReplaceAll(nginx400Body, "<title>400 Bad Request</title>", "<title>400 Request Header Or Cookie Too Large</title>")
	big = strings.ReplaceAll(big, "</h1></center>\r\n", "</h1></center>\r\n<center>Request Header Or Cookie Too Large</center>\r\n")
	long := strings.ReplaceAll(nginx400Body, "400 Bad Request", "414 Request-URI Too Large")
	ok := []string{"HTTP/1.1 200 OK", "keep-alive", "body{margin:0}\n"}
	for _, tc := range []struct {
		name, req string
		want      [][]string // status, Connection, body of each answer
	}{
		{"a header line of 8192", get + line(8192) + "\r\n", [][]string{ok}},
		{"a header line of 8193", get + line(8193) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"a request line of 8192", uri(8192) + "Host: site.test\r\n\r\n", [][]string{ok}},
		{"a request line of 8193", uri(8193) + "Host: site.test\r\n\r\n", [][]string{{"HTTP/1.1 414 Request-URI Too Large", "close", long}}},
		{"four lines of 8192", get + strings.Repeat(line(8192), 4) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"the fourth buffer full to the byte", get + strings.Repeat(line(8192), 3) + line(8184) + "Y: 1\r\n\r\n", [][]string{ok}},
		{"… and two bytes past it", get + strings.Repeat(line(8192), 3) + line(8186) + "Y: 1\r\n\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"a small request, then one too large", get + "\r\n" + get + strings.Repeat(line(8192), 4) + "\r\n", [][]string{ok, {"HTTP/1.1 400 Bad Request", "close", big}}},
		{"empty lines before the request", "\r\n\n" + get + "\r\n", [][]string{ok}},
		{"a trailer past 8k, then a request", "POST /a.css HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + line(9000) + "\r\n" + get + "\r\n", [][]string{{"HTTP/1.1 405 Not Allowed", "keep-alive", nginx405Body}, ok}},
		{"a folded Content-Length", "POST /a.css HTTP/1.1\r\nHost: site.test\r\nContent-Length:\r\n 0\r\n\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", nginx400Body}}},
		// nginx 1.26.3 on ams1, 19.12.2026: each of these is answered and closed.
		{"a header too large in a head with a body", "POST /a.css HTTP/1.1\r\nHost: site.test\r\nContent-Length: 10\r\n" + line(8200) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"… a chunked one", "POST /a.css HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: chunked\r\n" + line(8200) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"an HTTP/2 preface after an empty line", "\r\nPRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", nginx400Body}}},
		{"a method in small letters", "get /a.css HTTP/1.1\r\nHost: site.test\r\n\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", nginx400Body}}},
		{"… on a line past 8k", "get /" + strings.Repeat("a", 9000), [][]string{{"HTTP/1.1 400 Bad Request", "close", nginx400Body}}},
		{"control bytes past 8k", strings.Repeat("\x01", 9000), [][]string{{"HTTP/1.1 400 Bad Request", "close", nginx400Body}}},
		{"a request line past 8k, its end not come", "GET /" + strings.Repeat("a", 9000), [][]string{{"HTTP/1.1 414 Request-URI Too Large", "close", long}}},
		{"… one past 8k with a space in its target", "GET /a b" + strings.Repeat("a", 9000), [][]string{{"HTTP/1.1 400 Bad Request", "close", nginx400Body}}},
		{"… with a target that is no path", "GET *" + strings.Repeat("a", 9000), [][]string{{"HTTP/1.1 400 Bad Request", "close", nginx400Body}}},
		{"… with a NUL in its target", "GET /a\x00" + strings.Repeat("a", 9000), [][]string{{"HTTP/1.1 400 Bad Request", "close", nginx400Body}}},
		{"OPTIONS * with a header too large", "OPTIONS * HTTP/1.1\r\nHost: site.test\r\n" + line(8200) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", nginx400Body}}},
		// OA-04: without a valid key the split header opens no larger room:
		// the decoy answers as nginx would (TestH1SplitRoomOnlyForTheTunnel).
		{"a split piece of 40 KB in its headers, no key", get + "Cookie: _sid=1\r\n" + splitHeads(40<<10) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"… one within nginx's room", get + "Cookie: _sid=1\r\n" + splitHeads(2<<10) + "\r\n", [][]string{ok}},
		// What follows the room nginx has is not judged: it refused the head already (review 20.12).
		{"… no Host", "GET /a.css HTTP/1.1\r\n" + splitHeads(40<<10) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"… a folded line after it", get + splitHeads(40<<10) + " folded\r\n\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"… a coding Go does not know after it", get + splitHeads(40<<10) + "Transfer-Encoding: gzip\r\n\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"… two lengths after it", get + splitHeads(40<<10) + "Content-Length: 1\r\nContent-Length: 2\r\n\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"… no colon after it", get + splitHeads(40<<10) + "no colon\r\n\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"… a chunked head with a Trailer after it", "POST /a.css HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: chunked\r\n" + splitHeads(40<<10) + "Trailer: Content-Length\r\n\r\n0\r\n\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"… a held line before it", "POST /a.css HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: gzip\r\n" + splitHeads(40<<10) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"… past any piece the client sends", get + splitHeads(100<<10) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"… and refused before its end", get + splitHeads(100<<10), [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"… a line of the split header past 8k", get + "X-Sd-0: " + strings.Repeat("A", 10000) + "\r\n\r\n" + get + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"… as any line that long", get + "X-Aa-0: " + strings.Repeat("A", 10000) + "\r\n\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"… and a visitor's head as large", get + strings.Repeat(line(4107), 14) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"600 empty lines take no large buffer", strings.Repeat("\r\n", 600) + get + strings.Repeat(line(8190), 4) + "\r\n", [][]string{ok}},
		{"900 bytes of empty lines fill the first buffer", strings.Repeat("\r\n", 450) + first + strings.Repeat(line(8192), 3) + line(8000) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"1100 bytes of them empty it", strings.Repeat("\r\n", 550) + first + strings.Repeat(line(8192), 3) + line(8000) + "\r\n", [][]string{{"HTTP/1.1 404 Not Found", "keep-alive", nginx404Body}}},
		{"… and none", first + strings.Repeat(line(8192), 3) + line(8000) + "\r\n", [][]string{{"HTTP/1.1 404 Not Found", "keep-alive", nginx404Body}}},
		{"the last buffer full, the line not ended", get + strings.Repeat(line(8192), 4), [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		// What nginx judges at the end of a head loses to a header too large;
		// a second line or a folded one it refuses where it stands.
		{"no length, then a header too large", "POST /a.css HTTP/1.1\r\nHost: site.test\r\nContent-Length: x\r\n" + line(8200) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"a length beside chunked, then …", "POST /a.css HTTP/1.1\r\nHost: site.test\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n" + line(8200) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"an encoding not chunked, then …", "POST /a.css HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: gzip\r\n" + line(8200) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"chunked below HTTP/1.1, then …", "POST /a.css HTTP/1.0\r\nHost: site.test\r\nTransfer-Encoding: chunked\r\n" + line(8200) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", big}}},
		{"a second length, then …", "POST /a.css HTTP/1.1\r\nHost: site.test\r\nContent-Length: 0\r\nContent-Length: 0\r\n" + line(8200) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", nginx400Body}}},
		{"a second encoding, then …", "POST /a.css HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n" + line(8200) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", nginx400Body}}},
		{"a folded line, then …", "POST /a.css HTTP/1.1\r\nHost: site.test\r\nX-A: 1\r\n 2\r\n" + line(8200) + "\r\n", [][]string{{"HTTP/1.1 400 Bad Request", "close", nginx400Body}}},
	} {
		c, br := h1Dial(t, addr)
		go io.WriteString(c, tc.req) // the answer may come before it is all written
		for i, w := range tc.want {
			a := h1Read(t, br, false)
			if a.status != w[0] || a.value["Connection"] != w[1] || a.body != w[2] {
				t.Errorf("%s, answer %d: %q, Connection %q, body %q; want %q, %q, %q", tc.name, i, a.status, a.value["Connection"], a.body, w[0], w[1], w[2])
			}
		}
		if tc.want[len(tc.want)-1][1] == "close" {
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := br.ReadByte(); err != io.EOF {
				t.Errorf("%s: after the answer the connection is not closed: %v", tc.name, err)
			}
		}
		c.Close()
	}
}

// h1In hands on what it is given, changed only in the lines of a request
// head Go and nginx read apart, however the bytes are cut into reads.
func TestH1InFollowsRequests(t *testing.T) {
	long := strings.Repeat("a", h1LineMax-len("X-Long: \r\n")) // the longest line nginx holds
	req := "POST /a HTTP/1.1\r\nHost: x\r\nExpect: foo\r\nContent-Length: 15\r\n\r\nExpect: bar\r\n\r\n" +
		"\r\n\nGET /b HTTP/1.1\r\nExpect: 100-continue\r\n\r\n" + // empty lines before a request: not handed on
		"GET /c HTTP/1.1\r\nEXPECT:  nope \r\nExpect: 100-continue\r\n\r\n" +
		"POST /d HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nd;x=1\r\nExpect: foo\r\n\r\n1\r\n\n\r\n0\r\nExpect: tr\r\nX-T: " + long + long + "\r\n\r\n" + // trailers, one too long to hold: not handed on
		"GET /e HTTP/1.1\r\nX-Long: " + long + "\r\nExpect: foo\r\n\r\n" + // after a chunked body
		"GET /r HTTP/1.1\r\nContent-Length: x\r\n\r\nGET /s HTTP/1.1\r\nContent-Length:\r\n 0\r\n\r\n" + // no length
		"POST /o HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n" + // nginx's 400: handed on broken
		"GET /p HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"POST /q HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n" +
		"POST /f HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" +
		"GET /g HTTP/1.1\r\nExpect: foo\r\n\r\n" // after a chunk size that is none: not followed
	want := "POST /a HTTP/1.1\r\nHost: x\r\nXxpect: foo\r\nContent-Length: 15\r\n\r\nExpect: bar\r\n\r\n" +
		"GET /b HTTP/1.1\r\nExpect: 100-continue\r\n\r\n" +
		"GET /c HTTP/1.1\r\nXXPECT:  nope \r\nExpect  100-continue\r\n\r\n" +
		"POST /d HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nd;x=1\r\nExpect: foo\r\n\r\n1\r\n\n\r\n0\r\n\r\n" +
		"GET /e HTTP/1.1\r\nX-Long: " + long + "\r\nXxpect: foo\r\n\r\n" +
		"GET /r HTTP/1.1\r\nContent-Length  x\r\n\r\nGET /s HTTP/1.1\r\n(0\r\nContent-Length \r\n\r\n" + // judged at the end of the head: held to it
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
	// A head with no room at nginx is ended where it stands, named for the
	// refusal, and nothing after it is read.
	line := func(n int) string { return "X: " + strings.Repeat("a", n-len("X: \r\n")) + "\r\n" }
	named := func(code string) string { return h1RefuseHeader + ": " + code + "\r\n\r\n" }
	for _, tc := range []struct{ name, in, want string }{
		{"a header line past 8k", "GET / HTTP/1.1\r\nHost: x\r\n" + line(h1LineMax+1) + "\r\nGET /next HTTP/1.1\r\n\r\n", "GET / HTTP/1.1\r\nHost: x\r\n" + named("400")},
		{"… and no Host before it", "GET / HTTP/1.1\r\n" + line(h1LineMax+1) + "Host: x\r\n\r\n", "GET / HTTP/1.1\r\nHost: _\r\n" + named("400")},
		{"a request line past 8k", "\r\nHEAD /" + strings.Repeat("a", h1LineMax) + " HTTP/1.1\r\nHost: x\r\n\r\n", "HEAD / HTTP/1.1\r\nHost: _\r\n" + named("414")},
		{"no buffer left for the empty line", "GET / HTTP/1.1\r\nHost: x\r\n" + strings.Repeat(line(h1LineMax), 4) + "\r\n", "GET / HTTP/1.1\r\nHost: x\r\n" + strings.Repeat(line(h1LineMax), 4) + named("400")},
		{"the fourth buffer two bytes short", "GET / HTTP/1.1\r\nHost: x\r\n" + strings.Repeat(line(h1LineMax), 3) + line(h1LineMax-6) + "Y: 1\r\n\r\n", "GET / HTTP/1.1\r\nHost: x\r\n" + strings.Repeat(line(h1LineMax), 3) + line(h1LineMax-6) + "Y: 1\r\n" + named("400")},
		{"the fourth buffer full to the byte", "GET / HTTP/1.1\r\nHost: x\r\n" + strings.Repeat(line(h1LineMax), 3) + line(h1LineMax-8) + "Y: 1\r\n\r\nGET /next HTTP/1.1\r\n\r\n", "GET / HTTP/1.1\r\nHost: x\r\n" + strings.Repeat(line(h1LineMax), 3) + line(h1LineMax-8) + "Y: 1\r\n\r\nGET /next HTTP/1.1\r\n\r\n"},
		{"each request has its own room", strings.Repeat("GET / HTTP/1.1\r\nHost: x\r\n"+strings.Repeat(line(7000), 4)+"\r\n", 2), strings.Repeat("GET / HTTP/1.1\r\nHost: x\r\n"+strings.Repeat(line(7000), 4)+"\r\n", 2)},
	} {
		for _, cut := range []int{1, 1000, len(tc.in)} {
			var h h1In
			for p := []byte(tc.in); len(p) > 0; {
				n := min(cut, len(p))
				h.take(p[:n])
				p = p[n:]
			}
			h.flush()
			if got := string(h.out); got != tc.want {
				t.Errorf("%s, cut %d: got %d bytes ending %.60q, want %d ending %.60q", tc.name, cut, len(got), got[max(0, len(got)-60):], len(tc.want), tc.want[max(0, len(tc.want)-60):])
			}
		}
	}
	// HTTP/2 passes from its preface on.
	for _, in := range []string{"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\nExpect: foo\r\n"} {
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

// OA-04: a split piece's head past nginx's room reaches the tunnel whole and
// marked; the decoy refuses the mark (TestH2CHTTP1HeadRoomLikeNginx).
func TestH1SplitRoomOnlyForTheTunnel(t *testing.T) {
	ln, err := listenPlain("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln = shapeServerSettings(ln)
	got := make(chan int, 4)
	httpSrv := &http.Server{}
	serveH2CAs(httpSrv, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { // the tunnel, the key valid
		n := 0
		for i := 0; r.Header.Get(kilvater.SplitHeader+strconv.Itoa(i)) != ""; i++ {
			n += len(r.Header.Get(kilvater.SplitHeader + strconv.Itoa(i)))
		}
		if r.Header.Get(h1OverHeader) == "" {
			n = -n
		}
		got <- n
		w.Write([]byte("ok"))
	}), nginxH2Server(120*time.Second))
	go httpSrv.Serve(ln)
	t.Cleanup(func() { httpSrv.Close() })
	const get = "GET /a.css HTTP/1.1\r\nHost: site.test\r\nCookie: _sid=1\r\n"
	for _, tc := range []struct {
		size int
		over bool
	}{{40 << 10, true}, {2 << 10, false}, {40 << 10, true}} {
		c, br := h1Dial(t, ln.Addr().String())
		io.WriteString(c, get+splitHeads(tc.size)+"\r\n")
		if a := h1Read(t, br, false); a.status != "HTTP/1.1 200 OK" || a.body != "ok" {
			t.Fatalf("%d bytes: %q %q", tc.size, a.status, a.body)
		}
		n, want := <-got, len(strings.Repeat("A", (tc.size*4+2)/3))
		if !tc.over {
			want = -want
		}
		if n != want {
			t.Errorf("%d bytes: the tunnel read %d of the piece (negative: unmarked), want %d", tc.size, n, want)
		}
		c.Close()
	}
	// However the head is cut into writes, a cut in the tail of a line past
	// four large buffers included, it reaches the tunnel (review 20.12).
	big := get + splitHeads(40<<10) + "\r\n"
	for _, cut := range []int{1000, 4096, 4101, 4105, 97, len(big)} {
		c, br := h1Dial(t, ln.Addr().String())
		go func() {
			for p := big; len(p) > 0; {
				n := min(cut, len(p))
				io.WriteString(c, p[:n])
				p = p[n:]
				time.Sleep(time.Millisecond)
			}
		}()
		if a := h1Read(t, br, false); a.status != "HTTP/1.1 200 OK" {
			t.Fatalf("cut %d: %q", cut, a.status)
		}
		if n := <-got; n <= 0 {
			t.Errorf("cut %d: the tunnel read %d, want the piece marked", cut, n)
		}
		c.Close()
	}
	// A CDN's lines past the room (its Host, a length of nothing) leave the
	// piece whole and the connection usable (review 20.12).
	c0, br0 := h1Dial(t, ln.Addr().String())
	tail := "GET /a.css HTTP/1.1\r\nCookie: _sid=1\r\n" + splitHeads(40<<10) + "Host: site.test\r\nContent-Length: 0\r\nVia: 1.1 cdn\r\n\r\n"
	io.WriteString(c0, tail+get+"\r\n")
	for i := range 2 {
		if a := h1Read(t, br0, false); a.status != "HTTP/1.1 200 OK" || a.body != "ok" {
			t.Fatalf("CDN lines past the room, answer %d: %q %q", i, a.status, a.body)
		}
		<-got
	}
	c0.Close()
	// Two heads on one connection: the mark is the first's alone.
	c, br := h1Dial(t, ln.Addr().String())
	io.WriteString(c, get+splitHeads(40<<10)+"\r\n"+get+splitHeads(1<<10)+"\r\n")
	for i, over := range []bool{true, false} {
		if a := h1Read(t, br, false); a.status != "HTTP/1.1 200 OK" || a.body != "ok" {
			t.Fatalf("head %d on one connection: %q %q", i, a.status, a.body)
		}
		if n := <-got; (n > 0) != over {
			t.Errorf("head %d on one connection: marked %v, want %v", i, n > 0, over)
		}
	}
}
