package main

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// A visitor without a key has nginx's room for an HTTP/2 request head, 32 KB
// in all and 8 KB a field, and is cut off past it as nginx cuts off (AG-001):
// a larger one told kilvaterd from nginx and let a Range header of a hundred
// kilobytes ask for megabytes of multipart.
func TestH2HeadRoomLikeNginx(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte(strings.Repeat("Z", 65536)), 0o644); err != nil {
		t.Fatal(err)
	}
	key, _ := h2cTestKey(t)
	addr := serveH2C(t, &kilvater.Server{
		Verifier: kilvater.NewVerifier([]kilvater.Key{key}),
		Decoy:    newNginxDecoy(&nginxFiles{root: http.Dir(dir), scheme: "https"}),
	})
	ranges := func(n int) string { return "bytes=" + strings.TrimSuffix(strings.Repeat("0-0,", n), ",") }
	for _, tc := range []struct {
		name  string
		field map[string]string
		want  int // 0: the connection is ended
	}{
		{"a small head", nil, 200},
		{"a field of 9000 letters, 5 bits each on the wire", map[string]string{"X-A": strings.Repeat("a", 9000)}, 200},
		{"a field of 20000", map[string]string{"X-A": strings.Repeat("a", 20000)}, 0},
		{"a field of 48 KB", map[string]string{"X-A": strings.Repeat("a", 48<<10)}, 0},
		{"five fields of 7900", map[string]string{"X-A": strings.Repeat("a", 7900), "X-B": strings.Repeat("a", 7900), "X-C": strings.Repeat("a", 7900), "X-D": strings.Repeat("a", 7900), "X-E": strings.Repeat("a", 7900)}, 0},
		{"1500 ranges", map[string]string{"Range": ranges(1500)}, 206},
		{"40000 ranges", map[string]string{"Range": ranges(40000)}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := h2cClient()
			defer tr.CloseIdleConnections()
			req := mustReq(t, "GET", "http://"+addr+"/app.js", nil, "")
			for k, v := range tc.field {
				req.Header.Set(k, v)
			}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				if tc.want != 0 {
					t.Fatalf("%v, want %d", err, tc.want)
				}
				return
			}
			defer resp.Body.Close()
			n, _ := io.Copy(io.Discard, resp.Body)
			if resp.StatusCode != tc.want {
				t.Fatalf("status %d with %d bytes, want %d (0: no answer)", resp.StatusCode, n, tc.want)
			}
		})
	}
}

// Trailers do not hold a connection for ever, by size or by time.
func TestH1TrailersEnd(t *testing.T) {
	defer func(d time.Duration) { h1TrailerWait = d }(h1TrailerWait)
	const head = "POST /a.css HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"
	line := "X: " + strings.Repeat("a", 995) + "\r\n"
	for _, tc := range []struct {
		name  string
		lines int
		wait  time.Duration
		dead  bool
	}{
		{"30 KB", 30, time.Minute, false},
		{"40 KB", 40, time.Minute, true},
		{"past their time", 1, -time.Second, true},
	} {
		h1TrailerWait = tc.wait
		var h h1In
		h.take([]byte(head))
		for i := 0; i < tc.lines; i++ {
			h.take([]byte(line))
		}
		if h.dead != tc.dead {
			t.Errorf("%s: dead = %v, want %v", tc.name, h.dead, tc.dead)
		}
	}
}

// A connection that carries a tunnel is a proxy's: a stranger's head too
// large is refused there without taking the tunnel with it.
func TestH2HeadRoomSparesTunnels(t *testing.T) {
	key, _ := h2cTestKey(t)
	addr := serveH2C(t, &kilvater.Server{
		Verifier: kilvater.NewVerifier([]kilvater.Key{key}),
		Decoy:    newNginxDecoy(&nginxFiles{root: http.Dir(t.TempDir()), scheme: "https"}),
	})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(c)
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	defer pw.Close()
	tag := kilvater.NewTag(key, "/a.css", time.Now())
	tun := make(chan error, 1)
	go func() {
		resp, err := cc.RoundTrip(mustReq(t, "POST", "http://"+addr+"/a.css", pr, tag))
		if err == nil {
			_, err = io.Copy(io.Discard, resp.Body)
		}
		tun <- err
	}()
	time.Sleep(200 * time.Millisecond)
	for _, n := range []int{20000, 100000} { // past nginx's room, past x/net's
		req := mustReq(t, "GET", "http://"+addr+"/", nil, "")
		for i := 0; i < n; i += 20000 { // one field past x/net's room is its own connection error
			req.Header.Set("X-"+string(rune('A'+i/20000)), strings.Repeat("a", 20000))
		}
		resp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatalf("%d: %v", n, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatalf("%d: status %d, want 400", n, resp.StatusCode)
		}
	}
	select {
	case err := <-tun:
		t.Fatalf("the tunnel ended: %v", err)
	default:
	}
}

func TestH2CookieRoomIsPerField(t *testing.T) {
	r, _ := http.NewRequest("GET", "/", nil)
	r.Header.Set("Cookie", "a="+strings.Repeat("a", 12000)+"; b="+strings.Repeat("b", 12000))
	if nginxH2Room(r) {
		t.Fatal("12000 letters, past 8 KB on the wire or not?")
	}
	r.Header.Set("Cookie", "a="+strings.Repeat("a", 7000)+"; b="+strings.Repeat("b", 7000))
	if !nginxH2Room(r) {
		t.Fatal("two cookies of 7000 fit nginx's room")
	}
}

// A visitor that falls silent inside its trailers is let go in time, and one
// that ends them keeps its connection.
func TestH1SilentTrailersEnd(t *testing.T) {
	defer func(d time.Duration) { h1TrailerWait = d }(h1TrailerWait)
	h1TrailerWait = 300 * time.Millisecond
	key, _ := h2cTestKey(t)
	addr := serveH2C(t, &kilvater.Server{
		Verifier: kilvater.NewVerifier([]kilvater.Key{key}),
		Decoy:    newNginxDecoy(&nginxFiles{root: http.Dir(t.TempDir()), scheme: "https"}),
	})
	for end, open := range map[string]bool{"X: a\r\n": false, "X: a\r\n\r\n": true} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, "POST /a.css HTTP/1.1\r\nHost: site.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"+end)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = io.Copy(io.Discard, c)
		ne, ok := err.(net.Error)
		if still := ok && ne.Timeout(); still != open {
			t.Errorf("after %q: still open %v (%v), want %v", end, still, err, open)
		}
	}
}
