package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
