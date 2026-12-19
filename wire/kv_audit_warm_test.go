package wire

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/net/http2"
)

// KV-09: a page served from a CDN's cache carries the origin's Date and the
// Age it has lain there. The clock is Date plus Age, or the tags go stale.
func TestKilvaterClockFromCachedPage(t *testing.T) {
	// An edge that passes the origin's Date with the Age, and one that
	// writes its own Date beside the Age.
	for _, back := range []time.Duration{10 * time.Minute, 0} {
		clockFromCachedPage(t, back)
	}
}

func clockFromCachedPage(t *testing.T, back time.Duration) {
	key, hexKey := kilTestKey(t)
	srv := kilServerFor(key)
	cached := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/" {
			w.Header().Set("Date", time.Now().Add(-back).UTC().Format(http.TimeFormat))
			w.Header().Set("Age", "600")
		}
		srv.ServeHTTP(w, r)
	})
	dial := func(ctx context.Context) (net.Conn, error) {
		c, s := net.Pipe()
		t.Cleanup(func() { s.Close() })
		go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: cached})
		return c, nil
	}
	w, err := newKilWire(kilTestSpec(hexKey), dial)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	flowEchoOver(t, w)
}

// KV-09: the client offers br and zstd, so it reads a page that comes so.
func TestKilvaterWarmReadsBrAndZstd(t *testing.T) {
	for _, enc := range []string{"br", "zstd"} {
		var mu sync.Mutex
		var paths []string
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.URL.Path)
			mu.Unlock()
			ctype, body := h2fpContent(r.URL.Path)
			if body == nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", ctype)
			w.Header().Set("ETag", `"v1"`)
			if r.URL.Path != "/" {
				w.Write(body)
				return
			}
			if !strings.Contains(r.Header.Get("Accept-Encoding"), enc) {
				t.Errorf("%s not offered: %q", enc, r.Header.Get("Accept-Encoding"))
			}
			w.Header().Set("Content-Encoding", enc)
			if enc == "br" {
				bw := brotli.NewWriter(w)
				bw.Write(body)
				bw.Close()
			} else {
				zw, _ := zstd.NewWriter(w)
				zw.Write(body)
				zw.Close()
			}
		})
		dial := func(ctx context.Context) (net.Conn, error) {
			c, s := net.Pipe()
			t.Cleanup(func() { s.Close() })
			go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: h})
			return c, nil
		}
		_, hexKey := kilTestKey(t)
		w, err := newKilWire(kilTestSpec(hexKey), dial)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if s, err := w.Dial(ctx); err == nil {
			s.Close()
		}
		waitFor(t, enc+": the page's assets fetched", func() bool {
			mu.Lock()
			defer mu.Unlock()
			return strings.Contains(strings.Join(paths, " "), "/s.css")
		})
		cancel()
		w.Close()
	}
}
