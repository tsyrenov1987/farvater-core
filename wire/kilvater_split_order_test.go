package wire

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// headTap keeps what the client wrote, to read its heads back.
type headTap struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
}

func (h *headTap) Write(p []byte) (int, error) {
	h.mu.Lock()
	h.buf = append(h.buf, p...)
	h.mu.Unlock()
	return h.Conn.Write(p)
}

// Whatever browser the path wears, a split GET says who it is (the Cookie)
// before its data: the server decides on a long head by that (OA-04).
func TestSplitCookieBeforeData(t *testing.T) {
	for _, fp := range []string{"", "chrome", "edge", "safari16", "safari", "ios", "firefox", "randomized"} {
		t.Run("fp="+fp, func(t *testing.T) {
			key, hexKey := kilTestKey(t)
			spec := kilTestSpec(hexKey)
			spec.Mode, spec.Fingerprint = "split", fp
			dial := splitDial(t, &splitOnly{h: kilServerFor(key)})
			var mu sync.Mutex
			var taps []*headTap
			w, err := newKilWire(spec, func(ctx context.Context) (net.Conn, error) {
				c, err := dial(ctx)
				if err != nil {
					return nil, err
				}
				tap := &headTap{Conn: c}
				mu.Lock()
				taps = append(taps, tap)
				mu.Unlock()
				return tap, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer w.Close()
			flowEchoOver(t, w)()

			heads := 0
			mu.Lock()
			defer mu.Unlock()
			for _, tap := range taps {
				tap.mu.Lock()
				raw := string(tap.buf)
				tap.mu.Unlock()
				fr := http2.NewFramer(io.Discard, strings.NewReader(strings.TrimPrefix(raw, http2.ClientPreface)))
				fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
				fr.MaxHeaderListSize = 1 << 20
				for {
					f, err := fr.ReadFrame()
					if err != nil {
						break
					}
					m, ok := f.(*http2.MetaHeadersFrame)
					if !ok {
						continue
					}
					cookie, data := -1, -1
					for i, h := range m.Fields {
						if h.Name == "cookie" && cookie < 0 {
							cookie = i
						}
						if strings.HasPrefix(h.Name, "x-sd-") && data < 0 {
							data = i
						}
					}
					if data < 0 {
						continue
					}
					heads++
					if cookie < 0 || cookie > data {
						t.Fatalf("stream %d: cookie at %d, data at %d", m.StreamID, cookie, data)
					}
					if fp == "safari16" && m.HasPriority() {
						t.Fatal("a priority Go does not send")
					}
				}
			}
			if heads == 0 {
				t.Fatal("no split request with data seen")
			}
		})
	}
}

// The plain shaper changes nothing in a connection that carries no data
// headers: what Go wrote is what goes out.
func TestPlainShaperPassesGoThrough(t *testing.T) {
	g := newGoClient()
	raw := append(g.open(), g.request(1, true, 16384, goRequest(http.MethodGet, "/d", "u=1", "user-agent", "UA", "cookie", "a=b")...)...)
	c := &shaperConn{}
	s := newH2Shaper(c, plainH2)
	if _, err := s.Write(raw); err != nil {
		t.Fatal(err)
	}
	if got := c.all(); string(got) != string(raw) {
		t.Fatalf("changed: %d bytes became %d", len(raw), len(got))
	}
}
