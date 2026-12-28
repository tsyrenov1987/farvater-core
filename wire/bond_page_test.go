package wire

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// dataLens is a server's end of an HTTP/2 connection that notes the length of
// every DATA frame the client sends.
type dataLens struct {
	net.Conn
	mu   sync.Mutex
	buf  []byte
	skip int
	lens []int
}

func (c *dataLens) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buf = append(c.buf, p[:n]...)
	for {
		k := min(c.skip, len(c.buf))
		c.skip -= k
		c.buf = c.buf[k:]
		if c.skip > 0 || len(c.buf) < 9 {
			return n, err
		}
		c.skip = int(c.buf[0])<<16 | int(c.buf[1])<<8 | int(c.buf[2])
		if c.buf[3] == h2FrameData {
			c.lens = append(c.lens, c.skip)
		}
		c.buf = c.buf[9:]
	}
}

// With pad=site a flow opens in records of a page's lengths on a path of its
// own and on a bond's legs, which reach the stream through the bond's wrappers
// (KO-009).
func TestSiteFlowOpensLikeAPage(t *testing.T) {
	const longest = 2640 - 31 // what is left of the longest record for DATA
	for _, legs := range []int{0, 2} {
		key, hexKey := kilTestKey(t)
		srv := kilServerFor(key)
		var mu sync.Mutex
		var conns []*dataLens
		path := func() *kilWire {
			spec := kilTestSpec(hexKey)
			spec.Pad = "site"
			w, err := newKilWire(spec, func(ctx context.Context) (net.Conn, error) {
				c, s := net.Pipe()
				t.Cleanup(func() { s.Close() })
				d := &dataLens{Conn: s, skip: len(http2.ClientPreface)}
				mu.Lock()
				conns = append(conns, d)
				mu.Unlock()
				go (&http2.Server{}).ServeConn(d, &http2.ServeConnOpts{Handler: srv})
				return c, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			return w
		}
		var w Wire
		var bond *bondWire
		if legs == 0 {
			w = path()
		} else {
			var ws []*kilWire
			for range legs {
				ws = append(ws, path())
			}
			bond = &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: ws, stats: make([]legCount, legs),
				restTill: make([]atomic.Int64, legs), restFor: make([]atomic.Int64, legs)}
			w = bond
		}
		t.Cleanup(func() { w.Close() })

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		sess, err := w.Dial(ctx)
		if err != nil {
			t.Fatal(err)
		}
		hello := make([]byte, 4000)
		rand.Read(hello)
		up := make(chan []byte, 1)
		pr, pw := io.Pipe()
		go func() {
			sess.Run(ctx, Target{Host: "127.0.0.1", Port: echoTCP(t)}, nil, up, pw, nopMeter{})
			pw.Close()
		}()
		up <- hello
		got := make([]byte, len(hello))
		if _, err := io.ReadFull(pr, got); err != nil || !bytes.Equal(got, hello) {
			t.Fatalf("%d legs: echo came back wrong (%v)", legs, err)
		}
		close(up)
		cancel()
		sum := 0
		mu.Lock()
		for _, c := range conns {
			c.mu.Lock()
			for _, n := range c.lens {
				if n > longest {
					t.Errorf("%d legs: a DATA frame of %d bytes, a page's longest is %d", legs, n, longest)
				}
				sum += n
			}
			c.mu.Unlock()
		}
		mu.Unlock()
		if sum < len(hello) {
			t.Fatalf("%d legs: %d bytes seen of %d", legs, sum, len(hello))
		}
		if bond != nil {
			var counted int64
			for i := range bond.stats {
				counted += bond.stats[i].up.Load()
			}
			if counted < int64(len(hello)) {
				t.Fatalf("the legs counted %d bytes up of %d", counted, len(hello))
			}
		}
	}
}

// Both wrappers of a leg's stream pass the cutting on.
var _, _ kilvater.Cutter = countedLeg{}, (*askedLeg)(nil)
