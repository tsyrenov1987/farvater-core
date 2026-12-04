package wire

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// frameTally reads the HTTP/2 frames of one direction of a connection as they
// pass and counts them by type, flags and payload length class.
type frameTally struct {
	mu   sync.Mutex
	hdr  [9]byte
	nhdr int
	left int
	n    map[string]int
	skip int // bytes of the client preface still to pass (upstream only)
}

func (f *frameTally) feed(b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for len(b) > 0 {
		if f.skip > 0 {
			k := min(f.skip, len(b))
			f.skip -= k
			b = b[k:]
			continue
		}
		if f.left > 0 {
			k := min(f.left, len(b))
			f.left -= k
			b = b[k:]
			continue
		}
		k := copy(f.hdr[f.nhdr:], b)
		f.nhdr += k
		b = b[k:]
		if f.nhdr < 9 {
			continue
		}
		f.nhdr = 0
		n := int(f.hdr[0])<<16 | int(f.hdr[1])<<8 | int(f.hdr[2])
		f.left = n
		names := []string{"DATA", "HEADERS", "PRIORITY", "RST", "SETTINGS", "PUSH", "PING", "GOAWAY", "WINDOW", "CONT"}
		typ := strconv.Itoa(int(f.hdr[3]))
		if int(f.hdr[3]) < len(names) {
			typ = names[f.hdr[3]]
		}
		cls := "len=" + strconv.Itoa(n)
		switch {
		case n > 16000:
			cls = "len>16000"
		case n > 1024:
			cls = "len 1025..16000"
		case n > 64:
			cls = "len 65..1024"
		}
		f.n[fmt.Sprintf("%-8s flags=%02x %s", typ, f.hdr[4], cls)]++
	}
}

func (f *frameTally) String() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	keys := make([]string, 0, len(f.n))
	for k := range f.n {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return f.n[keys[i]] > f.n[keys[j]] })
	s := ""
	for _, k := range keys {
		s += fmt.Sprintf("\n    %5d  %s", f.n[k], k)
	}
	return s
}

type tallyConn struct {
	net.Conn
	up, down *frameTally
}

// writeLog names the frames each Write of the client carried: one Write is
// one TLS record (or more, past 16 KiB), which is what an observer counts.
type writeLog struct {
	mu sync.Mutex
	n  map[string]int
}

func (l *writeLog) add(f *frameTally, before map[string]int) {
	f.mu.Lock()
	diff := []string{}
	for k, v := range f.n {
		if d := v - before[k]; d > 0 {
			diff = append(diff, fmt.Sprintf("%dx %s", d, strings.Join(strings.Fields(k), " ")))
		}
	}
	f.mu.Unlock()
	sort.Strings(diff)
	l.mu.Lock()
	l.n[strings.Join(diff, " + ")]++
	l.mu.Unlock()
}

func (l *writeLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	keys := make([]string, 0, len(l.n))
	for k := range l.n {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return l.n[keys[i]] > l.n[keys[j]] })
	s := ""
	for _, k := range keys {
		s += fmt.Sprintf("\n    %5d  %s", l.n[k], k)
	}
	return s
}

func (f *frameTally) snapshot() map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := make(map[string]int, len(f.n))
	for k, v := range f.n {
		m[k] = v
	}
	return m
}

type loggedConn struct {
	tallyConn
	wl *writeLog
	rl *writeLog // the frames each Read carried: a Read of tls.Conn never spans two records
	mu sync.Mutex
}

func (c *loggedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.rl == nil {
		c.down.feed(p[:n])
		return n, err
	}
	before := c.down.snapshot()
	c.down.feed(p[:n])
	if n > 0 {
		c.rl.add(c.down, before)
	}
	return n, err
}

func (c *loggedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	before := c.up.snapshot()
	c.up.feed(p)
	c.wl.add(c.up, before)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c tallyConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.down.feed(p[:n])
	return n, err
}

func (c tallyConn) Write(p []byte) (int, error) {
	c.up.feed(p)
	return c.Conn.Write(p)
}

// TestKilvaterFrameLab names the HTTP/2 frames a tunnel puts on a connection,
// each way, on the stand of tools/kv-wirelab.sh or one like it: what the
// short TLS records an observer counts are made of. KILFRAME_ADDR is the
// front, KILFRAME_KEY the key, KILFRAME_TARGET a host:port that sends on a
// first byte, KILFRAME_UP the bytes to send instead (to a sink).
func TestKilvaterFrameLab(t *testing.T) {
	addr := os.Getenv("KILFRAME_ADDR")
	if addr == "" {
		t.Skip("needs a stand: KILFRAME_ADDR")
	}
	up, down := &frameTally{n: map[string]int{}, skip: 24}, &frameTally{n: map[string]int{}}
	wl := &writeLog{n: map[string]int{}}
	rl := &writeLog{n: map[string]int{}}
	tlsDial := func(ctx context.Context) (net.Conn, error) {
		rc, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		tc := tls.Client(rc, &tls.Config{InsecureSkipVerify: true, ServerName: "lab.test", NextProtos: []string{"h2"}})
		if err := tc.HandshakeContext(ctx); err != nil {
			rc.Close()
			return nil, err
		}
		return &loggedConn{tallyConn: tallyConn{tc, up, down}, wl: wl, rl: rl}, nil
	}
	spec := kilTestSpec(os.Getenv("KILFRAME_KEY"))
	spec.Fingerprint = os.Getenv("KILFRAME_FP") // "" for bare x/net, "edge" as the apps send
	spec.Pad = os.Getenv("KILFRAME_PAD")
	w, err := newKilWire(spec, tlsDial)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	sess, err := w.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	host, p, _ := net.SplitHostPort(os.Getenv("KILFRAME_TARGET"))
	port, _ := strconv.Atoi(p)
	// KILFRAME_FLOWS=n: n short flows, as in TestKilvaterLiveLab, and the
	// client's writes named frame by frame.
	if nf, _ := strconv.Atoi(os.Getenv("KILFRAME_FLOWS")); nf > 0 {
		for i := 0; i < nf; i++ {
			if i > 0 {
				if sess, err = w.Dial(ctx); err != nil {
					t.Fatal(err)
				}
			}
			req := make([]byte, 300+i*37%600)
			fctx, stop := context.WithCancel(ctx)
			upc := make(chan []byte)
			got := &firstByte{start: time.Now(), at: make(chan time.Duration, 1)}
			done := make(chan struct{})
			go func() { sess.Run(fctx, Target{Host: host, Port: port}, req, upc, got, nopMeter{}); close(done) }()
			select {
			case <-got.at:
			case <-done:
				t.Fatalf("flow %d ended with no answer", i)
			}
			time.Sleep(20 * time.Millisecond) // the rest of the answer
			close(upc)
			stop()
			<-done
			time.Sleep(time.Duration(30*(1+i%5)) * time.Millisecond)
		}
		time.Sleep(300 * time.Millisecond)
		t.Logf("%d flows\n  frames down:%s\n  frames up:%s\n  client writes:%s\n  server records:%s", nf, down, up, wl, rl)
		return
	}
	n, _ := strconv.Atoi(os.Getenv("KILFRAME_UP"))
	src := make(chan []byte)
	done := make(chan struct{})
	cw := &countW{}
	prelude := []byte("x")
	if n > 0 {
		prelude = nil
	}
	var runErr error
	go func() {
		_, runErr = sess.Run(ctx, Target{Host: host, Port: port}, prelude, src, cw, nopMeter{})
		close(done)
	}()
	// KILFRAME_CHUNK and KILFRAME_GAPMS feed the upload the way a
	// rate-limited sender does (curl --limit-rate): chunks with pauses.
	chunk, _ := strconv.Atoi(os.Getenv("KILFRAME_CHUNK"))
	if chunk <= 0 {
		chunk = 16 << 10
	}
	gap, _ := strconv.Atoi(os.Getenv("KILFRAME_GAPMS"))
	buf := make([]byte, chunk)
	for i := 0; i < n; i += len(buf) {
		src <- append([]byte(nil), buf...)
		time.Sleep(time.Duration(gap) * time.Millisecond)
	}
	if n > 0 {
		close(src)
	}
	<-done
	if runErr != nil {
		t.Logf("flow ended: %v", runErr)
	}
	t.Logf("down %d bytes, up %d\n  frames down:%s\n  frames up:%s", cw.n, n, down, up)
}
