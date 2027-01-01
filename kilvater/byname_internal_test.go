package kilvater

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"time"
)

// deadAddr is a site's address that no longer answers; the tests' Dial decides.
const deadAddr = "192.0.2.10:443"

// helloFor is what a TLS client sends first to name.
func helloFor(t *testing.T, name string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake() }()
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16<<10)
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

// byNameClient is a client of one flow: it sends bytes, and gets the answer up
// to the CLOSE and the CLOSE's code.
type byNameClient struct {
	send   func([]byte)
	answer func() ([]byte, byte)
}

// byNameFlows opens the same flow in the three ways a client may.
var byNameFlows = map[string]func(t *testing.T, s *Server, addr string) byNameClient{
	"stream": func(t *testing.T, s *Server, addr string) byNameClient {
		return framedClient(t, func(ctx context.Context, up io.Reader, down io.Writer) { s.tcp(ctx, addr, up, down, nil) })
	},
	"session": func(t *testing.T, s *Server, addr string) byNameClient {
		var sid SessionID
		copy(sid[:], t.Name())
		return framedClient(t, func(ctx context.Context, up io.Reader, down io.Writer) {
			s.tcpSession(ctx, addr, sessKey{"byname", sid}, up, down, nil)
		})
	},
	"bond":     func(t *testing.T, s *Server, addr string) byNameClient { return bondClient(t, s, addr, 1) },
	"two legs": func(t *testing.T, s *Server, addr string) byNameClient { return bondClient(t, s, addr, 2) },
}

var byNameSid atomic.Int64

func bondClient(t *testing.T, s *Server, addr string, legs int) byNameClient {
	var sid [SessionIDLen]byte
	binary.BigEndian.PutUint64(sid[:], uint64(byNameSid.Add(1)))
	copy(sid[8:], "byname")
	body, _ := AppendJoin(nil, sid, JoinCreate, NetTCP, addr)
	c := NewBond()
	bondsGone(t)
	for range legs {
		upR, upW := io.Pipe()
		downR, downW := io.Pipe()
		done := make(chan struct{})
		go func() { s.join("byname", "t", body, upR, downW, nil); downW.Close(); close(done) }()
		go c.RunLeg(legPipe{downR, upW}, false)
		t.Cleanup(func() { c.Close(); <-done; upW.Close(); downR.Close() }) // the server hears the CLOSE first
	}
	return byNameClient{
		send: func(b []byte) { c.Write(b) },
		answer: func() ([]byte, byte) {
			b, err := io.ReadAll(c)
			if c.TargetFailed() {
				return b, CloseDialFail
			}
			if err != nil {
				return b, 255
			}
			return b, CloseOK
		},
	}
}

func framedClient(t *testing.T, serve func(context.Context, io.Reader, io.Writer)) byNameClient {
	ctx, cancel := context.WithCancel(context.Background())
	upR, upW := io.Pipe()
	downR, downW := io.Pipe()
	done := make(chan struct{})
	go func() { serve(ctx, upR, downW); upR.Close(); downW.Close(); close(done) }()
	t.Cleanup(func() { cancel(); upW.Close(); downR.Close(); <-done })
	type end struct {
		got  []byte
		code byte
	}
	ended := make(chan end, 1)
	go func() { // reads from the start, as a client does: the pipes hold nothing
		var got []byte
		for {
			typ, body, err := ReadFrame(downR, nil)
			if err != nil {
				ended <- end{got, 255}
				return
			}
			switch typ {
			case FrameData:
				got = append(got, body...)
			case FrameClose:
				ended <- end{got, body[0]}
				io.Copy(io.Discard, downR)
				return
			}
		}
	}()
	return byNameClient{
		send:   func(b []byte) { WriteFrame(upW, FrameData, b) },
		answer: func() ([]byte, byte) { e := <-ended; upW.Close(); return e.got, e.code },
	}
}

// byNameTargets is a Dial that answers as it is told and keeps what was dialed.
type byNameTargets struct {
	mu    sync.Mutex
	asked []string
	open  map[string]func(context.Context) (net.Conn, error)
}

func (d *byNameTargets) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.asked = append(d.asked, addr)
	open := d.open[addr]
	d.mu.Unlock()
	if open == nil {
		return nil, &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}
	}
	return open(ctx)
}

func (d *byNameTargets) dialed() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return strings.Join(d.asked, " ")
}

func silent(ctx context.Context) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
func refuses(context.Context) (net.Conn, error) {
	return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
}

// echoes is a target that answers who it is and the want bytes it got, and ends.
func echoes(who string, want int) func(context.Context) (net.Conn, error) {
	return func(context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			got := make([]byte, want)
			io.ReadFull(b, got)
			b.Write(append([]byte(who+":"), got...))
			b.Close()
		}()
		return a, nil
	}
}

func shortByName(t *testing.T, after, late time.Duration) {
	oldAfter, oldLate := byNameAfter.Load(), byNameLate.Load()
	byNameAfter.Store(int64(after))
	byNameLate.Store(int64(late))
	t.Cleanup(func() { byNameAfter.Store(oldAfter); byNameLate.Store(oldLate) })
}

func eachFlow(t *testing.T, f func(t *testing.T, open func(*Server, string) byNameClient)) {
	for name, flow := range byNameFlows {
		t.Run(name, func(t *testing.T) {
			f(t, func(s *Server, addr string) byNameClient { return flow(t, s, addr) })
		})
	}
}

func byNameServer(d *byNameTargets) *Server {
	s := klServer()
	s.Metrics = &Metrics{}
	s.Dial = d.dial
	return s
}

// An address that is silent, or refuses, is replaced by the site the hello
// names, and the site gets the client's bytes from the first one on.
func TestDeadAddressOpensByName(t *testing.T) {
	hello := helloFor(t, "site.example")
	more := []byte("and what came after the hello")
	for what, dead := range map[string]func(context.Context) (net.Conn, error){"silent": silent, "refuses": refuses} {
		t.Run(what, func(t *testing.T) {
			eachFlow(t, func(t *testing.T, open func(*Server, string) byNameClient) {
				after := 50 * time.Millisecond
				if what == "refuses" {
					after = time.Minute // a refusal is not waited out
				}
				shortByName(t, after, 5*time.Second)
				d := &byNameTargets{open: map[string]func(context.Context) (net.Conn, error){
					deadAddr: dead, "site.example.:443": echoes("site", len(hello)+len(more)),
				}}
				s := byNameServer(d)
				c := open(s, deadAddr)
				c.send(hello[:100]) // the hello comes in two pieces
				time.Sleep(20 * time.Millisecond)
				c.send(hello[100:])
				c.send(more)
				got, code := c.answer()
				if want := "site:" + string(hello) + string(more); string(got) != want || code != CloseOK {
					t.Fatalf("got %d bytes, CLOSE %d; want %d bytes, CLOSE 0 (dialed %s)", len(got), code, len(want), d.dialed())
				}
				if n, f := s.Metrics.dialByName.Load(), s.Metrics.dialFails.Load(); n != 1 || f != 0 {
					t.Fatalf("counted %d by name and %d failures, want 1 and 0", n, f)
				}
			})
		})
	}
}

// An address that answers is the target whatever the hello says, also when it
// answers only after the name was looked for; not a byte is lost to the looking.
func TestLiveAddressIsKept(t *testing.T) {
	hello := helloFor(t, "another.example")
	late := func(ctx context.Context) (net.Conn, error) {
		time.Sleep(150 * time.Millisecond)
		return echoes("address", len(hello))(ctx)
	}
	for what, c := range map[string]struct {
		open   func(context.Context) (net.Conn, error)
		dialed string
	}{
		"at once": {echoes("address", len(hello)), deadAddr},
		"late":    {late, deadAddr + " another.example.:443"},
	} {
		t.Run(what, func(t *testing.T) {
			eachFlow(t, func(t *testing.T, open func(*Server, string) byNameClient) {
				shortByName(t, 50*time.Millisecond, 5*time.Second)
				d := &byNameTargets{open: map[string]func(context.Context) (net.Conn, error){
					deadAddr: c.open, "another.example.:443": silent,
				}}
				s := byNameServer(d)
				cl := open(s, deadAddr)
				cl.send(hello)
				got, code := cl.answer()
				if string(got) != "address:"+string(hello) || code != CloseOK {
					t.Fatalf("got %d bytes, CLOSE %d; want the address's answer", len(got), code)
				}
				if d.dialed() != c.dialed || s.Metrics.dialByName.Load() != 0 {
					t.Fatalf("dialed %q, want %q; by name %d", d.dialed(), c.dialed, s.Metrics.dialByName.Load())
				}
			})
		})
	}
}

// The address answers while the client's first bytes are still on their way:
// whoever reads them, the target gets each once.
func TestAddressAnswersWhileReadingAhead(t *testing.T) {
	hello := helloFor(t, "another.example")
	eachFlow(t, func(t *testing.T, open func(*Server, string) byNameClient) {
		shortByName(t, 10*time.Millisecond, 5*time.Second)
		d := &byNameTargets{open: map[string]func(context.Context) (net.Conn, error){
			deadAddr: func(ctx context.Context) (net.Conn, error) {
				time.Sleep(60 * time.Millisecond)
				return echoes("address", len(hello))(ctx)
			},
		}}
		c := open(byNameServer(d), deadAddr)
		c.send(hello[:50])
		time.Sleep(120 * time.Millisecond) // the address has answered by now
		c.send(hello[50:])
		if got, code := c.answer(); string(got) != "address:"+string(hello) || code != CloseOK {
			t.Fatalf("got %d bytes, CLOSE %d; want the address's answer", len(got), code)
		}
	})
}

// With no name to go by, and with one that leads nowhere or where the server
// will not go, the client is told of the address's failure as before.
func TestNoNameFailsAsBefore(t *testing.T) {
	for what, c := range map[string]struct {
		first  []byte
		dialed string
	}{
		"silent client":    {nil, deadAddr},
		"another protocol": {[]byte("SSH-2.0-OpenSSH_9.9\r\n"), deadAddr},
		"http":             {[]byte("CONNECT site.example:443 HTTP/1.1\r\nHost: site.example:443\r\n\r\n"), deadAddr},
		"no name in hello": {helloFor(t, ""), deadAddr},
		"unknown name":     {helloFor(t, "nowhere.example"), deadAddr + " nowhere.example.:443"},
		"private name":     {helloFor(t, "private.example"), deadAddr + " private.example.:443"},
		"silent name":      {helloFor(t, "silent.example"), deadAddr + " silent.example.:443"},
	} {
		t.Run(what, func(t *testing.T) {
			eachFlow(t, func(t *testing.T, open func(*Server, string) byNameClient) {
				shortByName(t, time.Minute, 300*time.Millisecond)
				s := byNameServer(nil)
				d := &byNameTargets{open: map[string]func(context.Context) (net.Conn, error){
					deadAddr:              refuses,
					"silent.example.:443": silent,
					"private.example.:443": func(ctx context.Context) (net.Conn, error) { // the real check, on the address the name gives
						return s.dialer().DialContext(ctx, "tcp", "127.0.0.1:443")
					},
				}}
				s.Dial = d.dial
				cl := open(s, deadAddr)
				if c.first != nil {
					cl.send(c.first)
				}
				start := time.Now()
				if got, code := cl.answer(); len(got) != 0 || code != CloseDialFail {
					t.Fatalf("got %d bytes, CLOSE %d; want CLOSE 1", len(got), code)
				}
				if d.dialed() != c.dialed {
					t.Fatalf("dialed %q, want %q", d.dialed(), c.dialed)
				}
				waits := what == "silent client" || what == "silent name"
				if took := time.Since(start); !waits && took > 250*time.Millisecond || took > 3*time.Second {
					t.Fatalf("told after %v", took)
				}
				if n := s.Metrics.dialWhy[1].Load(); n != 1 || s.Metrics.dialFails.Load() != 1 || s.Metrics.dialForbidden.Load() != 0 {
					t.Fatalf("counted %d refusals of %d failures, %d forbidden; want 1 of 1, 0", n, s.Metrics.dialFails.Load(), s.Metrics.dialForbidden.Load())
				}
			})
		})
	}
}

// A target the server will not dial is refused at once, whatever its hello
// names; a name, or another port, is dialed once and its failure is final.
func TestNotLookedForByName(t *testing.T) {
	hello := helloFor(t, "site.example")
	for _, c := range []struct {
		addr string
		code byte
	}{
		{"127.0.0.1:443", CloseForbidden}, {"[::1]:443", CloseForbidden},
		{"site.example:443", CloseDialFail}, {"192.0.2.10:8443", CloseDialFail},
	} {
		shortByName(t, 20*time.Millisecond, time.Second)
		var dials atomic.Int32
		s := &Server{}
		s.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			if c.code == CloseForbidden {
				return s.dialer().DialContext(ctx, network, addr)
			}
			time.Sleep(60 * time.Millisecond)
			return nil, syscall.ECONNREFUSED
		}
		var up, down bytes.Buffer
		WriteFrame(&up, FrameData, hello)
		s.tcp(context.Background(), c.addr, &up, &down, nil)
		typ, body, err := readSkipPad(&down)
		if err != nil || typ != FrameClose || body[0] != c.code || dials.Load() != 1 {
			t.Errorf("%s: frame %d %v, %v after %d dials; want CLOSE %d after 1", c.addr, typ, body, err, dials.Load(), c.code)
		}
	}
}

// The client is gone: neither dial is waited for, and it counts as its leaving.
func TestClientLeavesWhileByName(t *testing.T) {
	shortByName(t, 10*time.Millisecond, time.Second)
	d := &byNameTargets{open: map[string]func(context.Context) (net.Conn, error){deadAddr: silent, "site.example.:443": silent}}
	s := byNameServer(d)
	ctx, cancel := context.WithCancel(context.Background())
	var up bytes.Buffer
	WriteFrame(&up, FrameData, helloFor(t, "site.example"))
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	s.tcp(ctx, deadAddr, &up, io.Discard, nil)
	if took := time.Since(start); took > 2*time.Second || s.Metrics.dialWhy[4].Load() != 1 {
		t.Fatalf("returned after %v, counted as left: %d", took, s.Metrics.dialWhy[4].Load())
	}
	if want := deadAddr + " site.example.:443"; d.dialed() != want {
		t.Fatalf("dialed %q, want %q", d.dialed(), want)
	}
}

// The connection that came second is closed, not left open.
func TestSecondConnectionIsClosed(t *testing.T) {
	shortByName(t, 10*time.Millisecond, time.Second)
	hello := helloFor(t, "site.example")
	closed := make(chan struct{})
	d := &byNameTargets{open: map[string]func(context.Context) (net.Conn, error){
		deadAddr: func(context.Context) (net.Conn, error) {
			time.Sleep(200 * time.Millisecond) // after the name, and deaf to ctx
			a, b := net.Pipe()
			go func() { io.Copy(io.Discard, b); close(closed) }()
			return a, nil
		},
		"site.example.:443": echoes("site", len(hello)),
	}}
	var up bytes.Buffer
	WriteFrame(&up, FrameData, hello)
	WriteFrame(&up, FrameClose, []byte{0})
	byNameServer(d).tcp(context.Background(), deadAddr, &up, io.Discard, nil)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the late connection is still open")
	}
}

// startName is what a flow whose legs have brought bs is found to name.
func startName(bs ...[]byte) (name string, whole bool) {
	f := flowStart{names: make(chan string, 1)}
	for _, b := range bs {
		f.got(&headReader{}, b, nil)
	}
	select {
	case name = <-f.names:
		return name, true
	default:
		return "", false
	}
}

func TestStartName(t *testing.T) {
	hello := helloFor(t, "site.example")
	seq := func(off int, p []byte) []byte {
		return AppendFrame(nil, FrameSeq, append(binary.BigEndian.AppendUint64(nil, uint64(off)), p...))
	}
	join := func(bs ...[]byte) []byte { return bytes.Join(bs, nil) }
	pad := AppendFrame(nil, FramePad, make([]byte, 40))
	for _, c := range []struct {
		what  string
		in    [][]byte // by leg
		name  string
		whole bool
	}{
		{"nothing", nil, "", false},
		{"only a pad", [][]byte{pad}, "", false},
		{"data", [][]byte{join(pad, AppendFrame(nil, FrameData, hello))}, "site.example", true},
		{"data in two", [][]byte{join(AppendFrame(nil, FrameData, hello[:9]), pad, AppendFrame(nil, FrameData, hello[9:]))}, "site.example", true},
		{"half a frame", [][]byte{AppendFrame(nil, FrameData, hello)[:60]}, "", false},
		{"a bond's chunks, one twice", [][]byte{join(seq(0, hello[:9]), seq(0, hello[:9]), seq(9, hello[9:]))}, "site.example", true},
		{"a bond's later chunk", [][]byte{seq(900, hello)}, "", false},
		{"a short chunk", [][]byte{AppendFrame(nil, FrameSeq, []byte{1, 2})}, "", false},
		{"no frames", [][]byte{[]byte("\xff\xff\xff\xff\xff")}, "", true},
		{"an address for a name", [][]byte{AppendFrame(nil, FrameData, bytes.Replace(hello, []byte("site.example"), []byte("198.51.100.7"), 1))}, "", true},
		{"a bond's chunks, the later one first", [][]byte{join(seq(9, hello[9:]), seq(0, hello[:9]))}, "site.example", true},
		{"a bond's chunks on two legs", [][]byte{seq(0, hello[:9]), seq(9, hello[9:])}, "site.example", true},
		{"the same, the later one first", [][]byte{seq(9, hello[9:]), join(pad, seq(0, hello[:9]))}, "site.example", true},
		{"chunks that overlap", [][]byte{seq(5, hello[5:80]), seq(0, hello[:9]), seq(70, hello[70:])}, "site.example", true},
		{"chunks with a gap", [][]byte{seq(0, hello[:9]), seq(10, hello[10:])}, "", false},
	} {
		if name, whole := startName(c.in...); name != c.name || whole != c.whole {
			t.Errorf("%s: %q, %v; want %q, %v", c.what, name, whole, c.name, c.whole)
		}
	}
}

// A hello in a great many pieces is given up, and its reader gets it whole.
func TestReadAheadIsBounded(t *testing.T) {
	var frames []byte
	for _, b := range helloFor(t, "site.example") {
		frames = AppendFrame(frames, FrameData, []byte{b})
	}
	var f flowStart
	h := f.leg(iotest.OneByteReader(bytes.NewReader(frames)))
	select {
	case name := <-f.name():
		<-h.ahead
		if name != "" || len(h.head) != headReads {
			t.Fatalf("name %q after %d reads, want none after %d", name, len(h.head), headReads)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still reading ahead")
	}
	if got, err := io.ReadAll(h); err != nil || !bytes.Equal(got, frames) {
		t.Fatalf("the reader got %d of %d bytes, %v", len(got), len(frames), err)
	}
}

// A live address whose first SYN was lost is not given up for the name: it is
// dialed again before the name is.
func TestAddressDialedAgain(t *testing.T) {
	hello := helloFor(t, "another.example")
	answers := echoes("address", len(hello))
	slowly := func(ctx context.Context) (net.Conn, error) {
		time.Sleep(100 * time.Millisecond)
		return answers(ctx)
	}
	for what, dials := range map[string][2]func(context.Context) (net.Conn, error){
		"first lost":    {silent, answers},
		"second failed": {slowly, refuses}, // as with no descriptors left: says nothing of the address
	} {
		t.Run(what, func(t *testing.T) {
			eachFlow(t, func(t *testing.T, open func(*Server, string) byNameClient) {
				shortByName(t, 400*time.Millisecond, 5*time.Second)
				was := addrAgain.Swap(int64(20 * time.Millisecond))
				t.Cleanup(func() { addrAgain.Store(was) })
				var n atomic.Int64
				d := &byNameTargets{open: map[string]func(context.Context) (net.Conn, error){
					deadAddr:               func(ctx context.Context) (net.Conn, error) { return dials[n.Add(1)-1](ctx) },
					"another.example.:443": echoes("name", len(hello)),
				}}
				s := byNameServer(d)
				c := open(s, deadAddr)
				c.send(hello)
				if got, code := c.answer(); !bytes.HasPrefix(got, []byte("address:")) || code != CloseOK || n.Load() != 2 {
					t.Fatalf("got %q, CLOSE %d (dialed %s)", got[:min(len(got), 20)], code, d.dialed())
				}
			})
		})
	}
}

// A leg that broke with no hello leaves it to one that comes after.
func TestHelloOnALaterLeg(t *testing.T) {
	var f flowStart
	hello := helloFor(t, "site.example")
	gone := f.leg(strings.NewReader("\x06")) // broke inside a frame
	names := f.name()
	<-gone.ahead
	f.leg(bytes.NewReader(AppendFrame(nil, FrameSeq, append(make([]byte, 8), hello...))))
	select {
	case name := <-names:
		if name != "site.example" {
			t.Fatalf("name %q", name)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no name")
	}
}

// The pieces of a hello may come on different legs, and the leg with one of
// them may be gone before the other has come.
func TestHelloAcrossLegs(t *testing.T) {
	bondsGone(t)
	shortByName(t, 20*time.Millisecond, 5*time.Second)
	hello := helloFor(t, "site.example")
	s := byNameServer(&byNameTargets{open: map[string]func(context.Context) (net.Conn, error){
		deadAddr: silent, "site.example.:443": echoes("site", len(hello)),
	}})
	sid := [SessionIDLen]byte{8, byte(byNameSid.Add(1))}
	body, _ := AppendJoin(nil, sid, JoinCreate, NetTCP, deadAddr)
	answer := make(chan []byte, 1)
	leg := func(off int, p []byte, stay bool) {
		upR, upW := io.Pipe()
		downR, downW := io.Pipe()
		done := make(chan struct{})
		go func() { s.join("byname", "t", body, upR, downW, nil); upR.Close(); downW.Close(); close(done) }()
		t.Cleanup(func() {
			if stay {
				upW.Write(CloseFrames(CloseOK))
			}
			upW.Close()
			downR.Close()
			<-done
		})
		go func() {
			for {
				typ, body, err := ReadFrame(downR, nil)
				if err != nil {
					return
				}
				if typ == FrameSeq && len(body) > 8 {
					select {
					case answer <- body[8:]:
					default:
					}
				}
			}
		}()
		upW.Write(AppendFrame(nil, FrameSeq, append(binary.BigEndian.AppendUint64(nil, uint64(off)), p...)))
		if !stay {
			upW.Close()
		}
	}
	leg(len(hello)-50, hello[len(hello)-50:], true)
	leg(0, hello[:100], false)
	time.Sleep(50 * time.Millisecond)
	leg(100, hello[100:len(hello)-50], true)
	select {
	case got := <-answer:
		if !bytes.HasPrefix(append([]byte("site:"), hello...), got) {
			t.Fatalf("got %q", got[:min(len(got), 20)])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
}

// What a client confirms of a flow is still put down to its entrance
// (whitezone.go) with the flow's start read through headReader.
func TestEntranceSeenThroughReadAhead(t *testing.T) {
	serve := map[string]func(s *Server, up io.ReadCloser, down io.Writer){
		"session": func(s *Server, up io.ReadCloser, down io.Writer) {
			s.tcpSession(context.Background(), deadAddr, sessKey{"ab12", SessionID{9}}, up, down, s.Metrics.stat("ab12"))
		},
		"bond": func(s *Server, up io.ReadCloser, down io.Writer) {
			sid := [SessionIDLen]byte{9, byte(byNameSid.Add(1))} // one that is over is not opened again
			body, _ := AppendJoin(nil, sid, JoinCreate, NetTCP, deadAddr)
			s.join("ab12", "t", body, up, down, s.Metrics.stat("ab12"))
		},
	}
	for name, f := range serve {
		t.Run(name, func(t *testing.T) {
			bondsGone(t)
			s := &Server{Metrics: NewMetrics(nil), ResumeGrace: time.Second}
			s.SetWhiteZone(WhiteZone{Mobile: map[netip.Prefix]bool{netip.MustParsePrefix("100.64.0.0/16"): true}})
			s.Dial = func(context.Context, string, string) (net.Conn, error) {
				a, b := net.Pipe()
				go b.Write(make([]byte, 2*whiteSeenDown))
				return a, nil
			}
			upR, upW := io.Pipe()
			downR, downW := io.Pipe()
			r := httptest.NewRequest("POST", "https://free.test/x", upR)
			r.Header.Set("X-Real-IP", "100.64.0.9")
			done := make(chan struct{})
			go func() { f(s, s.watchSeen(r, "ab12", r.Body), downW); downW.Close(); close(done) }()
			if name == "bond" {
				c := NewBond()
				go c.RunLeg(legPipe{downR, upW}, false)
				go io.Copy(io.Discard, c)
				for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
					if p, _ := s.WhiteSeen(time.Now()); len(p) > 0 { // a leg says what it got at its own pace
						break
					}
				}
				c.Close()
			} else {
				go io.Copy(io.Discard, downR)
				WriteFrame(upW, FrameFlowAck, AckBody(whiteSeenDown))
				WriteFrame(upW, FrameEnd, nil)
			}
			<-done
			if p, _ := s.WhiteSeen(time.Now()); len(p) != 1 {
				t.Fatalf("the client's free entrance was seen %d times, want 1", len(p))
			}
		})
	}
}

// Whatever a client sends first, looking for a name in it does not panic: that
// would take every flow of the server down.
func FuzzHeadName(f *testing.F) {
	a, b := net.Pipe()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: "site.example"}).Handshake() }()
	buf := make([]byte, 16<<10)
	n, err := b.Read(buf)
	if err != nil {
		f.Fatal(err)
	}
	b.Close()
	f.Add(buf[:n])
	f.Add([]byte{0x16, 3, 1, 0, 5, 1, 0, 0, 1, 0xff})
	f.Fuzz(func(t *testing.T, hello []byte) {
		HelloName(hello)
		startName(hello, hello)
		startName(AppendFrame(nil, FrameData, hello[:min(len(hello), MaxFrame)]))
	})
}
