package kilvater

import (
	"context"
	"errors"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Server is an HTTP handler that distinguishes tunnel clients from ordinary
// visitors by the _sid cookie. A valid cookie begins a framed tunnel session
// over the HTTP/2 stream; everything else gets the Decoy page, so a probe or
// a browser sees an ordinary website.
type Server struct {
	Verifier *Verifier
	Decoy    http.Handler
	Logger   *log.Logger

	// KeySeen, if set, is told of each request whose key is valid, before it
	// is served.
	KeySeen func(*http.Request)

	// AllowPrivate lets clients reach loopback, private, link-local and
	// other non-public addresses. Off by default: a key holder must not be
	// able to talk to the server's own local services or its LAN.
	AllowPrivate bool

	// Pad is how the server shapes the record sizes and timing it sends
	// downstream (PadMode). The zero value is PadModerate. It is one-sided:
	// an old client reads any mode the same way.
	Pad PadMode

	// Metrics, if set, counts traffic and health per key. nil disables it.
	Metrics *Metrics

	split splitTable // live split sessions by sid (split.go)

	white    atomic.Pointer[WhiteHosts]         // the metered entrances (whitemeter.go)
	zone     atomic.Pointer[WhiteZone]          // who they are for (whitezone.go)
	zoneOpen atomic.Pointer[map[WhitePair]bool] // who has a free way in
	seen     whiteSeen

	// SplitKeepalive is the quiet after which a split downlink sends a PAD,
	// by the request's Host; the entry "" is for every other host, and with
	// none it is 15 s. A CDN that drops a response its origin has left
	// quiet needs it under its limit: VK Cloud CDN resets the stream after
	// 10 s without a byte from the origin (measured 11.12).
	SplitKeepalive map[string]time.Duration

	// SplitSeen, if set, remembers served split sessions for every kilvaterd
	// of the host and across restarts (salt.go).
	SplitSeen *SeenDir

	// MaxBytesPerKey caps the total (up+down) payload bytes one key may carry
	// before its new streams are refused; MaxStreamsPerKey caps a key's
	// concurrent streams. Both are off at zero, both need Metrics set, and both
	// count v2 keys only (the shared v1 keys are one label for everyone). A
	// refused request gets the decoy, like a bad tag; a stream already running
	// is never cut.
	//
	// MaxBytesWindow, if set, makes MaxBytesPerKey a cap per period instead of
	// one for the life of the process: a key's count starts over once the
	// window that began with its first stream has passed. The counts live in
	// memory, so a restart starts every key's window anew.
	MaxBytesPerKey   int64
	MaxStreamsPerKey int64
	MaxBytesWindow   time.Duration
	// MaxStreamsV1 caps the concurrent streams of all v1 keys together (they
	// are one label); 0 is no limit. It keeps one shared key from taking every
	// connection of the proxy in front (KL-11).
	MaxStreamsV1 int64
	// BondMaxPerKey caps the bonds one key holds at once, legs or not; past it
	// the key's new bonds get CLOSE 2, as when the table is full. 0 is no
	// limit, and then one key may take the whole table (KL-02).
	BondMaxPerKey int

	// DenyDst are addresses clients may reach only on the ports in SelfPorts:
	// the server's own public addresses and those of its sister nodes. A
	// connection the server makes to its own address goes over the loopback,
	// past the firewall that hides its management ports from the internet,
	// and a sister node may let this one in by address. The public web ports
	// stay open, so a site hosted on the node still loads through the tunnel.
	DenyDst   []netip.Prefix
	SelfPorts []uint16
	// denyExtra is a second DenyDst list that may be swapped while serving
	// (SetDenyExtra): the fleet's addresses change, and a restart to learn a
	// new one would cut every tunnel.
	denyExtra atomic.Pointer[[]netip.Prefix]
	// DenyPorts are target ports no client may reach (25: a key must not turn
	// the node into a mail relay).
	DenyPorts []uint16

	// ResumeGrace is how long a TCP flow whose stream was lost waits for its
	// client to come back on another stream (resume.go). Zero turns resumption
	// off: the session option in OPEN is ignored and every flow ends with its
	// stream, as before. ResumeWindow is how many bytes from the target the
	// server holds per flow until the client confirms them (0: ServerResumeWindow
	// of the package). ResumeMaxKept and ResumeMaxBytes bound what waiting
	// flows may cost: past either, a flow that loses its stream is not kept.
	ResumeGrace    time.Duration
	ResumeWindow   int
	ResumeMaxKept  int64
	ResumeMaxBytes int64
	// ResumeMaxBytesPerKey caps the target bytes held unconfirmed for one key,
	// over all its flows, attached or waiting: past it the key's flows stop
	// reading their targets until the client confirms (TCP holds the targets
	// back, nothing is lost). ResumeMaxKeptPerKey caps one key's flows that
	// wait for their client; past it, its flow that loses a stream ends as
	// without resumption. 0 is no limit for either (KL-03, KL-04).
	ResumeMaxBytesPerKey int64
	ResumeMaxKeptPerKey  int64
	sess                 sessions

	// Dial, if set, reaches the clients' TCP targets instead of the checked
	// dialer (a test lab routing every name to its own site).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

var errForbiddenTarget = errors.New("kilvater: target address not allowed")

// cgnat is the shared address space of RFC 6598, which netip does not
// classify as private.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// special lists the ranges that are not the public internet but that netip
// does not classify (audit KL-06): "this network", reserved and broadcast,
// IETF protocol assignments, benchmarking, IPv4-compatible IPv6, NAT64, the
// discard prefix, Teredo, 6to4 and site-local IPv6. Through NAT64, 6to4 or
// Teredo an address of one of these could lead to a loopback or private IPv4
// address. The documentation ranges are left open: nothing routes them.
var special = func() []netip.Prefix {
	var ps []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4",
		"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32",
		"2002::/16", "fec0::/10",
	} {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}()

// publicOnly reports whether ip may be dialed when AllowPrivate is off.
func publicOnly(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || cgnat.Contains(ip) {
		return false
	}
	for _, p := range special {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// allowed reports whether the resolved address may be dialed.
func (s *Server) allowed(ap netip.AddrPort) bool {
	ip := ap.Addr().Unmap()
	if !s.AllowPrivate && !publicOnly(ip) {
		return false
	}
	for _, p := range s.DenyPorts {
		if ap.Port() == p {
			return false
		}
	}
	deny := s.DenyDst
	if extra := s.denyExtra.Load(); extra != nil {
		deny = append(deny[:len(deny):len(deny)], *extra...)
	}
	for _, pfx := range deny {
		if pfx.Contains(ip) {
			for _, p := range s.SelfPorts {
				if ap.Port() == p {
					return true
				}
			}
			return false
		}
	}
	return true
}

// SetDenyExtra replaces the reloadable part of the DenyDst list. It is safe
// to call while serving; streams already open are not touched.
func (s *Server) SetDenyExtra(list []netip.Prefix) {
	s.denyExtra.Store(&list)
}

// dialer checks the address actually dialed, after name resolution, so a
// hostname that resolves to a private or denied address is refused too.
func (s *Server) dialer() *net.Dialer {
	d := &net.Dialer{Timeout: 10 * time.Second}
	d.Control = func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !s.allowed(ap) {
			return errForbiddenTarget
		}
		return nil
	}
	return d
}

// closeCode is the CLOSE code for a dial that failed.
func closeCode(err error) byte {
	if errors.Is(err, errForbiddenTarget) {
		return CloseForbidden
	}
	return CloseDialFail
}

// openReadTimeout bounds how long the server waits for a client's OPEN frame
// after it has authenticated, so a client that never opens cannot hold a stream.
var openReadTimeout = 15 * time.Second

// openWait is how long this stream waits for OPEN: openReadTimeout give or
// take a third (10 to 20 s by default), so the end of a stream that never
// opens does not fall on the same second every time (audit KL-15).
func openWait() time.Duration {
	return openReadTimeout*2/3 + time.Duration(rand.Int64N(int64(openReadTimeout*2/3)+1))
}

func (s *Server) log(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(CookieName)
	if err != nil {
		s.Decoy.ServeHTTP(w, r) // an ordinary visitor, no tag at all
		return
	}
	n, id, why := s.Verifier.VerifyDetail(c.Value, r.URL.Path, time.Now())
	if n < 0 {
		s.Metrics.authFailKey(id, why) // a tag cookie was present but did not verify
		s.Decoy.ServeHTTP(w, r)
		return
	}
	if s.KeySeen != nil {
		s.KeySeen(r)
	}
	if kind, sid, seq := parseSplitPath(r.URL.Path); kind != splitNone {
		s.serveSplit(w, r, id, kind, sid, seq) // split.go
		return
	}
	ks, ok := s.admit(id, time.Now())
	if !ok {
		s.Metrics.limitReject()
		s.Decoy.ServeHTTP(w, r)
		return
	}
	defer s.Metrics.closeStream(ks)
	s.tunnel(w, r, ks, id.Label())
}

// admit counts a new stream for the key, unless the key has reached a
// configured per-key limit, in which case the stream is refused. The check of
// the stream limit and the count are one step, so streams arriving together
// cannot pass it between them. It never cuts a running stream.
func (s *Server) admit(id Identity, now time.Time) (*keyStat, bool) {
	if s.Metrics == nil {
		return nil, true
	}
	var maxStreams int64
	// The v1 keys share one label: a limit there would be everyone's.
	if id.V2 {
		if s.MaxBytesPerKey > 0 && s.Metrics.stat(id.Label()).windowBytes(now, s.MaxBytesWindow) >= s.MaxBytesPerKey {
			return nil, false
		}
		maxStreams = s.MaxStreamsPerKey
	} else {
		maxStreams = s.MaxStreamsV1
	}
	return s.Metrics.openStream(id.Label(), maxStreams)
}

func (s *Server) tunnel(w http.ResponseWriter, r *http.Request, ks *keyStat, label string) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	s.refuseOutOfZone(r, label)
	down := &flushed{w: w, f: fl}
	answer := func() io.Writer {
		w.WriteHeader(http.StatusOK)
		fl.Flush()
		return down
	}
	if !s.frames(r.Context(), r.Host, label, s.watchSeen(r, label, r.Body), answer, ks) {
		panic(http.ErrAbortHandler)
	}
}

// frames serves one tunnel stream once it is admitted: the OPEN (or JOIN)
// frame read from up, then the flow it asks for, its frames written to what
// answer returns. A POST stream (tunnel) and a split session (split.go) both
// end up here. answer sends the response's 200, at once or, for a key that may
// be refused this entrance, after the first frame has told what the stream is
// for: a client takes a 200 for the entrance's word that it serves, and a bond
// then keeps its datagrams on that leg. A nil answer ends the stream. frames
// reports false when the stream was refused: the handler then has to abort its
// response, because a clean end would pass for the target's own and the client
// would not try another path.
func (s *Server) frames(ctx context.Context, host, label string, up io.ReadCloser, answer func() io.Writer, ks *keyStat) bool {
	var down io.Writer
	begin := func() bool {
		if down = answer(); down == nil {
			return false
		}
		WritePad(down) // vary the size of the first record the client sees
		return true
	}
	held := ks != nil && ks.whiteOff.Load() && s.whiteHost(host, false)
	if held && !s.sess.anyWhite(label) && !bonds.anyWhite(label) {
		s.Metrics.whiteRefused.Add(1) // no flow of the key may come back here: no need to ask
		return false
	}
	if !held && !begin() {
		return true
	}
	f, ok := s.firstFrame(ctx, up)
	if !ok {
		return !held
	}
	join := f.typ == FrameJoin
	if r, ok := up.(*seenReader); ok {
		r.leg = join
	}
	if !s.carriedWhite(label, f) && s.whiteRefused(host, join, ks) {
		return false
	}
	if held && !begin() {
		return true
	}
	up, down = s.meterWhite(host, join, up, down, ks)
	if join {
		s.join(label, host, f.body, up, down, ks) // one leg of a bond (bond.go)
	} else {
		s.open(ctx, label, f.body, up, down, ks)
	}
	return true
}

// opened is a stream's first frame.
type opened struct {
	typ  byte
	body []byte
	err  error
}

// firstFrame reads the frame that says what the stream is for; false when none
// that does so came.
func (s *Server) firstFrame(ctx context.Context, up io.Reader) (opened, bool) {
	// Read the OPEN frame, but never let a client that authenticated yet never
	// opens hold the stream: bound the wait. Returning resets the stream, which
	// unblocks the read goroutine.
	ch := make(chan opened, 1)
	go func() {
		var buf []byte
		typ, body, err := ReadFrame(up, buf)
		ch <- opened{typ, body, err}
	}()
	var f opened
	select {
	case f = <-ch:
	case <-time.After(openWait()):
		s.Metrics.openTimeout()
		return f, false
	case <-ctx.Done():
		return f, false
	}
	return f, f.err == nil && (f.typ == FrameJoin || f.typ == FrameOpen && len(f.body) >= 2)
}

// open serves the flow an OPEN frame asks for.
func (s *Server) open(ctx context.Context, label string, body []byte, up io.ReadCloser, down io.Writer, ks *keyStat) {
	if body[0] == NetResume {
		s.resume(ctx, body[1:], label, up, down, ks)
		return
	}
	addr, rest, err := ParseAddr(body[1:])
	if err != nil {
		return
	}

	switch body[0] {
	case NetTCP:
		if sid, ok := ParseSessionExt(rest); ok && s.ResumeGrace > 0 {
			s.tcpSession(ctx, addr, sessKey{label, sid}, up, down, ks)
			return
		}
		s.tcp(ctx, addr, up, down, ks)
	case NetUDP:
		s.udp(ctx, addr, up, down, ks)
	default:
		down.Write(CloseFrames(1))
	}
}

// tcpSession is tcp for a client that asked for a resumable flow: the
// connection to the target belongs to a session, not to this stream.
func (s *Server) tcpSession(ctx context.Context, addr string, key sessKey, up io.Reader, down io.Writer, ks *keyStat) {
	dial := s.dialer().DialContext
	if s.Dial != nil {
		dial = s.Dial
	}
	// Said before the dial, so the client knows at once that the server keeps
	// count and need not guess while the target is slow to answer.
	writeAckPad(down, 0)
	remote, err := dial(ctx, "tcp", addr)
	if err != nil {
		s.log("dial %s: %v", addr, err)
		s.Metrics.dialFailed(err)
		down.Write(CloseFrames(closeCode(err)))
		return
	}
	se := s.sess.add(key, remote, s.resumeWindow(), s.ResumeMaxBytesPerKey)
	if isMetered(up) {
		s.sess.markWhite(se)
	}
	gen, upDone, err := se.attach(0)
	if err != nil {
		se.close()
		return
	}
	s.serve(ctx, se, gen, 0, upDone, up, down, ks)
}

// resume continues a session on a new stream. A session only ever answers the
// key that opened it.
func (s *Server) resume(ctx context.Context, body []byte, label string, up io.Reader, down io.Writer, ks *keyStat) {
	if len(body) < SessionIDLen+8 {
		down.Write(CloseFrames(CloseGone))
		return
	}
	var sid SessionID
	copy(sid[:], body)
	from, _ := ParseAck(body[SessionIDLen:])
	se := s.sess.get(sessKey{label, sid})
	if se == nil {
		s.sess.gone.Add(1)
		down.Write(CloseFrames(CloseGone))
		return
	}
	gen, upDone, err := se.attach(from)
	if err != nil {
		s.sess.gone.Add(1)
		down.Write(CloseFrames(CloseGone))
		return
	}
	if isMetered(up) {
		s.sess.markWhite(se)
	}
	s.sess.resumed.Add(1)
	s.serve(ctx, se, gen, from, upDone, up, down, ks)
}

func (s *Server) tcp(ctx context.Context, addr string, up io.Reader, down io.Writer, ks *keyStat) {
	dial := s.dialer().DialContext
	if s.Dial != nil {
		dial = s.Dial
	}
	remote, err := dial(ctx, "tcp", addr)
	if err != nil {
		s.log("dial %s: %v", addr, err)
		s.Metrics.dialFailed(err)
		down.Write(CloseFrames(closeCode(err)))
		return
	}
	defer remote.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// When the stream goes away (client reset, or the request context ended),
	// close the remote so the downstream reader cannot block on it forever.
	go func() {
		<-ctx.Done()
		remote.Close()
	}()

	// The downstream direction is shaped: DATA is split into a web-like spread
	// of sizes instead of a run of 16 KiB records, with PAD mixed in (shape.go).
	sh := NewShaper(down, s.Pad)
	defer sh.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	upDone := make(chan struct{})     // the client's side has ended
	downClosed := make(chan struct{}) // the target's side has ended, CLOSE sent
	upMoved := make(chan struct{}, 1) // the client has sent payload
	var upReset atomic.Bool           // a reset is told once, and the write has had it

	// After the CLOSE, the client has a while to end its side, counted from
	// its last payload: a target may end its side first and go on reading. One that never
	// does would hold the stream, and a place in its key's stream limit, for
	// as long as its connection lives.
	go func() {
		select {
		case <-downClosed:
			cutUpAfter(func() {
				closeBody(up)
				cancel() // a write to a target that takes nothing ends too
			}, time.Duration(closeEndWait.Load()), upMoved, upDone)
		case <-upDone:
		}
	}()

	go func() {
		defer wg.Done()
		defer close(upDone)
		defer closeWrite(remote)
		var buf []byte
		broke := false // the target takes nothing more; what it said before that is still on its way down
		for {
			typ, body, err := ReadFrame(up, buf)
			if err != nil {
				cancel()
				return
			}
			buf = body[:0]
			switch typ {
			case FrameData:
				if !broke {
					ks.noteTorrent(body)
					if _, err := remote.Write(body); err != nil {
						broke = true
						upReset.Store(!afterFin(err))
					}
				}
				ks.addUp(ctx, len(body))
				if broke {
					continue // goes nowhere, and does not put off the cut
				}
				noteMoved(upMoved)
			case FramePad:
			case FrameClose:
				return
			default:
				if typ > FrameClose {
					continue // a frame type from a newer client: skip it, like PAD
				}
				cancel()
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		p := make([]byte, 32*1024)
		for {
			n, err := remote.Read(p)
			if n > 0 {
				if werr := sh.WriteData(p[:n]); werr != nil {
					cancel()
					return
				}
				ks.addDown(ctx, n)
			}
			if err != nil {
				sh.Close() // stop idle PAD so CLOSE is the last frame
				code := endCode(err)
				if upReset.Load() {
					code = CloseReset
				}
				down.Write(CloseFrames(code))
				close(downClosed)
				if err != io.EOF {
					cancel()
				}
				return // at EOF the target may still read: the client's side goes on
			}
		}
	}()

	wg.Wait()
}

// closeEndWait is how long a stream waits, once the target's side has ended
// and the CLOSE has gone out, for the client to end its own side. A client that
// does not is cut: without it the handler waits on the request body for as
// long as the connection lives, and such streams fill the key's stream limit
// until the node refuses the key (05.12.2026: 512 of them on ams1).
// It is atomic because the tests shorten it while flows of an earlier test end.
var closeEndWait = waitVar(30 * time.Second)

// waitVar is a wait a test may shorten while flows of another still run.
func waitVar(d time.Duration) *atomic.Int64 {
	v := new(atomic.Int64)
	v.Store(int64(d))
	return v
}

// noteMoved tells a waiting cutUpAfter that the client has sent payload.
func noteMoved(moved chan<- struct{}) {
	select {
	case moved <- struct{}{}:
	default:
	}
}

// closeBody closes a request body, which ends a read blocked on it, so the
// stream's handler returns.
func closeBody(up io.Reader) {
	if c, ok := up.(io.Closer); ok {
		c.Close()
	}
}

// cutUpAfter calls cut once nothing has come on moved for wait, unless stop is
// closed first.
func cutUpAfter(cut func(), wait time.Duration, moved, stop <-chan struct{}) {
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			cut()
			return
		case <-moved:
			t.Reset(wait)
		case <-stop:
			return
		}
	}
}

// udpAssocIdle ends a UDP association the server has heard nothing on, either
// way, for this long, so an association whose client vanished frees its socket.
var udpAssocIdle = 2 * time.Minute

// udp carries one UDP association. OPEN names a single target (NetUDP), and a
// connected UDP socket to it does double duty: it binds the association to that
// one target (one stream = one association) and gives UDP the very same
// public-address check as TCP, since s.dialer's Control runs on the resolved
// address here too. Each datagram is its own frame, so message boundaries are
// kept across the tunnel; the shaper, which reshapes a byte stream, is not used.
func (s *Server) udp(ctx context.Context, addr string, up io.Reader, down io.Writer, ks *keyStat) {
	dial := s.dialer().DialContext
	if s.Dial != nil {
		dial = s.Dial
	}
	remote, err := dial(ctx, "udp", addr)
	if err != nil {
		s.log("dial udp %s: %v", addr, err)
		s.Metrics.dialFailed(err)
		down.Write(CloseFrames(closeCode(err)))
		return
	}
	defer remote.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// When the association ends from either side, close the socket so the
	// reader below cannot block on it forever, and the client's side with
	// it: UDP has no half-close, and a client gone quiet behind a dead NAT
	// would otherwise hold the stream after the idle limit (KV-08).
	go func() {
		<-ctx.Done()
		remote.Close()
		if c, ok := up.(io.Closer); ok {
			c.Close()
		}
	}()

	// Reclaim an association that has gone quiet both ways; reset on traffic.
	idle := time.AfterFunc(udpAssocIdle, cancel)
	defer idle.Stop()

	var wg sync.WaitGroup
	wg.Add(2)

	// Up: one datagram frame from the client is one datagram to the target.
	go func() {
		defer wg.Done()
		var buf []byte
		for {
			typ, body, err := ReadFrame(up, buf)
			if err != nil {
				cancel()
				return
			}
			buf = body[:0]
			switch typ {
			case FrameDgram:
				idle.Reset(udpAssocIdle)
				if _, err := remote.Write(body); err != nil {
					cancel()
					return
				}
				ks.addUp(ctx, len(body))
			case FramePad:
			case FrameClose:
				cancel() // UDP has no half-close: end both ways
				return
			default:
				if typ > FrameClose {
					continue // a frame type from a newer client: skip it, like PAD
				}
				cancel()
				return
			}
		}
	}()

	// Down: each datagram from the target is one frame back. A datagram too
	// large to frame is dropped here, as any UDP datagram may be dropped.
	go func() {
		defer wg.Done()
		p := make([]byte, 64<<10) // read a whole datagram so none is truncated
		for {
			n, err := remote.Read(p)
			if n > 0 {
				idle.Reset(udpAssocIdle)
				if n <= MaxFrame {
					if werr := WriteFrame(down, FrameDgram, p[:n]); werr != nil {
						cancel()
						return
					}
					ks.addDown(ctx, n)
				}
			}
			if err != nil {
				down.Write(CloseFrames(0))
				cancel()
				return
			}
		}
	}()

	wg.Wait()
}

func closeWrite(c net.Conn) {
	type halfCloser interface{ CloseWrite() error }
	if hc, ok := c.(halfCloser); ok {
		hc.CloseWrite()
	}
}

type flushed struct {
	w http.ResponseWriter
	f http.Flusher
}

func (fw *flushed) Write(p []byte) (int, error) {
	n, err := fw.w.Write(p)
	fw.f.Flush()
	return n, err
}
