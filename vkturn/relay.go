package vkturn

// relayConn spreads one KCP conversation over several TURN relay
// allocations (channels); the server gathers it back.

import (
	"context"
	"crypto/rand"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/turn/v5"
)

type channel struct {
	creds    Creds
	underlay net.PacketConn
	client   *turn.Client
	relay    net.PacketConn
	st       *Stream
	wmu      sync.Mutex // one sender at a time: st's seq/ts and the wire order (FV-012)
	pace     *pacer
	weight   float64 // its share of a light load, see pick
	sent     atomic.Int64
	recv     atomic.Int64
	errs     atomic.Int32 // writes failed in a row
	dead     atomic.Bool  // errs hit deadAfter: the allocation is gone
	lastRecv atomic.Int64 // unix nanos of the last frame of our session; born at open
}

// deadAfter failed writes in a row retire a channel; one failure may be a
// transient socket error.
const deadAfter = 5

// A relay allocation can die without a write failing: VK drops it, the
// carrier's NAT moves the phone's port, the refresh is refused. The server
// then stops hearing the channel and stops answering on it, so silence is the
// sign. Once the server is known to echo keepalives (each channel then hears
// it every 5 s), a channel silent for chanSilent while another one hears the
// server is replaced; when no channel has heard anything for stallAfter, all of them are
// (smux gives up after 40 s, so the session survives that). Past giveUp the
// relays are lost and the session closes so the owner opens a new one.
// Variables only so tests can run them fast.
var (
	healEvery  = 2 * time.Second
	chanSilent = 20 * time.Second
	fresh      = 15 * time.Second
	stallAfter = 15 * time.Second
	giveUp     = 40 * time.Second
	retryFirst = 15 * time.Second
	retryMax   = 5 * time.Minute
)

// slot is one creds entry and the channel it carries, if any.
// timings are the heal knobs, copied into each conn when it opens.
type timings struct {
	every, silent, fresh, stall, giveUp, retryFirst, retryMax time.Duration
	ka, kaJitter, kaAfterProbe                                time.Duration
}

func curTimings() timings {
	return timings{healEvery, chanSilent, fresh, stallAfter, giveUp, retryFirst, retryMax, kaEvery, kaJitter, kaAfterProbe}
}

type slot struct {
	creds   Creds
	fixing  bool
	nextTry time.Time
	backoff time.Duration
}

// relayConn is a net.PacketConn whose writes go out over the channels.
// The address arguments are ignored: there is only one peer, the server.
type relayConn struct {
	sealer *Sealer
	sid    SessionID
	server *net.UDPAddr
	bits   int
	chans  atomic.Pointer[[]*channel] // one per slot, nil while the slot has none; replaced, never edited
	mu     sync.Mutex                 // guards slots and swapping chans
	slots  []*slot
	heard  atomic.Int64 // unix nanos of the last frame on any channel
	in     chan []byte
	done   chan struct{}
	once   sync.Once
	rr     atomic.Uint32
	heals  atomic.Int32
	echo   atomic.Bool // the server answers keepalives
	pad    atomic.Bool // and reads RTP padding: it answered a padded keepalive in kind
	tm     timings
}

// The channels of one session are not opened in one burst (W-002): the first
// at once, each next one openGap after the one before. The session starts on
// the first that comes up and the rest join it as they do. A variable so
// tests can run without the wait.
var openGap = func() time.Duration { return 250*time.Millisecond + mrand.N(650*time.Millisecond) }

type opened struct {
	i   int
	ch  *channel
	err error
}

// dialRelays opens one channel per creds entry; channels that fail are
// skipped. It gives up when ctx ends, and channels that come up after that
// are closed.
func dialRelays(ctx context.Context, server string, psk []byte, creds []Creds, bitsPerChan int) (*relayConn, error) {
	srv, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return nil, err
	}
	sealer, err := NewSealer(psk)
	if err != nil {
		return nil, err
	}
	c := &relayConn{sealer: sealer, server: srv, bits: bitsPerChan, in: make(chan []byte, 4096), done: make(chan struct{}), tm: curTimings()}
	rand.Read(c.sid[:])
	none := make([]*channel, len(creds))
	c.chans.Store(&none)
	for _, cr := range creds {
		c.slots = append(c.slots, &slot{creds: cr, backoff: c.tm.retryFirst, fixing: true})
	}
	res := make(chan opened, len(creds))
	gaps := make([]time.Duration, len(creds))
	for i := 1; i < len(gaps); i++ {
		gaps[i] = openGap()
	}
	go func() {
		for i, cr := range creds {
			if gaps[i] > 0 {
				t := time.NewTimer(gaps[i])
				select {
				case <-t.C:
				case <-c.done:
					t.Stop()
				}
			}
			if c.closed() {
				res <- opened{i: i, err: net.ErrClosed}
				continue
			}
			go func() {
				ch, err := openChannel(cr, srv, bitsPerChan)
				res <- opened{i, ch, err}
			}()
		}
	}()
	// Say why when none comes up: a quota the relay answers with (486), a
	// credential it no longer takes (401), or no answer at all read very
	// differently.
	var firstErr error
	for left := len(creds); left > 0; left-- {
		select {
		case r := <-res:
			if !c.join(r) {
				if firstErr == nil {
					firstErr = r.err
				}
				continue
			}
			c.heard.Store(time.Now().UnixNano())
			go func(left int) {
				for ; left > 0; left-- {
					c.join(<-res)
				}
			}(left - 1)
			go c.heal()
			return c, nil
		case <-ctx.Done():
			c.Close()
			go func(left int) {
				for ; left > 0; left-- {
					c.join(<-res)
				}
			}(left)
			return nil, ctx.Err()
		}
	}
	c.Close()
	return nil, fmt.Errorf("vkturn: no relay allocation came up: %w", firstErr)
}

// join puts a channel the session was opened with into its slot and reports
// whether it did. One that failed is left to heal, as a channel that died is;
// one that comes up after the session closed is given back.
func (c *relayConn) join(r opened) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	sl := c.slots[r.i]
	sl.fixing = false
	if c.closed() {
		if r.ch != nil {
			r.ch.close()
		}
		return false
	}
	if r.err != nil {
		sl.nextTry = time.Now().Add(c.tm.retryFirst)
		return false
	}
	next := append([]*channel(nil), *c.chans.Load()...)
	next[r.i] = r.ch
	c.chans.Store(&next)
	c.start(r.ch)
	return true
}

func (c *relayConn) start(ch *channel) {
	go c.readLoop(ch)
	go c.keepalive(ch)
}

// heal replaces the channels that died or went silent, keeping the session
// (the server keys it on sid, not on a relay address), and closes the
// session once nothing has been heard for giveUp.
func (c *relayConn) heal() {
	t := time.NewTicker(c.tm.every)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
		}
		now := time.Now()
		heard := time.Unix(0, c.heard.Load())
		if now.Sub(heard) > c.tm.giveUp {
			c.Close()
			return
		}
		stalled := now.Sub(heard) > c.tm.stall
		chans := *c.chans.Load()
		for i, ch := range chans {
			switch {
			case ch == nil, ch.dead.Load():
			case stalled && now.Sub(time.Unix(0, ch.lastRecv.Load())) > c.tm.stall:
			case c.echo.Load() && now.Sub(heard) < c.tm.fresh && now.Sub(time.Unix(0, ch.lastRecv.Load())) > c.tm.silent:
			default:
				continue
			}
			c.fix(i, now)
		}
	}
}

// fix opens a new channel for slot i and swaps it in, make before break.
// A slot whose open fails waits longer each time, so creds VK no longer
// takes do not hammer the relays.
func (c *relayConn) fix(i int, now time.Time) {
	c.mu.Lock()
	sl := c.slots[i]
	if sl.fixing || now.Before(sl.nextTry) {
		c.mu.Unlock()
		return
	}
	sl.fixing = true
	c.mu.Unlock()
	go func() {
		ch, err := openChannel(sl.creds, c.server, c.bits)
		c.mu.Lock()
		defer c.mu.Unlock()
		sl.fixing = false
		select {
		case <-c.done:
			if ch != nil {
				ch.close()
			}
			return
		default:
		}
		if err != nil {
			sl.nextTry = time.Now().Add(sl.backoff)
			if sl.backoff *= 2; sl.backoff > c.tm.retryMax {
				sl.backoff = c.tm.retryMax
			}
			return
		}
		// A fresh channel gets a full chanSilent before it can be judged.
		sl.backoff, sl.nextTry = c.tm.retryFirst, time.Now().Add(c.tm.stall)
		old := *c.chans.Load()
		next := append([]*channel(nil), old...)
		next[i] = ch
		c.chans.Store(&next)
		c.heals.Add(1)
		c.start(ch)
		if old[i] != nil {
			old[i].close()
		}
	}()
}

// ListenPacket opens a channel's UDP socket. wire replaces it with one that
// applies wire.SocketControl, so the socket is protected on Android and pinned
// to the physical interface on the desktop instead of looping into the tunnel
// (FV-011); vkturn cannot import wire itself.
var ListenPacket = func() (net.PacketConn, error) {
	return net.ListenPacket("udp4", "0.0.0.0:0")
}

func openChannel(cr Creds, srv *net.UDPAddr, bits int) (*channel, error) {
	pc, err := ListenPacket()
	if err != nil {
		return nil, err
	}
	cl, err := turn.NewClient(&turn.ClientConfig{STUNServerAddr: cr.Address, TURNServerAddr: cr.Address,
		Username: cr.Username, Password: cr.Password, Conn: pc})
	if err != nil {
		pc.Close()
		return nil, err
	}
	if err := cl.Listen(); err != nil {
		cl.Close()
		pc.Close()
		return nil, err
	}
	relay, err := cl.Allocate()
	if err != nil {
		cl.Close()
		pc.Close()
		return nil, err
	}
	if err := cl.CreatePermission(srv); err != nil {
		relay.Close()
		cl.Close()
		pc.Close()
		return nil, err
	}
	ch := &channel{creds: cr, underlay: pc, client: cl, relay: relay, st: NewStream(), pace: newPacer(bits),
		weight: 0.5 + 0.5*mrand.Float64()}
	ch.lastRecv.Store(time.Now().UnixNano())
	return ch, nil
}

func (ch *channel) close() {
	ch.relay.Close()
	ch.client.Close()
	ch.underlay.Close()
}

// Channels reports how many relay allocations carry the session.
func (c *relayConn) Channels() int {
	n := 0
	for _, ch := range *c.chans.Load() {
		if ch != nil && !ch.dead.Load() {
			n++
		}
	}
	return n
}

// Heals reports how many channels were replaced.
func (c *relayConn) Heals() int { return int(c.heals.Load()) }

// Stats returns bytes sent and received per slot, in creds order.
func (c *relayConn) Stats() (sent, recv []int64) {
	for _, ch := range *c.chans.Load() {
		var s, r int64
		if ch != nil {
			s, r = ch.sent.Load(), ch.recv.Load()
		}
		sent = append(sent, s)
		recv = append(recv, r)
	}
	return
}

func (c *relayConn) send(ch *channel, payload []byte) error {
	return c.sendPkt(ch, payload, false)
}

// sendPkt is send; pad adds RTP padding, which only a server since W-010
// reads.
func (c *relayConn) sendPkt(ch *channel, payload []byte, pad bool) error {
	n := len(payload) + Overhead
	ch.pace.take(n) // outside wmu: a paced sender must not hold up the others' lock
	ch.wmu.Lock()
	var pkt []byte
	if pad {
		pkt = c.sealer.SealPad(make([]byte, 0, n+MaxPad), ch.st, c.sid, payload)
	} else {
		pkt = c.sealer.Seal(make([]byte, 0, n), ch.st, c.sid, payload)
	}
	_, err := ch.relay.WriteTo(pkt, c.server)
	ch.wmu.Unlock()
	ch.sent.Add(int64(len(pkt)))
	if err == nil {
		ch.errs.Store(0)
	} else if ch.errs.Add(1) >= deadAfter {
		ch.dead.Store(true) // heal replaces it, or closes the session
	}
	return err
}

func (c *relayConn) readLoop(ch *channel) {
	buf := make([]byte, 2048)
	for {
		n, _, err := ch.relay.ReadFrom(buf)
		if err != nil {
			return
		}
		ch.recv.Add(int64(n))
		sid, payload, padded, err := c.sealer.OpenPad(buf[:n])
		if err != nil || sid != c.sid {
			continue
		}
		if padded {
			c.pad.Store(true)
		}
		now := time.Now().UnixNano()
		ch.lastRecv.Store(now)
		c.heard.Store(now)
		if len(payload) == 0 {
			c.echo.Store(true)
			continue
		}
		select {
		case c.in <- append([]byte(nil), payload...):
		default:
		}
	}
}

// kaEvery is the mean keepalive interval and kaJitter how far one may fall
// to either side of it (W-002: an idle channel is not a packet every 5.0 s).
// The longest stays well under the server's peerIdle (15 s) and chanSilent.
// padProbe: until the server is known to read RTP padding, this keepalive of
// a channel and every padProbe-th after it goes out padded. A server since
// W-010 answers it padded, and from then on every keepalive of the session is
// padded, each of its own size; an older server drops it (the frame does not
// open), so the next plain one follows after kaAfterProbe.
var (
	kaEvery      = 5 * time.Second
	kaJitter     = 1500 * time.Millisecond
	kaAfterProbe = 2 * time.Second
)

const padProbe = 12

// keepalive lets the server learn every channel's relay address and keeps
// it fresh even while the session is idle.
func (c *relayConn) keepalive(ch *channel) {
	t := time.NewTimer(0)
	defer t.Stop()
	<-t.C
	for i := 0; ; i++ {
		pad := c.pad.Load()
		probe := !pad && c.echo.Load() && i%padProbe == 2
		if c.sendPkt(ch, nil, pad || probe) != nil {
			return
		}
		wait := c.tm.ka - c.tm.kaJitter + mrand.N(2*c.tm.kaJitter)
		if probe {
			wait = c.tm.kaAfterProbe + mrand.N(c.tm.kaAfterProbe/2)
		}
		t.Reset(wait)
		select {
		case <-c.done:
			return
		case <-t.C:
		}
	}
}

// pick returns a channel with pacing room for a datagram, drawn by the
// channels' weights, so the load is not split evenly (W-002: a call's streams
// do not run at one rate) and yet no channel is left out: one that died
// silently takes only its share of the datagrams until heal replaces it.
// One the server has not been heard on for a third of chanSilent, while it
// was on another, sits the draw out, so the loss heal has yet to see is not
// the dead channel's whole share. When none has room it is the one with the
// most, so at full load every channel still carries all its pacing allows.
func (c *relayConn) pick() *channel {
	chans := *c.chans.Load()
	start := int(c.rr.Add(1))
	var best, any *channel
	var room [16]*channel
	n, sum, bestLevel := 0, 0.0, 0.0
	quiet := c.heard.Load() - int64(c.tm.silent/3)
	for i := 0; i < len(chans); i++ {
		ch := chans[(start+i)%len(chans)]
		if ch == nil {
			continue
		}
		if any == nil {
			any = ch
		}
		if ch.dead.Load() {
			continue
		}
		l := ch.pace.level()
		if best == nil || l > bestLevel {
			best, bestLevel = ch, l
		}
		if l >= pickRoom && ch.weight > 0 && n < len(room) && ch.lastRecv.Load() >= quiet {
			room[n] = ch
			n++
			sum += ch.weight
		}
	}
	if n == 1 {
		return room[0]
	}
	if n > 1 {
		x := mrand.Float64() * sum
		for _, ch := range room[:n] {
			if x -= ch.weight; x < 0 {
				return ch
			}
		}
	}
	if best == nil {
		best = any
	}
	return best
}

// pickRoom is the pacing room, in bytes, that makes a channel a candidate
// for the weighted draw: a full datagram and its overhead.
const pickRoom = mtu + Overhead + 64

// WriteTo sends one KCP datagram. A send that fails is a lost datagram, which
// KCP resends, never an error: kcp keeps the first write error it gets and
// fails every later write with it, so one blink of the network (a phone
// changing networks, sendto refused) would kill the session for good while
// heal brings fresh channels up under it. send counts the failure, and the
// channel is retired at deadAfter; once nothing is heard for giveUp the
// session closes as before.
func (c *relayConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if c.closed() {
		return 0, net.ErrClosed
	}
	ch := c.pick()
	if ch == nil {
		return len(p), nil // every slot is empty while heal opens new channels: lost, like a failed send
	}
	c.send(ch, p)
	return len(p), nil
}

func (c *relayConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case b := <-c.in:
		return copy(p, b), c.server, nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}

func (c *relayConn) closed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (c *relayConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		close(c.done)
		for _, ch := range *c.chans.Load() {
			if ch != nil {
				ch.close()
			}
		}
		c.mu.Unlock()
	})
	return nil
}

func (c *relayConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *relayConn) SetDeadline(time.Time) error      { return nil }
func (c *relayConn) SetReadDeadline(time.Time) error  { return nil }
func (c *relayConn) SetWriteDeadline(time.Time) error { return nil }
