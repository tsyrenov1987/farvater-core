package kilvater

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	mrand "math/rand/v2"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A bond carries one TCP flow over several tunnel streams ("legs") at once,
// each through its own route to the same server: one through a CDN relay in
// the country, one through VK's call relays, and so on. Neither route alone is
// fast enough on a whitelisted mobile network; together they add up. Every leg
// is an ordinary kilvater stream; its first frame is JOIN instead of OPEN.
//
// The byte stream each way is cut into chunks, each sent as SEQ with its
// offset. A leg takes the next chunk when it has room (pull scheduling), so a
// fast leg carries more. The receiver puts chunks back in order and answers
// with ACK: how far it has received in order (the sender forgets everything
// below) and how far the far end has read (the window). A chunk on a leg that
// died is sent again on another; a chunk holding up the order for too long is
// sent again on a second leg (hedging), and the copy that arrives last is
// dropped. FIN gives the final offset of a direction.
//
// An ACK may also carry [leg]: how many payload bytes of SEQ the far end has
// read off the leg the ACK travels on. With it the sender knows what each leg
// itself delivered, whatever is still missing in between, so it measures each
// route's own speed and delay, keeps no more on a route than it needs, and
// sees at once a route that stopped delivering. An end that does not send it
// is served the old way, by the in-order point alone.
//
// Frames (after the 4-byte frame header):
//
//	JOIN  [session id 16][flags 1][network 1][addr]  first frame of a leg
//	SEQ   [offset 8][payload]
//	ACK   [received in order 8][read 8]([leg 8])
//	FIN   [final offset 8]
//	CLOSE [code 1]  0: the bond is done; else it failed
//
// A server that knows no bonds drops a stream whose first frame is not OPEN,
// so against it a bond simply fails and the client uses its other paths.
const (
	FrameJoin byte = 6
	FrameSeq  byte = 7
	FrameAck  byte = 8
	FrameFin  byte = 9
)

// JoinCreate in a JOIN's flags lets the leg start the bond when the server
// has none under its id. A leg that rejoins a running bond leaves it unset, so
// a server that lost the bond (a restart) refuses it instead of starting the
// flow over from the middle.
const JoinCreate byte = 1

// JoinSpare in a JOIN's flags marks a leg whose route is to be spared (a
// narrow shared port, as the CDN relay's): each end gives it new chunks only
// while no other leg has room for them, so a flow the other legs can carry
// alone leaves it nearly idle, and a flow that fills them still gets the sum.
// It still carries copies of a held-up head and what a dead leg dropped. An
// end that does not know the flag treats the leg as any other.
const JoinSpare byte = 2

// JoinFrames is a leg's first record: the JOIN and a PAD of a random size
// after it (the server reads the JOIN first; a bond's reader skips PAD).
func JoinFrames(join []byte) []byte {
	var n [1]byte
	rand.Read(n[:])
	b := AppendFrame(make([]byte, 0, len(join)+300), FrameJoin, join)
	return AppendFrame(b, FramePad, make([]byte, 24+int(n[0])))
}

// SessionIDLen is the length of a bond's id.
const SessionIDLen = 16

var (
	errBondClosed = errors.New("kilvater: bond closed")
	// ErrBondFailed is the far end ending the bond with an error.
	ErrBondFailed = errors.New("kilvater: bond failed at the far end")
)

// Tuning. A var so tests can shrink the times.
var (
	bondWindow = 1 << 20 // unread bytes one side may have in flight
	// The payload of one SEQ. A full SEQ frame, sealed for a split leg, is
	// one sealed record of 16 KiB, and on any leg one HTTP/2 DATA frame: at
	// MaxFrame-8 the frame was 16388 bytes on the wire, and every chunk of a
	// bulk flow went as a full record and a 4-byte one after it (KV-07).
	bondChunk      = MaxFrame - 8 - 4 - 2 - sealOverhead
	bondRecMax     = MaxFrame - 2 - sealOverhead // what a leg writes at once: one sealed record, never a tail after it
	bondHedgeAfter = 400 * time.Millisecond
	bondTick       = 20 * time.Millisecond
	bondIdleTick   = 2 * time.Second // the tick of a bond with nothing in flight: a kick wakes it sooner
	bondRateEvery  = 250 * time.Millisecond
	bondLegCapMin  = 64 << 10
	bondLegCapInit = 256 << 10
	bondLegQueue   = 600 * time.Millisecond // a leg's cap is this much of its delivery rate
	// An ACK goes when a leg has brought bondAckEvery since the last one, or
	// at a tick bondAckGap after it; the window opening and a leg's first
	// frame still answer at once. At a tick each, a download sent one small
	// record up for every 20-30 KB down (capture 04.12.2026, KT-002: 54-byte
	// records were 73-95 % of the records up); a browser's h2 sends a few
	// WINDOW_UPDATEs per megabyte. The sender hedges after bondHedgeAfter and
	// sizes a leg from bondRateEvery of ACKs, both well above the gap.
	bondAckEvery   = 128 << 10
	bondAckGap     = 80 * time.Millisecond
	bondMinRTTCap  = time.Minute // the least delay of a leg is not forgotten past this
	bondCloseGrace = 2 * time.Second
	bondWriteHeld  = 10 * time.Millisecond // a write longer than this is one the route holds back
	bondLateShare  = 0.75                  // of the window the others may fill before a leg's chunk arrives
	// A leg whose oldest chunk holds up the flow for this long (or for twice
	// its usual delay, if that is longer) is taken to have stalled: everything
	// on it goes out on the others and it rests, longer each time it stalls.
	bondStallMin  = 700 * time.Millisecond
	bondRestFirst = time.Second
	bondRestMax   = 8 * time.Second
	bondRestProbe = 300 * time.Millisecond
	bondIdlePad   = defaultIdlePad // a PadHeavy leg silent this long sends a small PAD
)

type bondChunkT struct {
	body     []byte // [offset 8][payload]: the SEQ body as sent
	off      uint64
	n        int
	leg      *bondLeg // the leg it was last given to (its bytes count there); nil when queued again
	hedgedAt time.Time
	sentAt   time.Time // when it was last given to a leg
	got      bool      // the far end has it (said by a leg's count)
}

func (c *bondChunkT) end() uint64 { return c.off + uint64(c.n) }

type bondLeg struct {
	rw       io.ReadWriteCloser
	inflight int
	cap      int
	acked    int // bytes released on this leg since the last rate update
	busy     bool
	spare    bool      // see JoinSpare
	writing  time.Time // since when its writer has been in a write; zero when it is not
	rate     float64   // bytes per second, smoothed
	ackDue   bool
	ackAt    time.Time // when this leg last carried an ACK
	finSent  bool
	dead     bool
	accepted bool // the far end answered on it
	done     chan struct{}
	delay    time.Duration // smoothed time from a chunk going out to the far end having it in order
	restTill time.Time     // a stalled leg takes no chunks until then
	rest     time.Duration // how long it rested last; 0 once it delivers again

	// per-leg counts (see ACK [leg])
	sent      uint64 // payload bytes of SEQ given to this leg
	rcvd      uint64 // payload bytes of SEQ read off this leg
	rcvdAcked uint64 // rcvd as last told the far end
	peerGot   uint64 // the far end's rcvd for this leg
	counts    bool   // the far end sends [leg]
	marks     []legMark
	minRTT    time.Duration
	restAt    time.Time // when it last began to rest
	probeAt   time.Time // a resting leg's last probe

	// what it did, for LegStats
	name   string
	since  time.Time
	rests  int    // times it was rested as stalled
	hedges int    // copies of a held-up head it carried
	retx   int    // chunks it carried again after another leg lost them
	end    string // why it ended (the first cause)

	pad    PadMode   // how its records are sized (bondRecord, cut)
	early  int       // SEQs still counted as the opening of a stream; the writer's own
	padDue bool      // an idle PAD is to go (PadHeavy)
	padAt  time.Time // since when it is
}

// cut is how much of a new chunk of n bytes the leg sends as one SEQ, 0 for
// all of it. A PadModerate or PadHeavy leg draws the size as a Shaper in its
// mode draws a DATA frame's, so a bulk flow over it is not a run of records
// all of the greatest size; PadSite keeps them full, as the server in front
// sends a file, and PadOff as v1 did. A small write that is still the opening
// of the flow stays whole: bondRecord pads it. The cut is made once, when the
// chunk is first sent: sent again, or on a second leg, it is the same chunk,
// because a reader keeps what waits out of order by where it starts.
func (l *bondLeg) cut(n int) int {
	var sz int
	switch l.pad {
	case PadModerate:
		sz = moderateChunk()
	case PadHeavy:
		sz = heavyChunk()
	default:
		return 0
	}
	if sz >= n || l.early > 0 && n <= earlyMax {
		return 0
	}
	return sz
}

// bondRecord is what a leg writes for one frame: the frame and, unless the
// mode is PadOff, a PAD after it in the same Write when the frame alone would
// give a size away (KV-07). A small SEQ among a leg's first earlyWrites
// carries what the opening of a flow carries (an inner ClientHello,
// ServerHello, Finished) and is padded as Shaper pads it — every SEQ uses
// the count up, as every write does a Shaper's, so a short tail deep in a
// bulk flow is not taken for an opening; an ACK is 28 bytes and a FIN 12,
// always, and gets a random 16–143.
func bondRecord(mode PadMode, early *int, typ byte, body []byte) []byte {
	pad := 0
	if mode != PadOff {
		switch typ {
		case FrameSeq:
			if *early > 0 {
				*early--
				if n := len(body) - 8; n <= earlyMax {
					pad = earlyPadSize(n)
				}
			}
		case FrameAck, FrameFin:
			pad = 16 + mrand.IntN(128)
		}
	}
	b := AppendFrame(make([]byte, 0, len(body)+pad+8), typ, body)
	if pad > 0 {
		b = AppendFrame(b, FramePad, make([]byte, pad))
	}
	return b
}

// record is what the leg writes for one frame and, when fin is not nil, for the
// FIN that leaves with it, and through what: nil is a Write of its own stream.
// It is bondRecord's, but for the small SEQs the leg opens with in PadSite,
// which go out as pageForm says, the FIN counted in.
func (l *bondLeg) record(typ byte, body, fin []byte) (rec []byte, write func([]byte) error) {
	if typ == FrameSeq && l.early > 0 && len(body)-8 <= earlyMax {
		size := 4 + len(body)
		if fin != nil {
			size += 4 + len(fin)
		}
		if pad, write := pageForm(l.pad, l.rw, size); write != nil {
			l.early--
			b := AppendFrame(make([]byte, 0, size+4+pad), typ, body)
			b = AppendFrame(b, FramePad, make([]byte, pad))
			if fin != nil {
				b = AppendFrame(b, FrameFin, fin)
			}
			return b, write
		}
	}
	rec = bondRecord(l.pad, &l.early, typ, body)
	if fin != nil {
		rec = appendFin(rec, bondRecord(l.pad, &l.early, FrameFin, fin))
	}
	return rec, nil
}

// finFrameLen is a FIN frame: its header and the offset. A FIN after which
// the source broke off (CloseWriteReset) has one byte more, the CLOSE code; an
// end that does not know of it reads the offset alone and sees a plain FIN.
const finFrameLen = 4 + 8

// appendFin puts a FIN's record after the SEQ in rec, the two leaving as one
// write. Where the FIN's PAD would take the write past bondRecMax the PAD is
// cut to what is left, or dropped when not even its header fits (KV-R5); the
// writer joins the two only when the FIN itself fits.
func appendFin(rec, fin []byte) []byte {
	n := 4 + int(binary.BigEndian.Uint16(fin[2:])) // the FIN itself, without its PAD
	if room := bondRecMax - len(rec) - n; len(fin) > n+room {
		fin = fin[:n]
		if room >= 4 {
			fin = AppendFrame(fin, FramePad, make([]byte, room-4))
		}
	}
	return append(rec, fin...)
}

// legMark is a chunk given to a leg, and where it ends in the leg's count.
type legMark struct {
	end uint64
	at  time.Time
	c   *bondChunkT
	n   int
}

// Bond is one end of a bonded flow. Write sends, Read receives in order,
// CloseWrite ends the sending direction, Close ends the bond. Legs are added
// with RunLeg at any time; the flow lives on while one does.
type Bond struct {
	mu   sync.Mutex
	cond *sync.Cond
	legs map[*bondLeg]struct{}

	ackNoLeg bool // tests: ACK as an end without [leg] does

	// Pad is how the records of a leg run without a mode of its own are sized
	// (RunLegPad has the rule). Set before the first leg runs.
	Pad          PadMode
	answered     bool // the far end has answered on some leg (Answered)
	targetFailed bool // the far end could not reach the target (TargetFailed)

	// sending
	pending  []*bondChunkT // never sent
	unacked  []*bondChunkT // sent, not yet received in order by the far end; offset order
	retx     []*bondChunkT // of unacked: to send again (their leg died); offset order
	nextOff  uint64
	peerRcv  uint64 // the far end has everything below
	peerRead uint64 // the far end's reader has taken everything below
	progress time.Time
	finSet   bool
	finOff   uint64
	finCode  byte // how the source ended: CloseOK or CloseReset

	// receiving
	rcvNext    uint64
	ooo        map[uint64][]byte
	oooBytes   int
	ready      [][]byte
	read       uint64
	peerFinSet bool
	peerFin    uint64
	peerReset  bool   // the far end's source broke off at peerFin
	ackRcv     uint64 // what the last ACK said
	ackRead    uint64
	lastRx     *bondLeg
	lastAck    time.Time // when any leg last carried an ACK
	acksSent   int       // ACK frames written, all legs
	ackForce   bool

	closed       bool
	closeCode    byte
	err          error
	quit         chan struct{}
	bare         chan struct{} // see Bare; nil when nobody waits
	bareAt       time.Time     // when the last leg the far end had answered on fell out
	now          func() time.Time
	parked       bool          // the ticker found nothing to do and waits for a kick
	lastRate     time.Time     // when the legs' rates were last taken
	tickD, idleD time.Duration // the clock periods, taken when the bond was made
	idlePadD     time.Duration // bondIdlePad, taken when the bond was made

	quiet  bool     // no leg wrote a frame since the idle PAD's last look
	padLeg *bondLeg // the leg whose turn it is to send the idle PAD (PadHeavy); see idlePad

	// counts, for Stats
	gone      map[string]*LegStats // the legs that ended, by name
	dupBytes  uint64               // payload that arrived a second time
	oooMax    int                  // the most that ever waited out of order
	holes     int                  // times the order was held up by a missing chunk
	holeSince time.Time            // when the present hole opened; zero when none
	holeWait  time.Duration        // all the time spent waiting on holes
	holeMax   time.Duration

	// OnLegEnd, if set before the first leg runs, is called with each leg's
	// counts as it ends.
	OnLegEnd func(LegStats)
}

// LegStats is what the legs of one name did in a bond: one leg, or the same
// route joined again and again.
type LegStats struct {
	Name   string
	Joins  int            // legs run under this name
	Live   int            // of them, carrying now
	Sent   uint64         // SEQ payload given to it, copies included
	Rcvd   uint64         // SEQ payload read off it, copies included
	Rests  int            // times it was rested as stalled
	Hedges int            // copies of a held-up head it carried
	Retx   int            // chunks it carried again after another leg lost them
	RTT    time.Duration  // smoothed time from a chunk going out to the far end having it (the last leg's)
	MinRTT time.Duration  // the least seen
	Rate   float64        // bytes a second it delivered lately
	Dur    time.Duration  // how long its legs ran, added up
	Ends   map[string]int // why its legs ended
}

// BondStats is one end's view of a bond.
type BondStats struct {
	Legs     []LegStats
	DupBytes uint64        // payload received twice (hedges, repeats)
	OOOMax   int           // the most payload that waited out of order
	Holes    int           // times the order was held up by a missing chunk
	HoleWait time.Duration // the time spent so
	HoleMax  time.Duration // the longest such wait
}

func (l *bondLeg) stats(now time.Time, live bool) LegStats {
	st := LegStats{Name: l.name, Joins: 1, Sent: l.sent, Rcvd: l.rcvd, Rests: l.rests, Hedges: l.hedges,
		Retx: l.retx, RTT: l.delay, MinRTT: l.minRTT, Rate: l.rate, Dur: now.Sub(l.since)}
	if live {
		st.Live = 1
	} else {
		end := l.end
		if end == "" {
			end = "unknown"
		}
		st.Ends = map[string]int{end: 1}
	}
	return st
}

func (a *LegStats) add(o LegStats) {
	a.Joins += o.Joins
	a.Live += o.Live
	a.Sent += o.Sent
	a.Rcvd += o.Rcvd
	a.Rests += o.Rests
	a.Hedges += o.Hedges
	a.Retx += o.Retx
	a.Dur += o.Dur
	if o.RTT > 0 {
		a.RTT, a.Rate = o.RTT, o.Rate
	}
	if o.MinRTT > 0 && (a.MinRTT == 0 || o.MinRTT < a.MinRTT) {
		a.MinRTT = o.MinRTT
	}
	for k, v := range o.Ends {
		if a.Ends == nil {
			a.Ends = map[string]int{}
		}
		a.Ends[k] += v
	}
}

// Stats reports what the bond and its legs did so far, legs in name order.
func (b *Bond) Stats() BondStats {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	by := map[string]*LegStats{}
	for n, g := range b.gone {
		c := *g
		c.Ends = map[string]int{}
		for k, v := range g.Ends {
			c.Ends[k] = v
		}
		by[n] = &c
	}
	for l := range b.legs {
		if a := by[l.name]; a != nil {
			a.add(l.stats(now, true))
		} else {
			st := l.stats(now, true)
			by[l.name] = &st
		}
	}
	out := BondStats{DupBytes: b.dupBytes, OOOMax: b.oooMax, Holes: b.holes, HoleWait: b.holeWait, HoleMax: b.holeMax}
	if !b.holeSince.IsZero() {
		d := now.Sub(b.holeSince)
		out.HoleWait += d
		if d > out.HoleMax {
			out.HoleMax = d
		}
	}
	for _, a := range by {
		out.Legs = append(out.Legs, *a)
	}
	sort.Slice(out.Legs, func(i, j int) bool { return out.Legs[i].Name < out.Legs[j].Name })
	return out
}

// endLocked notes why a leg ended; the first cause stands.
func (l *bondLeg) endLocked(why string) {
	if l.end == "" {
		l.end = why
	}
}

// ErrClass names an error in a word, for counts by cause.
func ErrClass(err error) string {
	if err == nil {
		return "ok"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "eof"
	}
	var te interface{ Timeout() bool }
	if errors.As(err, &te) && te.Timeout() {
		return "timeout"
	}
	m := strings.ToLower(err.Error())
	// An HTTP answer other than 200 on a leg (a CDN edge or the front in its
	// way answering 502, 403, 429...) is named by its code: under "other" a
	// leg refused by the CDN and one refused by the node read the same.
	if i := strings.Index(m, "answered "); i >= 0 && len(m) >= i+12 {
		if c := m[i+9 : i+12]; c[0] >= '1' && c[0] <= '5' && c[1] >= '0' && c[1] <= '9' && c[2] >= '0' && c[2] <= '9' {
			return "http" + c
		}
	}
	for _, w := range [][2]string{
		{"quota", "quota"}, {"486", "quota"}, {"unauthorized", "auth"}, {"401", "auth"}, {"stale", "auth"},
		{"no relay allocation", "alloc"}, {"all retransmissions", "noanswer"},
		{"deadline", "timeout"}, {"timeout", "timeout"}, {"timed out", "timeout"},
		{"canceled", "canceled"}, {"goaway", "goaway"}, {"rst_stream", "rst"}, {"stream error", "rst"},
		{"reset", "reset"}, {"refused", "refused"}, {"broken pipe", "pipe"}, {"closed", "closed"},
		{"unreachable", "unreach"}, {"no route", "unreach"}, {"tls", "tls"}, {"certificate", "tls"},
		{"status", "status"}, {"eof", "eof"},
	} {
		if strings.Contains(m, w[0]) {
			return w[1]
		}
	}
	return "other"
}

// NewBond makes one end of a bond.
func NewBond() *Bond {
	b := &Bond{legs: map[*bondLeg]struct{}{}, ooo: map[uint64][]byte{}, quit: make(chan struct{}), now: time.Now}
	b.cond = sync.NewCond(&b.mu)
	b.progress = b.now()
	b.lastRate = b.now()
	b.tickD, b.idleD = bondTick, bondIdleTick
	b.idlePadD = bondIdlePad // taken once: the legs' clocks read it with no lock (KV-R4)
	theBondClock.add(b)
	return b
}

// AppendJoin makes a JOIN body.
func AppendJoin(b []byte, id [SessionIDLen]byte, flags, network byte, addr string) ([]byte, error) {
	b = append(b, id[:]...)
	b = append(b, flags, network)
	return AppendAddr(b, addr)
}

// ParseJoin reads a JOIN body.
func ParseJoin(body []byte) (id [SessionIDLen]byte, flags, network byte, addr string, err error) {
	if len(body) < SessionIDLen+3 {
		return id, 0, 0, "", errors.New("kilvater: bad join")
	}
	copy(id[:], body)
	flags, network = body[SessionIDLen], body[SessionIDLen+1]
	addr, _, err = ParseAddr(body[SessionIDLen+2:])
	return id, flags, network, addr, err
}

// Write queues p to send; it blocks while the far end has a window's worth
// unread.
func (b *Bond) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for len(p) > 0 {
		for !b.closed && !b.finSet && b.nextOff-b.peerRead >= uint64(bondWindow) {
			b.cond.Wait()
		}
		if b.closed {
			return n, b.closedErr()
		}
		if b.finSet {
			return n, errBondClosed
		}
		k := len(p)
		if k > bondChunk {
			k = bondChunk
		}
		if room := int(uint64(bondWindow) - (b.nextOff - b.peerRead)); k > room {
			k = room
		}
		body := make([]byte, 8+k)
		binary.BigEndian.PutUint64(body, b.nextOff)
		copy(body[8:], p[:k])
		b.pending = append(b.pending, &bondChunkT{body: body, off: b.nextOff, n: k})
		b.nextOff += uint64(k)
		p = p[k:]
		n += k
		b.kickLocked()
		b.cond.Broadcast()
	}
	return n, nil
}

// CloseWrite ends the sending direction once what was written is out.
func (b *Bond) CloseWrite() error { b.fin(CloseOK); return nil }

// CloseWriteReset is CloseWrite for a source that broke off: the far end's
// Read returns ErrTargetReset after the last byte, not a clean end.
func (b *Bond) CloseWriteReset() { b.fin(CloseReset) }

func (b *Bond) fin(code byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.finSet {
		b.finSet, b.finOff, b.finCode = true, b.nextOff, code
		b.cond.Broadcast()
	}
}

// finBodyLocked is the body of this end's FIN.
func (b *Bond) finBodyLocked() []byte {
	body := binary.BigEndian.AppendUint64(nil, b.finOff)
	if b.finCode != CloseOK {
		body = append(body, b.finCode)
	}
	return body
}

// Received is how many of the far end's bytes have come in, in order.
func (b *Bond) Received() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.rcvNext
}

// Read returns the far end's bytes in order; io.EOF once its FIN is reached,
// ErrTargetReset if its source broke off there. A bond the far end closed with
// bytes known to be missing ends in io.ErrUnexpectedEOF.
func (b *Bond) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for len(b.ready) == 0 {
		if b.peerFinSet && b.read >= b.peerFin {
			if b.peerReset {
				return 0, ErrTargetReset
			}
			return 0, io.EOF
		}
		if b.closed {
			if b.err != nil {
				return 0, b.err
			}
			if b.peerFinSet || b.oooBytes > 0 { // short of its FIN, or a hole
				return 0, io.ErrUnexpectedEOF
			}
			return 0, io.EOF
		}
		b.cond.Wait()
	}
	n := copy(p, b.ready[0])
	if n == len(b.ready[0]) {
		b.ready[0] = nil
		b.ready = b.ready[1:]
	} else {
		b.ready[0] = b.ready[0][n:]
	}
	b.read += uint64(n)
	b.kickLocked()
	if b.read-b.ackRead >= uint64(bondWindow/4) {
		b.ackForce = true // the window opened: say so before the tick
		b.wantAckLocked()
	}
	return n, nil
}

// Drain waits until the far end has received everything sent up to FIN, or
// the timeout, or the bond ends.
func (b *Bond) Drain(timeout time.Duration) bool {
	t := time.AfterFunc(timeout, func() { b.mu.Lock(); b.cond.Broadcast(); b.mu.Unlock() })
	defer t.Stop()
	deadline := b.now().Add(timeout)
	b.mu.Lock()
	defer b.mu.Unlock()
	seen := b.peerRcv
	for !(b.finSet && b.peerRcv >= b.finOff) {
		if b.peerRcv > seen { // it is still taking the tail: the wait is for quiet
			seen = b.peerRcv
			deadline = b.now().Add(timeout)
			t.Reset(timeout)
		}
		if b.closed || !b.now().Before(deadline) {
			return false
		}
		b.cond.Wait()
	}
	return true
}

// WaitRead waits until the far end's reader has taken everything up to this
// end's FIN; false if the bond ended first.
func (b *Bond) WaitRead() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for !(b.finSet && b.peerRead >= b.finOff) {
		if b.closed {
			return false
		}
		b.cond.Wait()
	}
	return true
}

// Close ends the bond: the far end is told (CLOSE 0) and the legs close.
func (b *Bond) Close() error { b.shut(0, nil); return nil }

// Abort ends the bond with an error code for the far end.
func (b *Bond) Abort(code byte, err error) { b.shut(code, err) }

// Done reports whether the bond has ended.
func (b *Bond) Done() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed
}

// Answered reports whether the far end has answered on any leg: it has the
// bond, so no leg may ask it to start one any more (JoinCreate).
func (b *Bond) Answered() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.answered
}

// TargetFailed reports whether the far end ended the bond with CloseDialFail
// before it answered on any leg: it has the key and the bond, and could not
// reach the target.
func (b *Bond) TargetFailed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.targetFailed
}

// Legs is the number of live legs.
func (b *Bond) Legs() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.legs)
}

// carriedLocked reports whether a leg the far end has answered on is up.
func (b *Bond) carriedLocked() bool {
	for l := range b.legs {
		if l.accepted && !l.dead {
			return true
		}
	}
	return false
}

// Carried reports whether a leg the far end has answered on is up now.
func (b *Bond) Carried() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.carriedLocked()
}

// Bare returns a channel that is closed once no leg the far end has answered
// on is up, or the bond is closed; closed already when that is so now.
func (b *Bond) Bare() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.bare == nil {
		b.bare = make(chan struct{})
	}
	c := b.bare
	b.bareLocked()
	return c
}

// BareFor is how long ago the last leg the far end had answered on fell out;
// a bond none ever carried has been bare for ever.
func (b *Bond) BareFor() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.now().Sub(b.bareAt)
}

func (b *Bond) bareLocked() {
	if b.bare != nil && (b.closed || !b.carriedLocked()) {
		close(b.bare)
		b.bare = nil
	}
}

func (b *Bond) shut(code byte, err error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed, b.closeCode, b.err = true, code, err
	b.bareLocked()
	close(b.quit)
	go theBondClock.remove(b)
	legs := make([]*bondLeg, 0, len(b.legs))
	for l := range b.legs {
		legs = append(legs, l)
	}
	b.cond.Broadcast()
	b.mu.Unlock()
	// The writers send CLOSE and close their legs; a leg stuck in a write is
	// closed under it after a grace.
	time.AfterFunc(bondCloseGrace, func() {
		for _, l := range legs {
			l.rw.Close()
		}
	})
}

func (b *Bond) closedErr() error {
	if b.err != nil {
		return b.err
	}
	return errBondClosed
}

// RunLeg carries the bond over rw until the leg fails or the bond ends. The
// JOIN (client) or its answer (server) has already been exchanged by the
// caller; accept makes this end answer at once with an ACK, which is how a
// server tells the client the leg is in. It reports whether the far end ever
// answered on the leg.
func (b *Bond) RunLeg(rw io.ReadWriteCloser, accept bool) bool {
	return b.RunLegNamed(rw, accept, "")
}

// RunLegNamed is RunLeg for a leg that Stats reports under name (its route).
func (b *Bond) RunLegNamed(rw io.ReadWriteCloser, accept bool, name string) bool {
	return b.RunLegSpare(rw, accept, name, false)
}

// RunLegSpare is RunLegNamed for a leg that may be one to spare (JoinSpare).
func (b *Bond) RunLegSpare(rw io.ReadWriteCloser, accept bool, name string, spare bool) bool {
	return b.RunLegPad(rw, accept, name, spare, b.Pad)
}

// RunLegPad is RunLegSpare for a leg with a padding mode of its own: the legs
// of one bond go over different routes, and each is sized as its route's
// streams are. In every mode but PadOff the leg's first small SEQs go out
// with a PAD the way a Shaper pads the opening of a stream, and an ACK or FIN
// never goes as a record of its own fixed size. Past the opening the leg is
// sized as a Shaper in its mode sizes a stream: PadModerate and PadHeavy cut
// the flow into SEQs of the sizes they draw, with a PAD between two now and
// then, and PadHeavy sends a PAD in a lull; PadSite sends full ones (what a
// leg of another mode left of a chunk it cut goes as it is). A flow's FIN
// goes in the record of its last bytes when the end is known by the time
// they are sent, and with a PAD of its own when it is not. One-sided: every
// bond's reader skips PAD and takes SEQs of any size, and has since bonds
// began.
func (b *Bond) RunLegPad(rw io.ReadWriteCloser, accept bool, name string, spare bool, pad PadMode) bool {
	l := &bondLeg{rw: rw, cap: bondLegCapInit, ackDue: accept, done: make(chan struct{}), name: name, spare: spare, pad: pad, early: earlyWrites}
	b.mu.Lock()
	l.since = b.now()
	if b.closed {
		cb := b.OnLegEnd
		b.mu.Unlock()
		rw.Close()
		if cb != nil {
			l.end = "done"
			cb(l.stats(l.since, false))
		}
		return false
	}
	b.legs[l] = struct{}{}
	b.kickLocked()
	b.cond.Broadcast()
	b.mu.Unlock()
	wdone := make(chan struct{})
	go func() { b.writer(l); close(wdone) }()
	var pdone chan struct{}
	if pad == PadHeavy {
		pdone = make(chan struct{})
		go func() { b.idlePad(l, wdone); close(pdone) }()
	}
	b.reader(l)
	<-wdone
	if pdone != nil {
		<-pdone // nothing of the leg outlives its run
	}
	b.mu.Lock()
	st := l.stats(b.now(), false)
	if !l.accepted {
		st.Ends = map[string]int{"refused:" + l.end: 1} // the far end never answered on it
	}
	if b.gone == nil {
		b.gone = map[string]*LegStats{}
	}
	if a := b.gone[l.name]; a != nil {
		a.add(st)
	} else {
		c := st
		c.Ends = nil // st goes to OnLegEnd outside the lock: keep a map of our own
		c.add(LegStats{Ends: st.Ends})
		b.gone[l.name] = &c
	}
	cb, ok := b.OnLegEnd, l.accepted
	b.mu.Unlock()
	if cb != nil {
		cb(st)
	}
	return ok
}

// idlePad has a PadHeavy leg send a small PAD whenever a whole interval went
// by with nothing written on any leg of the bond, as a Shaper in that mode
// does for a stream, so a flow in a lull still puts something on the wire.
// One leg of a bond does it at a time: a PAD on every leg would be several
// times what a stream sends. Every PadHeavy leg keeps the clock, and the one
// whose turn it is hands the job over when it cannot do it (padFit) or has
// left a PAD unsent for an interval; that PAD goes with the job, otherwise
// the interval starts over. A leg that is to be spared has the job only
// while no leg that is not spared, of any mode, can send: it is to stay near
// idle.
func (b *Bond) idlePad(l *bondLeg, done <-chan struct{}) {
	idle := b.idlePadD
	wait := func() time.Duration { return idle + time.Duration(mrand.Int64N(int64(idle/2)+1)) }
	t := time.NewTimer(wait())
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			b.mu.Lock()
			if !l.dead && !b.closed {
				now := b.now()
				p, take := b.padLeg, false
				switch {
				case l.spare && b.unsparedFitLocked(now):
					if p == l { // one that is not spared came back: its job again
						b.padLeg, l.padDue = nil, false
					}
				case p == l:
				case p == nil || p.spare && !l.spare:
					take = l.padFit(now)
				default:
					take = l.padFit(now) && (!p.padFit(now) || p.padDue && now.Sub(p.padAt) >= idle)
				}
				if take {
					b.padLeg = l
					if p != nil && p.padDue {
						// the PAD it could not send is sent here
						p.padDue, l.padDue, l.padAt = false, true, now
						b.cond.Broadcast()
					} else {
						b.quiet = false // the interval starts over
					}
				}
				if b.padLeg == l {
					if b.quiet && !l.padDue {
						l.padDue, l.padAt = true, now
						b.cond.Broadcast()
					}
					b.quiet = true
				}
			}
			b.mu.Unlock()
			t.Reset(wait())
		}
	}
}

// unsparedFitLocked reports whether a leg that is not spared, of any pad
// mode, could send now: while one can, a spared leg sends no idle PAD.
func (b *Bond) unsparedFitLocked(now time.Time) bool {
	for o := range b.legs {
		if !o.spare && o.padFit(now) {
			return true
		}
	}
	return false
}

// padFit reports whether an idle PAD written on the leg now would get out:
// the far end has answered on it, it is not resting after a stall and its
// writer is not held in a write.
func (l *bondLeg) padFit(now time.Time) bool {
	return !l.dead && l.accepted && !now.Before(l.restTill) && (l.writing.IsZero() || now.Sub(l.writing) < bondWriteHeld)
}

// legDead takes a leg out: its chunks go back to be sent on the others.
func (b *Bond) legDeadLocked(l *bondLeg) {
	if l.dead {
		return
	}
	l.dead = true
	delete(b.legs, l)
	if l.accepted && !b.carriedLocked() {
		b.bareAt = b.now()
	}
	b.bareLocked()
	if b.padLeg == l {
		b.padLeg, b.quiet = nil, false
	}
	l.inflight = 0
	l.marks = nil
	for _, c := range b.unacked {
		if c.leg == l {
			c.leg = nil
			if !c.got {
				b.retx = append(b.retx, c)
			}
		}
	}
	sort.Slice(b.retx, func(i, j int) bool { return b.retx[i].off < b.retx[j].off })
	if b.lastRx == l {
		b.lastRx = nil
	}
	b.cond.Broadcast()
}

func (b *Bond) reader(l *bondLeg) {
	why := "proto"
	defer func() {
		b.mu.Lock()
		if b.closed {
			why = "done"
		}
		l.endLocked(why)
		b.legDeadLocked(l)
		b.mu.Unlock()
		l.rw.Close()
	}()
	var buf []byte
	for {
		typ, body, err := ReadFrame(l.rw, buf)
		if err != nil {
			why = "read:" + ErrClass(err)
			return
		}
		buf = body[:0]
		switch typ {
		case FrameSeq:
			if len(body) < 9 {
				return
			}
			b.recv(l, binary.BigEndian.Uint64(body), body[8:])
		case FrameAck:
			if len(body) < 16 {
				return
			}
			b.ack(l, binary.BigEndian.Uint64(body), binary.BigEndian.Uint64(body[8:]))
			if len(body) >= 24 {
				got := binary.BigEndian.Uint64(body[16:])
				grown := b.legAck(l, got)
				if rw, ok := l.rw.(*legRW); ok && grown {
					noteGot(rw.Reader, got)
				}
			}
		case FrameFin:
			if len(body) < 8 {
				return
			}
			b.mu.Lock()
			l.accepted = true
			b.answered = true
			b.kickLocked()
			if !b.peerFinSet {
				b.peerFinSet, b.peerFin = true, binary.BigEndian.Uint64(body)
				b.peerReset = len(body) > 8 && body[8] == CloseReset
				b.ackForce = true
				b.lastRx = l
				b.wantAckLocked()
			}
			b.mu.Unlock()
		case FramePad:
		case FrameClose:
			code := byte(1)
			if len(body) > 0 {
				code = body[0]
			}
			b.mu.Lock()
			l.endLocked("close" + string(rune('0'+code%10)))
			if code == CloseDialFail && !b.answered && !b.closed {
				b.targetFailed = true
			}
			b.mu.Unlock()
			if code == 0 {
				b.shut(0, nil)
			} else {
				b.shut(code, ErrBondFailed)
			}
			return
		default:
			return
		}
	}
}

func (b *Bond) recv(l *bondLeg, off uint64, data []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	l.accepted = true
	b.answered = true
	b.kickLocked()
	l.rcvd += uint64(len(data))
	if l.rcvd-l.rcvdAcked >= uint64(bondAckEvery) {
		l.ackDue = true
		b.cond.Broadcast()
	}
	b.lastRx = l
	end := off + uint64(len(data))
	if end <= b.rcvNext || len(data) == 0 {
		b.dupBytes += uint64(len(data))
		return // a copy of what we have
	}
	if end < off || off < b.rcvNext || end > b.read+uint64(bondWindow)+uint64(bondChunk) {
		return // not on a chunk boundary we know, or past the window: drop
	}
	if _, dup := b.ooo[off]; dup {
		b.dupBytes += uint64(len(data))
		return
	}
	// An honest sender cuts the flow into chunks that do not overlap, so what
	// waits out of order never passes the window. Chunks at offsets one byte
	// apart would each be kept whole (KL-01): drop what would pass it, the
	// sender sends it again.
	if b.oooBytes+len(data) > bondWindow+bondChunk {
		return
	}
	b.ooo[off] = append([]byte(nil), data...)
	b.oooBytes += len(data)
	moved := false
	for {
		c, ok := b.ooo[b.rcvNext]
		if !ok {
			break
		}
		delete(b.ooo, b.rcvNext)
		b.oooBytes -= len(c)
		b.ready = append(b.ready, c)
		b.rcvNext += uint64(len(c))
		moved = true
	}
	if moved && len(b.ooo) > 0 {
		// A chunk that ran past the start of one waiting leaves it behind
		// rcvNext, where nothing would take it and it would fill the window.
		for o, c := range b.ooo {
			if o < b.rcvNext {
				delete(b.ooo, o)
				b.oooBytes -= len(c)
			}
		}
	}
	if b.oooBytes > b.oooMax {
		b.oooMax = b.oooBytes
	}
	if b.oooBytes > 0 && b.holeSince.IsZero() {
		b.holeSince = b.now()
		b.holes++
	} else if b.oooBytes == 0 && !b.holeSince.IsZero() {
		d := b.now().Sub(b.holeSince)
		b.holeSince = time.Time{}
		b.holeWait += d
		if d > b.holeMax {
			b.holeMax = d
		}
	}
	if b.rcvNext-b.ackRcv >= uint64(bondAckEvery) {
		l.ackDue = true
	}
	b.cond.Broadcast()
}

func (b *Bond) ack(l *bondLeg, rcv, read uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	l.accepted = true
	b.answered = true
	b.kickLocked()
	if rcv > b.nextOff {
		rcv = b.nextOff
	}
	if read > rcv {
		read = rcv
	}
	if read > b.peerRead {
		b.peerRead = read
	}
	if rcv <= b.peerRcv {
		b.cond.Broadcast()
		return
	}
	b.peerRcv = rcv
	b.progress = b.now()
	i := 0
	for ; i < len(b.unacked) && b.unacked[i].end() <= rcv; i++ {
		c := b.unacked[i]
		c.got = true
		if c.leg != nil {
			l := c.leg
			c.leg = nil
			l.inflight -= c.n
			if l.counts {
				continue // its own count already said
			}
			l.acked += c.n
			if d := b.progress.Sub(c.sentAt); l.delay == 0 {
				l.delay = d
			} else {
				l.delay = (7*l.delay + d) / 8
			}
			if l.rest > 0 && !b.progress.Before(l.restTill) {
				l.rest = 0 // it delivers again
			}
		}
		b.unacked[i] = nil
	}
	b.unacked = b.unacked[i:]
	j := 0
	for ; j < len(b.retx) && b.retx[j].end() <= rcv; j++ {
	}
	b.retx = b.retx[j:]
	b.cond.Broadcast()
}

// legAck takes the far end's count for leg l: the chunks it brought are had,
// and each gives a sample of the leg's own delay. It tells whether the count
// has grown.
func (b *Bond) legAck(l *bondLeg, got uint64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	l.counts = true
	b.kickLocked()
	if got > l.sent {
		got = l.sent
	}
	if got <= l.peerGot {
		return false
	}
	l.peerGot = got
	now := b.now()
	i, back := 0, false
	for ; i < len(l.marks) && l.marks[i].end <= got; i++ {
		m := l.marks[i]
		l.acked += m.n
		back = back || !m.at.Before(l.restAt)           // sent since the rest began, and got through
		if d := now.Sub(m.at); !m.at.Before(l.restAt) { // what sat through a stall says nothing of the leg's delay
			if l.delay == 0 {
				l.delay = d
			} else {
				l.delay = (7*l.delay + d) / 8
			}
			if l.minRTT == 0 || d < l.minRTT {
				l.minRTT = d
			}
		}
		if c := m.c; !c.got {
			c.got = true
			if c.leg != nil {
				c.leg.inflight -= c.n
				c.leg = nil
			}
		}
		l.marks[i] = legMark{}
	}
	l.marks = l.marks[i:]
	if back && l.rest > 0 {
		l.rest, l.restTill = 0, now
	}
	b.cond.Broadcast()
	return true
}

// room is how much more the leg may take now.
func (l *bondLeg) room() int {
	if l.counts {
		return l.cap - int(l.sent-l.peerGot)
	}
	return l.cap - l.inflight
}

// wantAckLocked marks a leg to carry an ACK: the one that last brought data,
// else any.
func (b *Bond) wantAckLocked() {
	if b.lastRx != nil && !b.lastRx.dead {
		b.lastRx.ackDue = true
	} else {
		for l := range b.legs {
			l.ackDue = true
			break
		}
	}
	b.cond.Broadcast()
}

// lateLocked reports whether a new chunk given to l now would arrive only
// after the other legs have filled most of the window behind it: the flow
// would then wait on it, at this leg's pace. Such a leg takes one chunk at a
// time (which keeps its rate and delay measured) until it is quicker.
func (b *Bond) lateLocked(l *bondLeg, now time.Time) bool {
	out := l.inflight
	if l.counts {
		out = int(l.sent - l.peerGot)
	}
	if out <= 0 || l.rate <= 0 {
		return false
	}
	others := 0.0
	for o := range b.legs {
		if o != l && !o.dead && !now.Before(o.restTill) {
			others += o.rate
		}
	}
	if others <= 0 {
		return false
	}
	way := l.minRTT
	if way == 0 {
		way = l.delay
	}
	eta := float64(out)/l.rate + way.Seconds()/2
	return eta > bondLateShare*float64(bondWindow)/others
}

// pickLocked finds the next chunk for a leg with room: one to send again, the
// head held up too long (sent on a second leg), or a new one.
func (b *Bond) pickLocked(l *bondLeg, now time.Time) *bondChunkT {
	if now.Before(l.restTill) {
		// Resting: once per rest, a little in, it carries a copy of the head,
		// which ends the rest as soon as it gets through. One only: whatever
		// a stalled route holds is delivered first, and more would only add
		// to that.
		if l.counts && len(b.unacked) > 0 && l.probeAt.Before(l.restAt) && now.Sub(l.restAt) >= bondRestProbe {
			if h := b.unacked[0]; !h.got && h.leg != l {
				l.probeAt = now
				l.hedges++
				l.mark(h, now)
				return h
			}
		}
		return nil
	}
	if l.room() <= 0 {
		return nil
	}
	for len(b.retx) > 0 && b.retx[0].got {
		b.retx = b.retx[1:]
	}
	if len(b.retx) > 0 {
		c := b.retx[0]
		b.retx = b.retx[1:]
		c.leg, c.sentAt = l, now
		l.inflight += c.n
		l.retx++
		l.mark(c, now)
		return c
	}
	if len(b.unacked) > 0 && len(b.legs) > 1 {
		h := b.unacked[0]
		if h.leg != l && !h.got && now.Sub(b.progress) >= bondHedgeAfter && now.Sub(h.hedgedAt) >= bondHedgeAfter {
			h.hedgedAt = now
			l.hedges++
			l.mark(h, now)
			return h
		}
	}
	if len(b.pending) > 0 {
		if l.spare && b.otherHasRoomLocked(l, now) {
			return nil // the leg with room takes it
		}
		if b.lateLocked(l, now) {
			return nil // it would come after the others have filled the window
		}
		c := b.pending[0]
		if k := l.cut(c.n); k > 0 {
			// The head goes as a chunk of its own; the rest stays first in
			// line, its offset written over the end of what was copied out.
			head := &bondChunkT{body: append(make([]byte, 0, 8+k), c.body[:8+k]...), off: c.off, n: k}
			c.body = c.body[k:]
			c.off += uint64(k)
			c.n -= k
			binary.BigEndian.PutUint64(c.body, c.off)
			c = head
		} else {
			b.pending[0] = nil
			b.pending = b.pending[1:]
		}
		c.leg, c.sentAt = l, now
		l.inflight += c.n
		l.mark(c, now)
		b.unacked = append(b.unacked, c)
		if !l.spare && l.room() <= 0 && len(b.pending) > 0 {
			b.cond.Broadcast() // it is full: a spared leg may take the rest
		}
		return c
	}
	return nil
}

// otherHasRoomLocked reports whether a leg that is not to be spared can take
// a new chunk now.
func (b *Bond) otherHasRoomLocked(l *bondLeg, now time.Time) bool {
	for o := range b.legs {
		if o == l || o.spare || o.dead || now.Before(o.restTill) || o.room() <= 0 {
			continue
		}
		// A leg whose write does not return is held back by its route (the
		// socket is full): it has room by its cap, and cannot take a chunk.
		if o.writing.IsZero() || now.Sub(o.writing) < bondWriteHeld {
			return true
		}
	}
	return false
}

func (l *bondLeg) mark(c *bondChunkT, now time.Time) {
	l.sent += uint64(c.n)
	l.marks = append(l.marks, legMark{end: l.sent, at: now, c: c, n: c.n})
}

func (b *Bond) writer(l *bondLeg) {
	defer l.rw.Close()
	var ackBody [24]byte
	var finBody []byte
	for {
		b.mu.Lock()
		var typ byte
		var body []byte
		var joined []byte // the FIN that leaves with a SEQ
		padAfter := 0
		for {
			if l.dead {
				b.mu.Unlock()
				return
			}
			if b.closed {
				rec := CloseFrames(b.closeCode)
				if b.finSet && !l.finSent && b.closeCode == CloseOK {
					// The end was told on no record of this leg yet: a CLOSE
					// alone would pass a source that broke off for one that ended.
					rec = append(AppendFrame(nil, FrameFin, b.finBodyLocked()), rec...)
				}
				l.endLocked("done")
				b.mu.Unlock()
				l.rw.Write(rec)
				return
			}
			if l.ackDue {
				l.ackDue = false
				b.ackRcv, b.ackRead = b.rcvNext, b.read
				binary.BigEndian.PutUint64(ackBody[:], b.rcvNext)
				binary.BigEndian.PutUint64(ackBody[8:], b.read)
				binary.BigEndian.PutUint64(ackBody[16:], l.rcvd)
				l.rcvdAcked = l.rcvd
				l.ackAt = b.now()
				b.lastAck = l.ackAt
				b.acksSent++
				typ, body = FrameAck, ackBody[:]
				if b.ackNoLeg {
					body = ackBody[:16]
				}
				break
			}
			if c := b.pickLocked(l, b.now()); c != nil {
				l.busy = true
				typ, body = FrameSeq, c.body
				if b.finSet && !l.finSent && len(b.pending) == 0 && len(b.retx) == 0 && c.end() == b.finOff &&
					4+len(c.body)+4+len(b.finBodyLocked()) <= bondRecMax {
					// The end is known already: the last bytes and the FIN
					// leave as one record, as a stream's do with its CLOSE
					// (KS-009). A source that says it is done only after
					// its last bytes were sent gets a FIN with a PAD, and
					// so does one whose last chunk leaves no room for the
					// FIN: past bondRecMax a sealed leg would cut a few
					// bytes off into a record of their own (KV-R5).
					l.finSent = true
					joined = b.finBodyLocked()
				} else if len(b.pending) > 0 && l.early == 0 && padInline(l.pad) {
					padAfter = inlinePadSize(l.pad)
				}
				break
			}
			if b.finSet && !l.finSent && len(b.pending) == 0 && len(b.retx) == 0 {
				l.finSent = true
				finBody = b.finBodyLocked()
				typ, body = FrameFin, finBody
				break
			}
			if l.padDue {
				l.padDue = false
				typ, body = FramePad, make([]byte, 16+mrand.IntN(81)) // 16–96, as a Shaper's
				break
			}
			b.cond.Wait()
		}
		l.padDue = false
		if typ != FramePad {
			b.quiet = false
		}
		l.writing = b.now()
		b.mu.Unlock()
		rec, write := l.record(typ, body, joined)
		var err error
		if write != nil {
			err = write(rec)
		} else {
			_, err = l.rw.Write(rec)
		}
		if err == nil && padAfter > 0 {
			// between two SEQs of a run, a PAD now and then, a record of
			// its own, as a Shaper in the leg's mode sends between DATA
			_, err = l.rw.Write(AppendFrame(nil, FramePad, make([]byte, padAfter)))
		}
		b.mu.Lock()
		l.writing = time.Time{}
		b.mu.Unlock()
		if err != nil {
			b.mu.Lock()
			l.endLocked("write:" + ErrClass(err))
			b.legDeadLocked(l)
			b.mu.Unlock()
			return
		}
	}
}

// stallCheckLocked rests the leg that holds the head of the flow up for far
// longer than it usually takes, and sends what it carries on the others. A
// leg that merely hiccups would otherwise give the chunks back one at a time,
// each after the hedge wait, and the whole flow would crawl at that pace.
func (b *Bond) stallCheckLocked(now time.Time) {
	for l := range b.legs {
		if !l.counts || len(l.marks) == 0 || now.Before(l.restTill) {
			continue
		}
		limit := bondStallMin
		if d := 2*l.delay + 200*time.Millisecond; d > limit {
			limit = d
		}
		since := l.marks[0].at
		if since.Before(l.restTill) {
			since = l.restTill // what it held before its rest is judged from the rest's end
		}
		if now.Sub(since) >= limit {
			b.restLocked(l, now)
		}
	}
	if len(b.unacked) == 0 || now.Sub(b.progress) < bondHedgeAfter {
		return
	}
	l := b.unacked[0].leg
	if l == nil || l.dead || l.counts {
		return
	}
	limit := bondStallMin
	if d := 2 * l.delay; d > limit {
		limit = d
	}
	if now.Sub(b.unacked[0].sentAt) < limit {
		return
	}
	b.restLocked(l, now)
	b.progress = now // give the others a full wait before judging them
}

// restLocked rests a stalled leg and queues what it holds for the others,
// unless there are no others to take it.
func (b *Bond) restLocked(l *bondLeg, now time.Time) {
	other := false
	for o := range b.legs {
		if o != l && !now.Before(o.restTill) {
			other = true
			break
		}
	}
	if !other {
		return // nowhere better to send it
	}
	if l.rest == 0 {
		l.rest = bondRestFirst
	} else if l.rest *= 2; l.rest > bondRestMax {
		l.rest = bondRestMax
	}
	l.restTill, l.restAt = now.Add(l.rest), now
	l.rests++
	l.cap, l.rate = bondLegCapMin, l.rate/2
	for _, c := range b.unacked {
		if c.leg == l {
			l.inflight -= c.n
			c.leg = nil
			if !c.got {
				b.retx = append(b.retx, c)
			}
		}
	}
	sort.Slice(b.retx, func(i, j int) bool { return b.retx[i].off < b.retx[j].off })
	b.cond.Broadcast()
}

// bondClock is the one ticker of every bond in the process. A ticker of its
// own in each bond woke a thread fifty times a second for each bond that had
// anything in flight; on a node with sixty such bonds the ticks and the
// scheduling around them were over half of the daemon's CPU (advin, 13.12:
// 23 % in Bond.ticker itself, 58 % under runtime.schedule, 3 % writing data).
// One goroutine now walks the bonds that are awake: the wakeups no longer grow
// with the number of bonds.
type bondClock struct {
	mu     sync.Mutex
	awake  map[*Bond]struct{}
	parked map[*Bond]struct{}
	kick   chan struct{}
	on     bool
	// The periods are taken from the package variables by whoever makes a
	// bond, not read by the clock itself: tests change those variables.
	tickD, idleD time.Duration
}

var theBondClock = &bondClock{awake: map[*Bond]struct{}{}, parked: map[*Bond]struct{}{}, kick: make(chan struct{}, 1)}

func (c *bondClock) add(b *Bond) {
	c.mu.Lock()
	// A kick can come for a bond already closed (a frame its peer sent before
	// our CLOSE), or run after the remove of one closing right now: such a
	// bond would stay on the clock for good.
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	if closed {
		c.mu.Unlock()
		return
	}
	// The shortest periods of the bonds the clock has had since it started:
	// a kick of an older bond does not stretch them.
	if !c.on || b.tickD < c.tickD {
		c.tickD = b.tickD
	}
	if !c.on || b.idleD < c.idleD {
		c.idleD = b.idleD
	}
	delete(c.parked, b)
	c.awake[b] = struct{}{}
	if !c.on {
		c.on = true
		go c.run()
	}
	c.mu.Unlock()
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

func (c *bondClock) remove(b *Bond) {
	c.mu.Lock()
	delete(c.awake, b)
	delete(c.parked, b)
	c.mu.Unlock()
}

func (c *bondClock) run() {
	c.mu.Lock()
	t := time.NewTimer(c.tickD)
	c.mu.Unlock()
	defer t.Stop()
	var list []*Bond
	lastSlow := time.Now()
	for {
		c.mu.Lock()
		if len(c.awake) == 0 && len(c.parked) == 0 {
			c.on = false
			c.mu.Unlock()
			return
		}
		list = list[:0]
		for b := range c.awake {
			list = append(list, b)
		}
		// The slow tick is a net under a missed kick: the parked bonds are
		// looked at once in bondIdleTick.
		slow := time.Since(lastSlow) >= c.idleD
		if slow {
			lastSlow = time.Now()
			for b := range c.parked {
				list = append(list, b)
			}
		}
		c.mu.Unlock()
		for _, b := range list {
			idle := b.tick()
			c.mu.Lock()
			b.mu.Lock()
			switch _, parked := c.parked[b]; {
			case b.closed:
				delete(c.awake, b)
				delete(c.parked, b)
			case idle && b.parked:
				// (not parked any more: a kick between the tick and here
				// has put it back awake)
				if _, ok := c.awake[b]; ok {
					delete(c.awake, b)
					c.parked[b] = struct{}{}
				}
			case !idle && parked:
				// the slow look found it work and no kick came for it
				delete(c.parked, b)
				c.awake[b] = struct{}{}
			}
			b.mu.Unlock()
			c.mu.Unlock()
		}
		c.mu.Lock()
		d, fast := c.idleD, c.tickD
		if len(c.awake) > 0 {
			d = fast
		}
		c.mu.Unlock()
		t.Reset(d)
		select {
		case <-t.C:
		case <-c.kick:
			if d > fast {
				if !t.Stop() {
					select {
					case <-t.C:
					default:
					}
				}
				// woken out of the slow wait: the bond that kicked has its
				// first tick one bondTick on, as its own ticker gave it
				time.Sleep(fast)
			} else {
				// Already on the fast tick: the bond that woke is walked on
				// the next one. A round of its own for every kick would cost
				// a walk over all the bonds awake each time one of them wakes.
				<-t.C
			}
		}
	}
}

// tick is one turn of the bond's clock: it wakes the writers for hedging,
// sends ACKs nothing else carried, and sizes each leg's share from what it
// delivered. It reports whether the bond has nothing to do until one of its
// ends moves, and marks it parked then.
func (b *Bond) tick() bool {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return false
	}
	if b.parked {
		// the slow look at a parked bond: the rates are taken over the time
		// the bond worked
		b.lastRate = b.now()
	}
	now := b.now()
	if b.ackForce || (b.rcvNext != b.ackRcv || b.read != b.ackRead) && now.Sub(b.lastAck) >= bondAckGap {
		b.ackForce = false
		b.wantAckLocked()
	}
	for l := range b.legs {
		if l.rcvd != l.rcvdAcked && now.Sub(l.ackAt) >= bondAckGap {
			l.ackDue = true
		}
	}
	b.stallCheckLocked(b.now())
	if now := b.now(); now.Sub(b.lastRate) >= bondRateEvery {
		dt := now.Sub(b.lastRate).Seconds()
		b.lastRate = now
		for l := range b.legs {
			if l.busy || l.acked > 0 {
				r := float64(l.acked) / dt
				if l.rate == 0 {
					l.rate = r
				} else {
					l.rate = 0.7*l.rate + 0.3*r
				}
				c := int(l.rate * bondLegQueue.Seconds())
				if l.counts && l.minRTT > 0 {
					// Its own delay is known: keep about two round trips
					// on it, and let it grow only while no queue builds
					// (the delay stays near the least seen), so a chunk
					// given to it now is not stuck behind a long line.
					q := 2 * l.minRTT
					if q < l.minRTT+150*time.Millisecond {
						q = l.minRTT + 150*time.Millisecond
					}
					c = int(l.rate * q.Seconds())
					if l.room() <= l.cap/8 && l.delay < l.minRTT*3/2+50*time.Millisecond && c < l.cap*5/4 {
						c = l.cap * 5 / 4
					}
					if l.minRTT < bondMinRTTCap {
						// forget an old least, slowly; a leg kept busy with
						// no fresh delay to take must not grow it for ever
						// (in a quarter of an hour it overflowed)
						l.minRTT += l.minRTT / 128
					}
				} else if l.inflight >= l.cap && c < l.cap*5/4 {
					// A leg that filled its cap may be held back by it: let
					// it grow, so the cap follows the leg up as well as down.
					c = l.cap * 5 / 4
				}
				if c < bondLegCapMin {
					c = bondLegCapMin
				}
				if c > bondWindow {
					c = bondWindow
				}
				l.cap = c
			}
			l.acked, l.busy = 0, l.inflight > 0 || (l.counts && l.sent > l.peerGot)
		}
	}
	// The writers are woken only when a tick can have given them work: an ACK
	// fell due, or there is a chunk to send, resend or hedge. Waking them on
	// every tick of a bond that only waits out its ACK gap or its rate window
	// cost a wakeup for each leg fifty times a second.
	wake := len(b.pending) > 0 || len(b.unacked) > 0 || len(b.retx) > 0
	for l := range b.legs {
		// (a FIN is work only for a leg that has not sent it yet: a bond
		// half closed stays so for as long as the answer comes)
		if l.ackDue || b.finSet && !l.finSent {
			wake = true
		}
	}
	if wake {
		b.cond.Broadcast()
	}
	why := b.awakeLocked()
	idle := why == bondAsleep
	b.parked = idle
	b.mu.Unlock()
	bondAwakeTicks[why].Add(1)
	return idle
}

// What keeps a bond's ticks coming, as awakeLocked finds it. The ticks are
// counted by it for the whole process (bondAwakeTicks), so a server whose
// bonds do not sleep can be asked why.
const (
	bondAsleep    = iota // nothing to do: the bond parks
	bondAwakeData        // a chunk is queued, out or to be sent again
	bondAwakeAck         // an ACK is owed to the other end
	bondAwakeRate        // a leg's rate window is still open
	bondAwakeMark        // a leg waits for the other end to confirm what it sent
	bondAwakeN
)

var bondAwakeNames = [bondAwakeN]string{"idle", "data", "ack", "rate", "mark"}

var bondAwakeTicks [bondAwakeN]atomic.Int64

// idleLocked reports whether a tick has nothing to do until one of the ends
// moves: no chunk is queued or out, no ACK is owed, no leg's rate is due.
// Every move that ends this (a write, a read, a frame off a leg, a leg
// joining) kicks the ticker.
func (b *Bond) idleLocked() bool { return b.awakeLocked() == bondAsleep }

// awakeLocked is the first thing that still needs the ticks, or bondAsleep.
func (b *Bond) awakeLocked() int {
	if len(b.legs) == 0 {
		return bondAsleep // no leg to hedge on or to carry an ACK
	}
	if len(b.pending) > 0 || len(b.unacked) > 0 || len(b.retx) > 0 {
		return bondAwakeData
	}
	if b.rcvNext != b.ackRcv || b.read != b.ackRead || b.ackForce {
		return bondAwakeAck
	}
	why := bondAsleep
	for l := range b.legs {
		switch {
		case l.rcvd != l.rcvdAcked || l.ackDue:
			return bondAwakeAck
		case l.busy || l.acked > 0:
			why = bondAwakeRate
		case l.counts && len(l.marks) > 0:
			if why == bondAsleep {
				why = bondAwakeMark
			}
		}
	}
	return why
}

// kickLocked wakes the ticker if it is parked.
func (b *Bond) kickLocked() {
	if b.parked && !b.closed {
		b.parked = false
		b.lastRate = b.now()
		go theBondClock.add(b)
	}
}
