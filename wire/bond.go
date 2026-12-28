package wire

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	mrand "math/rand/v2"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// A kilbond:// link is one path made of several kilvater links to the same
// server, each by its own route (a CDN relay, VK's call relays, ...). Every
// TCP flow on it is cut into chunks spread over all the legs at once and put
// back in order at the server (kilvater/bond.go), so the flow gets the sum of
// the routes, and survives one of them dropping:
//
//	kilbond://<anything>?leg=<base64url kilvater:// or vkturn:// link>&leg=...[&spare=0]#name
//
// UDP takes the first leg alone. A server without bonds refuses the legs and
// the path fails as a whole, which the brain sees like any dead path.

// KindBond is a bonded kilvater path (Legs holds its legs).
const KindBond Kind = "kilbond"

func parseBond(raw string) (PathSpec, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return PathSpec{}, err
	}
	spec := PathSpec{Kind: KindBond}
	for _, l := range u.Query()["leg"] {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(l, "="))
		if err != nil {
			return PathSpec{}, errors.New("kilbond: leg is not base64url")
		}
		ls, err := ParseURI(string(b))
		if err != nil {
			return PathSpec{}, fmt.Errorf("kilbond: leg: %w", err)
		}
		if ls.Kind != KindKilvater {
			return PathSpec{}, errors.New("kilbond: legs must be kilvater")
		}
		spec.Legs = append(spec.Legs, ls)
	}
	if len(spec.Legs) < 2 || len(spec.Legs) > 4 {
		return PathSpec{}, errors.New("kilbond: needs 2 to 4 legs")
	}
	// spare=<leg number, from 0>[,...]: the legs to spare. Never all of them.
	spared := 0
	for _, v := range u.Query()["spare"] {
		for _, f := range strings.Split(v, ",") {
			if i, err := strconv.Atoi(f); err == nil && i >= 0 && i < len(spec.Legs) && !spec.Legs[i].Spare {
				spec.Legs[i].Spare = true
				spared++
			}
		}
	}
	if spared == len(spec.Legs) {
		for i := range spec.Legs {
			spec.Legs[i].Spare = false
		}
	}
	first := spec.Legs[0]
	spec.Host, spec.Port, spec.SNI = first.Host, first.Port, first.SNI
	if f, err := url.PathUnescape(u.Fragment); err == nil && f != "" {
		spec.ID = f
	} else {
		spec.ID = "kilbond"
	}
	return spec, nil
}

type bondWire struct {
	spec  PathSpec
	legs  []*kilWire
	tune  *bondTune // tests; nil = the package defaults
	stats []legCount

	// A leg that never got into a flow rests before the next flows try it (see
	// bondLegRest): unix ms until when, and how long the rest was.
	restTill, restFor []atomic.Int64

	// What each leg did with the last UDP stream asked of it and when:
	// legHolds, legSilent, legAnswers (see DialPacket, legUDP).
	udp []atomic.Int64
	// net counts the networks the device has been on (NetChanged): what a
	// stream opened on one says of its leg is not noted on the next.
	net atomic.Int32
	// netAt is when the device came onto that network, and seen the
	// last network each leg was refreshed on (Refresh): until then a leg's
	// streams may still ride a connection of the network left behind, and
	// their silence is not held against the leg (legFresh).
	netAt atomic.Pointer[time.Time]
	seen  []atomic.Int32

	// what the flows waited on chunks out of order, downstream (see kilvater.BondStats)
	holes, holeMs, holeMax, oooMax, dup atomic.Int64

	whole legCount // only its why: how flows failed before their first byte (lost)
}

// Why a flow over the bond failed before its first byte, counted for the bond
// as a whole (the entry "*" of BondStats). The legs' own counts do not say it:
// a leg fails and the flow lives on the others.
const (
	lostNoOpen = "flow:noopen" // no leg opened; also what a phone with no network at all gives
	lostEnded  = "flow:ended"  // legs opened and all ended, the node's answer on none
	lostCut    = "flow:cut"    // the node had answered, then every leg ended
	// Nothing from the node by the first-byte deadline: the path, or a target
	// that takes long to connect to. The node answers a join only once it has
	// the target, so from here the two look alike.
	lostMute   = "flow:mute"
	lostNoByte = "flow:nobyte" // the node had the target by then; the target sent nothing
)

// lost names why a flow that brought no byte failed; "" when it did not fail,
// or was given up for a reason that says nothing of the bond (the app left, a
// sweep was over). late: it was given up at the first-byte deadline.
func lost(out Outcome, answered, targetFailed, late bool) string {
	switch {
	case targetFailed:
	case out == OutcomeError && !answered:
		return lostEnded
	case out == OutcomeError:
		return lostCut
	case out == OutcomeCanceled && late && !answered:
		return lostMute
	case out == OutcomeCanceled && late:
		return lostNoByte
	}
	return ""
}

// firstRead notes that something was read from r.
type firstRead struct {
	r   io.Reader
	got *atomic.Bool
}

func (f firstRead) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if n > 0 {
		f.got.Store(true)
	}
	return n, err
}

// legCount is what one leg did over all the bond's flows this session.
type legCount struct {
	down, up            atomic.Int64 // bytes read and written on the leg's streams, frames included
	drops, backs, fails atomic.Int64 // dropped while carrying, back into a flow after a drop, opens that failed

	rests, hedges, retx atomic.Int64 // from the bond: rested as stalled, carried a copy of a held-up chunk, a lost one again
	rtt, minRTT, durMs  atomic.Int64 // ms: the last leg's smoothed chunk delay, the least seen, time the legs ran
	heard               atomic.Int64 // ms since legEpoch the far end was last read from on the leg, this network (heardIn)

	mu  sync.Mutex
	why map[string]int64 // why legs failed to open or ended, by cause
}

// maxLegWhy caps the causes kept apart for one leg.
const maxLegWhy = 12

func (c *legCount) cause(k string, n int64) {
	c.mu.Lock()
	if c.why == nil {
		c.why = map[string]int64{}
	}
	if _, ok := c.why[k]; !ok && len(c.why) >= maxLegWhy {
		k = "other"
	}
	c.why[k] += n
	c.mu.Unlock()
}

// causes is a copy of why; nil when there are none.
func (c *legCount) causes() map[string]int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.why)
}

// ended takes in what one leg did in a flow (kilvater.LegStats).
func (c *legCount) ended(st kilvater.LegStats) {
	c.rests.Add(int64(st.Rests))
	c.hedges.Add(int64(st.Hedges))
	c.retx.Add(int64(st.Retx))
	c.durMs.Add(st.Dur.Milliseconds())
	if st.RTT > 0 {
		c.rtt.Store(st.RTT.Milliseconds())
	}
	if m := st.MinRTT.Milliseconds(); m > 0 && (c.minRTT.Load() == 0 || m < c.minRTT.Load()) {
		c.minRTT.Store(m)
	}
	for k, n := range st.Ends {
		if k != "done" { // the flow ended: not the leg's doing
			c.cause(k, int64(n))
		}
	}
}

// BondLegStat is one leg of a bond for the status (and Orden's journal):
// how much it carried and how often it dropped out and came back.
type BondLegStat struct {
	Leg   string `json:"leg"`
	Down  int64  `json:"d"`
	Up    int64  `json:"u"`
	Drops int64  `json:"drop,omitempty"`
	Backs int64  `json:"back,omitempty"`
	Fails int64  `json:"fail,omitempty"`

	Rests  int64            `json:"st,omitempty"`   // times the bond rested it as stalled
	Hedges int64            `json:"hg,omitempty"`   // copies of a held-up chunk it carried
	Retx   int64            `json:"rx,omitempty"`   // chunks it carried again after another leg lost them
	RTT    int64            `json:"rtt,omitempty"`  // ms, smoothed: a chunk out to the far end having it
	MinRTT int64            `json:"mrtt,omitempty"` // ms, the least seen
	Ms     int64            `json:"ms,omitempty"`   // how long its legs ran
	Why    map[string]int64 `json:"why,omitempty"`  // causes of its fails and drops; on "*", of flows lost before a byte (lostNoOpen...)

	// On the entry named "*" only, for the bond as a whole (downstream):
	Holes   int64 `json:"ho,omitempty"`  // times the order waited for a missing chunk
	HoleMs  int64 `json:"hw,omitempty"`  // ms spent waiting so
	HoleMax int64 `json:"hm,omitempty"`  // the longest wait, ms
	OOOMax  int64 `json:"ooo,omitempty"` // the most bytes held out of order
	Dup     int64 `json:"dup,omitempty"` // bytes that arrived twice
}

// BondStater is a wire made of legs that can say what each carried.
type BondStater interface{ BondStats() []BondLegStat }

// BondStats reports each leg, in the link's order.
func (w *bondWire) BondStats() []BondLegStat {
	out := make([]BondLegStat, len(w.legs))
	for i, l := range w.legs {
		out[i] = BondLegStat{Leg: l.Spec().ID}
		if i < len(w.stats) {
			c := &w.stats[i]
			out[i].Down, out[i].Up = c.down.Load(), c.up.Load()
			out[i].Drops, out[i].Backs, out[i].Fails = c.drops.Load(), c.backs.Load(), c.fails.Load()
			out[i].Rests, out[i].Hedges, out[i].Retx = c.rests.Load(), c.hedges.Load(), c.retx.Load()
			out[i].RTT, out[i].MinRTT, out[i].Ms = c.rtt.Load(), c.minRTT.Load(), c.durMs.Load()
			out[i].Why = c.causes()
		}
	}
	if why := w.whole.causes(); w.holes.Load() > 0 || w.dup.Load() > 0 || len(why) > 0 {
		out = append(out, BondLegStat{Leg: "*", Holes: w.holes.Load(), HoleMs: w.holeMs.Load(),
			HoleMax: w.holeMax.Load(), OOOMax: w.oooMax.Load(), Dup: w.dup.Load(), Why: why})
	}
	return out
}

// flowEnded takes in a finished flow's bond counts.
func (w *bondWire) flowEnded(st kilvater.BondStats) {
	w.holes.Add(int64(st.Holes))
	w.holeMs.Add(st.HoleWait.Milliseconds())
	w.dup.Add(int64(st.DupBytes))
	if v := st.HoleMax.Milliseconds(); v > w.holeMax.Load() {
		w.holeMax.Store(v)
	}
	if v := int64(st.OOOMax); v > w.oooMax.Load() {
		w.oooMax.Store(v)
	}
}

func (w *bondWire) count(i int) *legCount {
	if i < len(w.stats) {
		return &w.stats[i]
	}
	return nil
}

// countedLeg counts a leg's bytes into its legCount.
type countedLeg struct {
	net.Conn
	c *legCount

	on  int32         // the network the stream was opened on
	cur *atomic.Int32 // the network the device is on (bondWire.net)
}

func (l countedLeg) Read(p []byte) (int, error) {
	n, err := l.Conn.Read(p)
	if n > 0 {
		l.c.down.Add(int64(n))
		if l.cur == nil || l.cur.Load() == l.on { // a stream from the network before says nothing of this one
			h := time.Since(legEpoch).Milliseconds() + 1
			l.c.heard.Store(h)
			if l.cur != nil && l.cur.Load() != l.on { // NetChanged came between: take it back
				l.c.heard.CompareAndSwap(h, 0)
			}
		}
	}
	return n, err
}

func (l countedLeg) Write(p []byte) (int, error) {
	n, err := l.Conn.Write(p)
	l.c.up.Add(int64(n))
	return n, err
}

// CutsWrites and WriteCut pass on the stream's (kilvater.Cutter).
func (l countedLeg) CutsWrites() bool { return cutsWrites(l.Conn) }

func (l countedLeg) WriteCut(p []byte, next func() int) error {
	err := l.Conn.(kilvater.Cutter).WriteCut(p, next)
	if err == nil {
		l.c.up.Add(int64(len(p)))
	}
	return err
}

func cutsWrites(c net.Conn) bool {
	k, ok := c.(kilvater.Cutter)
	return ok && k.CutsWrites()
}

// bondTune is how a bond's legs are kept up (see bondLegRetry).
type bondTune struct {
	retry, retryMax       time.Duration
	tries, rejoins, alone int
}

func (w *bondWire) tuning() bondTune {
	if w.tune != nil {
		return *w.tune
	}
	return bondTune{bondLegRetry, bondLegRetryMax, bondLegTries, bondLegRejoins, bondLegRejoinsAlone}
}

// bondLegRest is how long a leg that never got into a flow is left alone by the
// flows that follow, doubling up to bondLegRestMax while it keeps failing. Off
// the mobile networks the CDN leg's door answers every flow with its cover
// site: without the rest each flow knocks on it bondLegTries+1 times, on the
// port the bond is there to spare. A flow that outlives the rest tries the leg
// then; a leg that got in rests no more.
var (
	bondLegRest    = 20 * time.Second
	bondLegRestMax = 2 * time.Minute
)

// resting is how much longer leg i is left alone.
func (w *bondWire) resting(i int) time.Duration {
	if i >= len(w.restTill) {
		return 0
	}
	return time.Until(time.UnixMilli(w.restTill[i].Load()))
}

// rested notes how leg i's tries in a flow ended: in (it carried) or never in.
func (w *bondWire) rested(i int, in bool) {
	if i >= len(w.restTill) {
		return
	}
	if in {
		w.restFor[i].Store(0)
		w.restTill[i].Store(0)
		return
	}
	d := time.Duration(w.restFor[i].Load()) * 2
	if d < bondLegRest {
		d = bondLegRest
	}
	if d > bondLegRestMax {
		d = bondLegRestMax
	}
	w.restFor[i].Store(int64(d))
	w.restTill[i].Store(time.Now().Add(d).UnixMilli())
}

func newBond(s PathSpec) (Wire, error) {
	ws := make([]*kilWire, 0, len(s.Legs))
	for _, ls := range s.Legs {
		ls := ls
		w, err := newKilWire(ls, func(ctx context.Context) (net.Conn, error) {
			return dialSecure(ctx, ls, false)
		})
		if err != nil {
			for _, o := range ws {
				o.Close()
			}
			return nil, err
		}
		// A leg's handshakes are not paced (above), so the pacing never keeps
		// a leg on a connection past its rotation limit either.
		w.mux.held = nil
		ws = append(ws, w)
	}
	return &bondWire{spec: s, legs: ws, stats: make([]legCount, len(ws)),
		restTill: make([]atomic.Int64, len(ws)), restFor: make([]atomic.Int64, len(ws)),
		udp: make([]atomic.Int64, len(ws)), seen: make([]atomic.Int32, len(ws))}, nil
}

func (w *bondWire) ID() string           { return w.spec.ID }
func (w *bondWire) Spec() PathSpec       { return w.spec }
func (w *bondWire) NeedsHandshake() bool { return w.legs[0].NeedsHandshake() }

func (w *bondWire) Close() error {
	for _, l := range w.legs {
		l.Close()
	}
	return nil
}

// Refresh refreshes the legs side by side: one that waits on its connection
// (a dial under way, a PING) does not keep the others on theirs meanwhile.
func (w *bondWire) Refresh(t time.Time) {
	// The network first, then its time: NetChanged stores them the other
	// way round, so the time read is never older than the network's.
	net := w.net.Load()
	fresh := true
	if at := w.netAt.Load(); at != nil {
		fresh = !t.Before(*at) // by the monotonic clock, as the legs compare
	}
	var wg sync.WaitGroup
	for i, l := range w.legs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.Refresh(t)
			for fresh && i < len(w.seen) {
				if old := w.seen[i].Load(); old >= net || w.seen[i].CompareAndSwap(old, net) {
					break
				}
			}
		}()
	}
	wg.Wait()
}

// legFresh reports whether leg i has been refreshed on network net: whether a
// stream opened on it now rides a connection of that network.
func (w *bondWire) legFresh(net int32, i int) bool {
	return i >= len(w.seen) || w.seen[i].Load() >= net
}

// streamNet is the network a stream leg i opens now is on: the one before, if
// the leg is not refreshed yet and the stream may ride its old connection.
// Ask before the stream takes its connection.
func (w *bondWire) streamNet(i int) int32 {
	n := w.net.Load()
	if !w.legFresh(n, i) {
		n--
	}
	return n
}

// NetChanged drops what the legs did for UDP: it was learnt on the network
// left behind, or before the device slept, and the clock the marks run out
// by stood still meanwhile. Every leg is asked for its answer again. at is
// when the device came onto the network: a leg refreshed to that time or
// later is on it.
func (w *bondWire) NetChanged(at time.Time) {
	w.netAt.Store(&at)
	w.net.Add(1)
	for i := range w.udp {
		w.udp[i].Store(0)
	}
	for i := range w.stats { // what the legs did on the old network says nothing of this one
		w.stats[i].heard.Store(0)
	}
}

// bondDialStagger is how long Dial gives a leg to open before the next leg
// starts beside it. One at a time under the caller's one deadline, a first leg
// whose entry took the SYN and went silent used the whole deadline up: the bond
// failed with its other legs alive, and the leg never rested (the rest is set by
// a flow, and no flow started).
var bondDialStagger = 1500 * time.Millisecond

// Dial opens the first leg that opens; the others open when the flow starts.
// The legs start in order, the next one when the one before failed or has not
// opened within bondDialStagger; the first to open carries the flow's start. A
// leg that failed, or was overtaken by a leg started after it, rests (see
// bondLegRest): the flows that follow start with the legs that answer. With
// no leg open nothing rests: that is the network, not a leg.
func (w *bondWire) Dial(ctx context.Context) (Session, error) {
	// The legs that are not resting first, then the resting ones: a flow
	// never fails for a rest. A spared leg written first (spare=0, the CDN
	// leg that lives under the white lists) stays first: a flow started on it
	// has it at once, bondSpareJoin is for a spared leg written after others.
	order := make([]int, 0, len(w.legs))
	for _, rest := range []bool{false, true} {
		for i := range w.legs {
			if (w.resting(i) > 0) == rest {
				order = append(order, i)
			}
		}
	}
	type opened struct {
		n   int // the place in order
		st  net.Conn
		err error
		on  int32 // the network the stream is on (streamNet)
	}
	dctx, cancel := context.WithCancel(ctx)
	out := make(chan opened, len(order))
	next, pending := 0, 0
	start := func() {
		n := next
		next++
		pending++
		go func() {
			on := w.streamNet(order[n])
			st, err := w.legs[order[n]].openTunnel(dctx)
			out <- opened{n, st, err, on}
		}()
	}
	start()
	stagger := time.NewTimer(bondDialStagger)
	defer stagger.Stop()
	failed := make([]bool, len(order))
	var last error
	for pending > 0 {
		var tick <-chan time.Time
		if next < len(order) {
			tick = stagger.C
		}
		select {
		case r := <-out:
			pending--
			if r.err != nil {
				last, failed[r.n] = r.err, true
				if ctx.Err() != nil {
					cancel()
					if errors.Is(ctx.Err(), context.DeadlineExceeded) {
						w.whole.cause(lostNoOpen, 1)
					}
					go func(left int) { // nor one that opened as the dial was given up
						for ; left > 0; left-- {
							if l := <-out; l.err == nil {
								l.st.Close()
							}
						}
					}(pending)
					return nil, last
				}
				if next < len(order) {
					start()
					if !stagger.Stop() {
						select {
						case <-stagger.C:
						default:
						}
					}
					stagger.Reset(bondDialStagger)
				}
				continue
			}
			for n := 0; n < next; n++ {
				if n != r.n && (failed[n] || n < r.n) {
					w.rested(order[n], false)
					if lc := w.count(order[n]); lc != nil {
						lc.fails.Add(1)
						lc.cause("open:dial", 1)
					}
				}
			}
			cancel()
			go func(left int) { // a leg that opened after the first one is not kept
				for ; left > 0; left-- {
					if l := <-out; l.err == nil {
						l.st.Close()
					}
				}
			}(pending)
			return &bondSession{w: w, first: r.st, firstLeg: order[r.n], firstNet: r.on}, nil
		case <-tick:
			start()
			stagger.Reset(bondDialStagger)
		}
	}
	cancel()
	if !errors.Is(ctx.Err(), context.Canceled) { // else the flow went by another path
		w.whole.cause(lostNoOpen, 1)
	}
	return nil, last
}

// DialPacket: UDP rides one leg alone. Not the first as written, which in
// the bonds handed out is the spared one and may be resting while the others
// carry: a leg that is neither first, then a spared one, then a resting one,
// and the next in line if a leg does not open (KV-11).
//
// A stream that opened is only asked for. A leg whose edge answers 403 or
// 502 on a live connection would be taken there and the association die at
// its first read, with the other legs never tried: a leg is taken once the
// server has answered 200, which it does before it reads a byte of the
// stream, and one that refuses rests (KV-R3).
//
// No answer within bondAnswerWait is not a refusal. It is a connection gone
// quiet, or an edge that holds a request until its body starts, and the two
// look the same from here. The stream is kept and the next legs are asked;
// if none answers, the first one kept is handed out unanswered, as every
// stream was before, and watched: 200 after the first datagram marks the leg
// legHolds and its next streams are not made to wait, a refusal rests it. A
// leg that stayed silent while another answered goes behind the others until
// it answers, or bondSilentFor is over. None of this touches the rest of a
// leg that has not answered: that is the flows' word on it.
//
// The wait is a round trip before the first datagram of each association,
// a DNS query among them. A leg that has just answered is not asked to
// prove it again: for bondAnswerTrust its streams are handed out at once,
// inside a trustPacket. A stream refused there, or not answered in
// bondAnswerWait, ends the trust and is not the association's end: what was
// written is sent again on a stream asked for the slow way.
func (w *bondWire) DialPacket(ctx context.Context) (PacketSession, error) {
	return w.dialPacket(ctx, -1)
}

// dialPacket is DialPacket with the leg at untrusted, if any, asked the slow
// way whatever its mark: the leg a trusted stream has just failed on.
func (w *bondWire) dialPacket(ctx context.Context, untrusted int) (PacketSession, error) {
	net := w.net.Load()
	order := w.packetOrder()
	sort.SliceStable(order, func(a, b int) bool {
		return w.legUDP(order[a]) != legSilent && w.legUDP(order[b]) == legSilent
	})
	var last error
	var kept PacketSession // the first stream left unanswered
	keptLeg, keptFresh := -1, true
	// take hands s out. A stream kept unanswered is closed, and its leg is
	// marked silent once another leg has answered: now, or when the stream
	// taken without its answer gets one (the marking is then returned). It
	// is marked for this network, whichever the answering leg's stream is
	// counted to. Not a leg whose stream was opened before its refresh on
	// this network: the connection it rode may be the last network's, dead
	// in silence.
	take := func(s PacketSession, answered bool) (silent func()) {
		if kept == nil || kept == s {
			return nil
		}
		kept.Close()
		if !keptFresh {
			return nil
		}
		leg, cur := keptLeg, net // net is changed below for the kept stream
		mark := func() { w.noteLeg(cur, leg, legSilent) }
		if !answered {
			return mark
		}
		mark()
		return nil
	}
	for n, i := range order {
		tctx, cancel := ctx, context.CancelFunc(func() {})
		if n < len(order)-1 {
			tctx, cancel = context.WithTimeout(ctx, bondPacketTry)
		}
		fresh := w.legFresh(net, i) // before the stream takes its connection
		// A stream of a leg not yet refreshed may ride a connection of the
		// network left behind: it is counted as that network's, so that
		// neither its answer nor its refusal or end marks or rests the leg.
		snet := net
		if !fresh {
			snet--
		}
		s, err := w.legs[i].DialPacket(tctx)
		cancel()
		if err != nil {
			last = err
			if ctx.Err() != nil {
				break // the flow gave up: no word on the leg
			}
			if fresh && w.net.Load() == net { // else it may be the last network's connection that failed
				w.rested(i, false)
			}
			continue
		}
		a, ok := s.(streamAnswer)
		if !ok {
			w.rested(i, true)
			take(s, true)
			return s, nil
		}
		var mark int64
		if i < len(w.udp) {
			mark = w.udp[i].Load()
		}
		switch st := w.markState(i, mark); {
		case st == legHolds:
			go w.watchUnanswered(snet, i, a, take(s, false), mark)
			return s, nil
		case st == legAnswers && i != untrusted:
			return w.trusted(snet, i, mark, s, a, take(s, false)), nil
		}
		actx, acancel := context.WithTimeout(ctx, bondAnswerWait)
		err = a.answered(actx)
		acancel()
		switch {
		case err == nil:
			w.noteLeg(snet, i, legAnswers)
			w.rested(i, true)
			take(s, true)
			return s, nil
		case ctx.Err() != nil:
			s.Close()
			last = err
		case errors.Is(err, context.DeadlineExceeded):
			if kept == nil {
				kept, keptLeg, keptFresh = s, i, fresh
			} else {
				s.Close()
			}
			last = err
			continue
		default: // refused, or the stream broke
			s.Close()
			last = err
			if fresh && w.net.Load() == net {
				w.rested(i, false)
			}
			continue
		}
		break
	}
	if kept != nil {
		if ctx.Err() == nil {
			if !keptFresh {
				net--
			}
			go w.watchUnanswered(net, keptLeg, kept.(streamAnswer), nil, 0)
			return kept, nil
		}
		kept.Close()
	}
	return nil, last
}

// What a leg did with the last UDP stream asked of it (bondWire.udp, kept
// with the time in ms above the two bits of it).
const (
	legHolds   = 1 // answered 200 only after the first datagram: its edge holds requests
	legSilent  = 2 // gave no answer while another leg did, or when trusted; for bondSilentFor
	legAnswers = 3 // answered 200 in time; trusted for bondAnswerTrust
)

func (w *bondWire) legUDP(i int) int32 {
	if i >= len(w.udp) {
		return 0
	}
	return w.markState(i, w.udp[i].Load())
}

// markState is legState of leg i's mark v, but past bondCarryFresh an answer
// is trusted on only while the leg is heard from: one silent since may have
// died with no sign yet.
func (w *bondWire) markState(i int, v int64) int32 {
	st := legState(v)
	if st == legAnswers && time.Since(legEpoch)-time.Duration(v>>2)*time.Millisecond > bondCarryFresh && !w.heardIn(i, bondCarryFresh) {
		return 0
	}
	return st
}

// heardIn reports whether the far end was read from on leg i within d, on
// the network the device is on (the clock is the monotonic one of legEpoch).
func (w *bondWire) heardIn(i int, d time.Duration) bool {
	if i >= len(w.stats) {
		return false
	}
	h := w.stats[i].heard.Load()
	age := time.Since(legEpoch).Milliseconds() + 1 - h
	return h > 0 && age >= 0 && age < d.Milliseconds()
}

// legState is what the mark v says of its leg now: nothing once its time is up.
func legState(v int64) int32 {
	st, age := int32(v&3), time.Since(legEpoch)-time.Duration(v>>2)*time.Millisecond
	if st == legSilent && age > bondSilentFor || st == legAnswers && age > bondAnswerTrust || st == legHolds && age > bondHoldsFor {
		return 0
	}
	return st
}

// noteLeg is setLegUDP for what a stream opened on network net has shown:
// nothing, if the device has left that network since.
func (w *bondWire) noteLeg(net int32, i int, v int32) {
	if i >= len(w.udp) || w.net.Load() != net {
		return
	}
	m := legMark(v)
	w.udp[i].Store(m)
	if w.net.Load() != net {
		w.udp[i].CompareAndSwap(m, 0) // NetChanged ran beside the store
	}
}

func (w *bondWire) setLegUDP(i int, v int32) {
	if i < len(w.udp) {
		w.udp[i].Store(legMark(v))
	}
}

// legEpoch is what a mark's time counts from: the monotonic clock, which a
// phone's wall clock set back does not stretch a mark's life by. It stands
// still while the device sleeps: NetChanged, called when the network changes
// or is given back, drops the marks, and Refresh is no place for that, being
// called for every flow whose first byte was late. A sleep the platform says
// nothing of leaves them: a trusted leg whose connection died meanwhile costs
// one wait for an answer (trustPacket), one known to hold loses the mark with
// the first stream that ends unanswered (watchUnanswered).
var legEpoch = time.Now()

func legMark(v int32) int64 { return time.Since(legEpoch).Milliseconds()<<2 | int64(v) }

// watchUnanswered waits for the answer to a stream handed out without one.
// It ends with the stream: closing it settles the answer. silent marks the
// leg that gave no answer before this one was taken, or is nil: it is
// called once this one has answered.
//
// held is zero for the last leg left, which waited for its answer in vain:
// 200 now marks it legHolds, its edge holds requests. Otherwise the stream
// was handed out on that mark, and held is the mark: 200 leaves it as it is,
// so that it runs out bondHoldsFor after the leg last proved it by an awaited
// answer that did not come; a stream that ends unanswered takes the mark
// away, and the leg's next stream waits for its answer beside the others.
// A refusal rests the leg either way, on the network it was given on: off
// the mobile networks a door answers with its cover site, and that answer,
// come late, says nothing of the leg on the network the device is on now.
func (w *bondWire) watchUnanswered(net int32, i int, a streamAnswer, silent func(), held int64) {
	err := a.answered(context.Background())
	var se *H2StatusError
	switch {
	case err == nil:
		if held == 0 {
			w.noteLeg(net, i, legHolds)
		}
		if silent != nil {
			silent()
		}
	case w.net.Load() != net:
		// The stream was of the network left behind, and so is its end.
	case errors.As(err, &se):
		w.setLegUDP(i, 0)
		w.rested(i, false)
	case held != 0:
		w.udp[i].CompareAndSwap(held, 0)
	}
}

// ErrBondLegsGone ends a UDP association whose stream was handed out on a
// leg's trust when neither that leg nor another took it. It says the bond's
// legs went away under the association, not that the path refuses UDP.
var ErrBondLegsGone = errors.New("bond: the trusted leg did not answer and no other took the stream")

// trustPacket is a UDP stream of a trusted leg, handed out before the
// server's answer to it (see DialPacket). Until the answer comes it keeps
// what is written, up to bondTrustKeep. If the stream is refused or stays
// unanswered, the leg loses its trust, the stream is closed and another is
// asked for the slow way, on whichever leg answers; what was kept goes there
// first. The flow above sees none of it but the delay.
//
// A stream that was only slow to answer may have carried those datagrams
// already: they then reach their target twice, the second time from another
// port, as UDP is free to do. And if no leg takes the stream, what was
// written is lost with the association (ErrBondLegsGone), where the slow way
// would have failed on opening and left the datagram for the next path: the
// price of the round trip saved, paid only inside the trust of a leg that has
// just answered.
type trustPacket struct {
	w      *bondWire
	net    int32 // the network the stream was opened on (bondWire.net)
	leg    int
	silent func() // marks the leg that gave no answer before this one was taken, or nil
	mark   int64  // the leg's mark the stream was handed out on
	stop   context.CancelFunc
	landed chan struct{} // closed once cur is the stream to read, or err is set

	wmu sync.Mutex // one write at a time: the flow's, or the kept ones going again

	mu     sync.Mutex
	cur    PacketSession
	sent   []trustSent
	size   int
	full   bool // a datagram did not fit: nothing after it is kept
	done   bool
	closed bool
	err    error
}

type trustSent struct {
	p      []byte
	target Target
}

// bondTrustKeep is how much of an association's first datagrams a
// trustPacket keeps for another leg.
const bondTrustKeep = 16 << 10

func (w *bondWire) trusted(net int32, i int, mark int64, s PacketSession, a streamAnswer, silent func()) PacketSession {
	ctx, stop := context.WithCancel(context.Background())
	t := &trustPacket{w: w, net: net, leg: i, silent: silent, mark: mark, stop: stop, landed: make(chan struct{}), cur: s}
	go t.land(ctx, a, bondAnswerWait)
	return t
}

func (t *trustPacket) land(ctx context.Context, a streamAnswer, wait time.Duration) {
	defer close(t.landed)
	defer t.stop()
	actx, cancel := context.WithTimeout(ctx, wait)
	err := a.answered(actx)
	cancel()
	w := t.w
	t.mu.Lock()
	if t.closed {
		t.done, t.err = true, net.ErrClosed
		t.mu.Unlock()
		return
	}
	if err == nil {
		t.done, t.sent = true, nil
		t.mu.Unlock()
		// Renewed only if no other stream has changed the leg's mark since.
		w.udp[t.leg].CompareAndSwap(t.mark, legMark(legAnswers))
		w.rested(t.leg, true)
		if t.silent != nil {
			t.silent()
		}
		return
	}
	old := t.cur
	t.mu.Unlock()
	switch {
	case w.net.Load() != t.net:
		// The device left the network the stream was opened on: its silence,
		// its end or its refusal is that network's, and says nothing of the
		// leg here.
	case errors.Is(err, context.DeadlineExceeded):
		// Quiet when its answer was due; not if it has answered another
		// stream since.
		w.udp[t.leg].CompareAndSwap(t.mark, legMark(legSilent))
	default: // refused, or the stream broke
		w.udp[t.leg].CompareAndSwap(t.mark, 0)
		w.rested(t.leg, false)
	}
	old.Close()
	// Time for a leg that does not open and for each one's answer; this leg
	// is asked the slow way, whatever another stream has marked it since.
	dctx, dcancel := context.WithTimeout(ctx, bondPacketTry+time.Duration(len(w.legs))*bondAnswerWait)
	next, derr := w.dialPacket(dctx, t.leg)
	dcancel()
	t.wmu.Lock()
	defer t.wmu.Unlock()
	t.mu.Lock()
	sent := t.sent
	t.done, t.sent = true, nil
	switch {
	case t.closed:
		if derr == nil {
			next.Close()
		}
		t.err = net.ErrClosed
	case derr != nil:
		t.err = fmt.Errorf("%w: %v", ErrBondLegsGone, derr)
	default:
		t.cur = next // Close reaches it from here on, a stuck write below too
	}
	failed := t.err != nil
	t.mu.Unlock()
	if failed {
		return
	}
	for _, d := range sent {
		next.WritePacket(d.p, d.target)
	}
}

func (t *trustPacket) WritePacket(p []byte, target Target) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	t.mu.Lock()
	cur, done, err := t.cur, t.done, t.err
	t.mu.Unlock()
	if done {
		if err != nil {
			return err
		}
		return cur.WritePacket(p, target)
	}
	// What a failure of the stream means is for land to say; a datagram the
	// stream would not carry on any leg is the caller's to hear of.
	if err := cur.WritePacket(p, target); errors.Is(err, errKilUDPTarget) {
		return err
	}
	t.mu.Lock()
	if !t.done && !t.full {
		if t.size+len(p) <= bondTrustKeep {
			t.sent = append(t.sent, trustSent{append([]byte(nil), p...), target})
			t.size += len(p)
		} else {
			t.full = true // no later one either: a stream is not sent with a hole in it
		}
	}
	t.mu.Unlock()
	return nil
}

func (t *trustPacket) ReadPacket() ([]byte, Target, error) {
	<-t.landed // no datagram comes before the answer
	if t.err != nil {
		return nil, Target{}, t.err
	}
	return t.cur.ReadPacket()
}

func (t *trustPacket) Close() error {
	t.mu.Lock()
	t.closed = true
	cur := t.cur
	t.mu.Unlock()
	t.stop()
	return cur.Close()
}

// bondPacketTry is how long a leg has to open for UDP while another is left
// to try.
var bondPacketTry = 4 * time.Second

// bondAnswerWait is how long a UDP stream waits for the server's answer
// before the next leg is asked. A refusal comes in one round trip.
var bondAnswerWait = time.Second

// bondAnswerTrust is how long a leg that answered a UDP stream (and, past
// bondCarryFresh, is still heard from: legUDP) is handed
// the next ones without the wait; bondSilentFor is how long one that gave no
// answer while another did stays behind the others. 90 s, not 30, but past
// 30 s (bondCarryFresh) only for a leg whose TCP flows were read from lately
// (heard: UDP reads do not count): a page whose other requests run is followed
// by a click whose DNS query would otherwise wait a round trip again; a leg
// quiet that long proves it again, as before. A leg that died silently in that time (sleep without a
// network change, a NAT that forgot it) costs the next association
// bondAnswerWait, what was written goes again on another leg (bondTrustKeep)
// and may so reach the target twice from another port, and with no other leg
// taking a stream the association ends (ErrBondLegsGone) with its first
// datagram lost.
var (
	bondAnswerTrust = 90 * time.Second
	bondSilentFor   = 2 * time.Minute
	// bondHoldsFor is how long a leg whose answer came only after the first
	// datagram is taken for one whose edge holds requests. Its own streams
	// do not renew the mark: a leg that was only slow once is asked the slow
	// way again, and one whose edge does hold costs an association a
	// bondAnswerWait once in that time. No edge of the fleet holds (12 legs
	// asked, direct, relayed and through both CDNs, 19.12.2026).
	bondHoldsFor = 10 * time.Minute
)

func (w *bondWire) packetOrder() []int {
	order := make([]int, 0, len(w.legs))
	for _, rest := range []bool{false, true} {
		for _, spare := range []bool{false, true} {
			for i, l := range w.legs {
				if (w.resting(i) > 0) == rest && l.Spec().Spare == spare {
					order = append(order, i)
				}
			}
		}
	}
	return order
}

var _ PacketWire = (*bondWire)(nil)

type bondSession struct {
	w        *bondWire
	first    net.Conn
	firstLeg int
	firstNet int32 // the network first is on
	once     sync.Once
}

func (s *bondSession) Close() error {
	s.once.Do(func() { s.first.Close() })
	return nil
}

// bondSpareJoin is how long a flow waits before its spared leg (spare=, the
// paid one) is opened and joined, unless that leg is the one it was dialed
// on (spare=0: Dial asks it first, so such a bond saves nothing here) or no
// other leg carries (othersCarry): then it joins at once, as before, for the
// first leg may be the one the white lists froze. The price: legs frozen with
// no NetChanged are still taken to carry until bondCarryFresh runs out, and
// a flow in that window has its spared leg after the wait. With another leg carrying, a
// web or API request is done inside the wait and costs the spared edge no
// JOIN, PADs and their answers; a longer flow has it after the wait, and a
// flow whose first leg ended (refused or dropped) at once.
var bondSpareJoin = 300 * time.Millisecond

// Defaults for bondTune. bondLegRetry is how long a dead leg waits before it is opened again, and
// bondLegTries how many times in a row it may fail before it is let go when
// it never got in. A leg that has carried the flow is opened again after a
// drop (a route that blinks comes back into the flow), the pause doubling up to
// bondLegRetryMax, bondLegRejoins times in a row, or bondLegRejoinsAlone when no
// other leg is carrying (the server may have lost the bond: the flow should
// fail, not hang). bondLegRejoins = 12 keeps a leg trying for ~79 s
// (1+2+4+8×9): a VK TURN leg cut for even 10 s only comes back once vkturn
// gives its silent tunnel up (giveUp 40 s) and opens a fresh one; with 6
// (~31 s) the leg let go just before that (measured from NSK 16.11).
const (
	bondLegRetry        = time.Second
	bondLegRetryMax     = 8 * time.Second
	bondLegTries        = 4
	bondLegRejoins      = 12
	bondLegRejoinsAlone = 2
)

// bondRestJoin is how long a resting leg leaves a flow to the others while the
// server has not answered it. The first leg can take what is sent and let
// nothing back (a frozen route): with the other legs resting for up to
// bondLegRestMax the flow then waited until its first-byte deadline, on a bond
// that had a way through.
const bondRestJoin = time.Second

// bondCarryFresh: a leg the far end was heard on this recently is taken to
// carry a new flow beside its first leg (othersCarry).
const bondCarryFresh = 30 * time.Second

// othersCarry reports whether a leg other than spared leg i and the flow's
// first leg is there to carry it now: not spared, not resting, and heard from
// lately. A leg not yet heard (the first flows, a leg whose opens hang) does
// not count: the first leg may be frozen, and the spared one is then the way.
func (s *bondSession) othersCarry(i int) bool {
	for j, l := range s.w.legs {
		if j != i && j != s.firstLeg && !l.Spec().Spare && s.w.resting(j) <= 0 && s.w.heardIn(j, bondCarryFresh) {
			return true
		}
	}
	return false
}

// bondAskWait is how many retry pauses a leg asked for a bare flow (spent, or
// up before its rest was over) has to open and to say something: an entrance
// that takes the stream and stays mute would hold up a flow that is over.
const bondAskWait = 5

// askedLeg is the stream of such a leg: closed if nothing is read in time, and
// counted in silent till then.
type askedLeg struct {
	net.Conn
	silent *atomic.Int32
	once   sync.Once
	timer  *time.Timer
}

func (l *askedLeg) wait(d time.Duration) {
	l.silent.Add(1)
	l.timer = time.AfterFunc(d, func() { l.Conn.Close() })
}

// heard ends the wait: the leg spoke, or is over.
func (l *askedLeg) heard() {
	l.once.Do(func() {
		l.timer.Stop()
		l.silent.Add(-1)
	})
}

func (l *askedLeg) Read(p []byte) (int, error) {
	n, err := l.Conn.Read(p)
	if n > 0 {
		l.heard()
	}
	return n, err
}

// CutsWrites and WriteCut pass on the stream's (kilvater.Cutter).
func (l *askedLeg) CutsWrites() bool { return cutsWrites(l.Conn) }

func (l *askedLeg) WriteCut(p []byte, next func() int) error {
	return l.Conn.(kilvater.Cutter).WriteCut(p, next)
}

// bondHold tells when a flow has no leg left to wait for: every leg is spent
// and none of them is being asked.
type bondHold struct {
	mu   sync.Mutex
	legs int // not spent
	asks int // spent, being asked or carrying since
}

// spend counts a leg out of tries, and reports whether the flow is over.
func (h *bondHold) spend() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.legs--
	return h.legs == 0 && h.asks == 0
}

// ask lets a spent leg be asked, unless only spent ones are left: they would
// keep each other, and a dead flow, up.
func (h *bondHold) ask() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.legs == 0 {
		return false
	}
	h.asks++
	return true
}

// asked ends an ask: a leg that got in is not spent any more. It reports
// whether the flow is over.
func (h *bondHold) asked(in bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asks--
	if in {
		h.legs++
	}
	return h.legs == 0 && h.asks == 0
}

func (s *bondSession) Run(ctx context.Context, target Target, prelude []byte, up <-chan []byte, down io.Writer, m Meter) (Outcome, error) {
	var sid [kilvater.SessionIDLen]byte
	rand.Read(sid[:])
	join := func(create, spare bool) ([]byte, error) {
		var f byte
		if create {
			f = kilvater.JoinCreate
		}
		if spare {
			f |= kilvater.JoinSpare
		}
		return kilvater.AppendJoin(nil, sid, f, kilvater.NetTCP, target.String())
	}
	if _, err := join(true, false); err != nil {
		s.Close()
		return OutcomeError, err
	}
	b := kilvater.NewBond()
	b.OnLegEnd = func(st kilvater.LegStats) {
		if i, err := strconv.Atoi(st.Name); err == nil {
			if lc := s.w.count(i); lc != nil {
				lc.ended(st)
			}
		}
	}
	defer func() { s.w.flowEnded(b.Stats()) }()
	var got atomic.Bool // a byte came down
	tn := s.w.tuning()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Each leg is kept up while the flow lives: opened, joined, carried until
	// it fails, opened again after a pause, also after it failed to reopen
	// (see bondLegRejoins). A leg that ran out of tries (bondLegTries if the
	// server never answered on it: a server without bonds, a refused key, a
	// client out of the leg's zone) is spent: it is asked only while no leg
	// carries the flow and another is still trying. A client that came under
	// the white lists since is let in there, and its free legs die.
	var legsWG sync.WaitGroup
	hold := bondHold{legs: len(s.w.legs)}
	// bare waits till no leg carries the flow, and then for longer than a leg
	// that dropped takes to be back (it opens again after tn.retry): a short
	// break is not worth a metered entrance. It reports whether the flow is
	// still bare then.
	bare := func(c <-chan struct{}) bool {
		select {
		case <-ctx.Done():
			return false
		case <-c:
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(tn.retry*3/2 + mrand.N(tn.retry/2+1) - b.BareFor()):
		}
		return !b.Carried()
	}
	var silent atomic.Int32 // legs asked for a bare flow and not heard yet
	// alone reports whether no leg but ones asked and still silent is up.
	alone := func() bool { return !b.Carried() && b.Legs() <= int(silent.Load()) }
	firstDown := make(chan struct{}) // the first leg's first try is over: a spared leg waits no more
	var firstOnce sync.Once
	for i := range s.w.legs {
		i := i
		legsWG.Add(1)
		go func() {
			defer legsWG.Done()
			create, fails, pause := true, 0, tn.retry
			d := s.w.resting(i)
			var wake chan struct{}
			if s.w.legs[i].Spec().Spare && d <= 0 && s.othersCarry(i) {
				d, wake = bondSpareJoin, firstDown // a short flow is over before the spared leg is asked
			}
			var rest func() bool          // waits the rest out, or till the flow is bare; false: the flow is over
			woken := false                // up before its rest was over, for a bare flow only
			if d > 0 && i != s.firstLeg { // the leg failed the flows before this one, or is spared: it joins after the wait
				t := time.NewTimer(d)
				defer t.Stop()
				var mute <-chan time.Time
				var gone <-chan struct{}
				first := firstDown
				if wake == nil && d > bondRestJoin { // resting: only a flow the server answers can do without it
					mt := time.NewTimer(bondRestJoin)
					defer mt.Stop()
					mute = mt.C
				}
				rest = func() bool {
					if woken {
						woken, gone = false, b.Bare()
					}
					for {
						select {
						case <-ctx.Done():
							return false
						case <-mute:
							mute = nil
							if !b.Answered() {
								return true
							}
							gone = b.Bare()
						case <-gone: // the legs the flow was left to are gone
							if bare(gone) {
								woken = true
								return true
							}
							if b.Done() { // bare for good, though a leg may still be up
								return false
							}
							gone = b.Bare()
						case <-first:
							first = nil
							if wake != nil || !b.Answered() {
								return true
							}
						case <-t.C:
							return true
						}
					}
				}
				if !rest() {
					return
				}
			}
			tookFirst := false
			restedMute := false // one flow puts the first leg to rest once
			spent := false      // out of tries, see above
			for ctx.Err() == nil && !b.Done() {
				if woken && !spent && b.Carried() { // carried again: back to rest
					if !rest() {
						return
					}
					continue
				}
				if spent {
					if b.Carried() {
						pause = tn.retry
					}
					if !bare(b.Bare()) {
						continue
					}
					if !hold.ask() { // the last leg that tried is up or about to try
						select {
						case <-ctx.Done():
							return
						case <-time.After(tn.retry):
						}
						continue
					}
				}
				var st net.Conn
				var err error
				var on int32
				asked, till := spent || woken, time.Now().Add(bondAskWait*tn.retry)
				if i == s.firstLeg && create && !tookFirst {
					tookFirst = true
					st, on = s.first, s.firstNet
				} else {
					on = s.w.streamNet(i)
					octx, ostop := ctx, func() {}
					if asked {
						octx, ostop = context.WithDeadline(ctx, till)
					}
					st, err = s.w.legs[i].openTunnel(octx)
					ostop()
				}
				accepted := false
				opened := time.Now()
				lc := s.w.count(i)
				if err != nil && lc != nil && ctx.Err() == nil {
					lc.cause("open:"+kilvater.ErrClass(err), 1)
					lc.heard.Store(0) // what its older streams read does not have it carry
				}
				if err == nil {
					if lc != nil {
						st = countedLeg{st, lc, on, &s.w.net}
					}
					if asked {
						a := &askedLeg{Conn: st, silent: &silent}
						a.wait(time.Until(till))
						st = a
					}
					spare := s.w.legs[i].Spec().Spare
					// Only until the server is known to have the bond: a leg
					// that joins late (its rest ran out, a slow open) after the
					// server lost the bond would otherwise have it dial the
					// target anew in the middle of the flow (KV-03).
					body, _ := join(create && !b.Answered(), spare)
					// The JOIN goes with a PAD in one record, so the record's
					// size does not give the length of the target's name.
					if _, err = st.Write(kilvater.JoinFrames(body)); err == nil {
						accepted = b.RunLegPad(st, false, strconv.Itoa(i), spare, s.w.legs[i].pad)
						if a, ok := st.(*askedLeg); ok {
							a.heard()
						}
					} else {
						if lc != nil {
							lc.cause("join:"+kilvater.ErrClass(err), 1)
							lc.heard.Store(0)
						}
						st.Close()
						if a, ok := st.(*askedLeg); ok {
							a.heard()
						}
					}
				}
				if i == s.firstLeg {
					firstOnce.Do(func() { close(firstDown) })
				}
				if spent {
					if hold.asked(accepted) {
						b.Abort(1, ErrWireDead)
						return
					}
					spent = !accepted
				}
				if accepted {
					if lc != nil {
						if !create {
							lc.backs.Add(1)
						}
						if ctx.Err() == nil && !b.Done() {
							lc.drops.Add(1) // it carried and fell out while the flow lives
						}
					}
					if create {
						s.w.rested(i, true)
					}
					create, fails, pause, woken = false, 0, tn.retry, false
				} else {
					if lc != nil {
						lc.fails.Add(1)
					}
					fails++
					if !restedMute && !asked && i == s.firstLeg && create && err == nil && b.Answered() && time.Since(opened) >= bondRestJoin {
						// The first leg took the flow and said nothing, another
						// carried it. A short flow is over before the tries below
						// run out: unrested, the leg would start, and hold up,
						// every flow after this one as well (AG-008).
						restedMute = true
						s.w.rested(i, false)
						if ctx.Err() != nil || b.Done() {
							return
						}
					}
					if !spent && (create && fails > tn.tries || // never got in: a refused key, a server without bonds
						!create && (fails > tn.rejoins || alone() && fails > tn.alone)) {
						if create && ctx.Err() == nil && !b.Done() && !restedMute && !woken { // what it is refused in a break says nothing of its rest
							s.w.rested(i, false)
						}
						if hold.spend() { // the flow fails when every leg has given up
							b.Abort(1, ErrWireDead)
							return
						}
						spent = true
					}
					if !create || spent {
						if pause *= 2; pause > tn.retryMax {
							pause = tn.retryMax
						}
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(pause):
				}
			}
		}()
	}
	defer func() {
		b.Close()
		cancel()
		legsWG.Wait()
	}()

	if len(prelude) > 0 {
		if _, err := b.Write(prelude); err != nil {
			return OutcomeError, err
		}
	}
	it := newIdleTimer(IdleTimeout, cancel)
	defer it.stop()
	go func() {
		<-ctx.Done()
		b.Abort(0, ctx.Err()) // unblocks the downstream reader; the far end just closes
	}()
	upErr := make(chan error, 1)
	go func() { upErr <- pumpUp(ctx, up, b, m, it) }()
	downErr := make(chan error, 1)
	go func() {
		err := pumpDown(firstRead{b, &got}, down, m, it)
		// An app that dropped the flow says nothing of the path, whatever the
		// legs did (settle has it end as the app's close).
		if _, gone := err.(appGone); err != nil && !gone && !b.Answered() {
			err = ErrWireDead // no leg ever got through: the path is dead, not the flow
		}
		downErr <- err
	}()
	out, err := settle(ctx, upErr, downErr, cancel, func() {
		// The far end is told the app is done sending, and the answer gets
		// the time a single stream's does (runStream, KV-05): a peer may need
		// more than a moment after the end of a request (KV-R1).
		if b.CloseWrite() != nil {
			it.setTimeout(2 * time.Second)
			return
		}
		it.setTimeout(halfCloseWait)
	})
	if !got.Load() {
		if why := lost(out, b.Answered(), b.TargetFailed(), errors.Is(context.Cause(ctx), ErrFirstByteLate)); why != "" {
			s.w.whole.cause(why, 1)
		}
	}
	if out == OutcomeError && b.TargetFailed() {
		err = ErrTargetUnreachable // the node answered: the path is not to blame
	}
	return out, err
}
