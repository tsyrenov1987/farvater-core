package kilvater

import (
	"context"
	"encoding/hex"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// bondIdle is how long a bond with no legs waits for one to rejoin before it
// is dropped and its target closed.
var bondIdle = waitVar(30 * time.Second)

// bondEndCuts counts the bonds cut because the client did not end its side
// after the target had.
var bondEndCuts atomic.Int64

// bondMax caps the bonds one server holds at once.
const bondMax = 4096

type srvBond struct {
	label string
	b     *Bond
	ready chan struct{} // closed once the target is dialed (or failed)
	ok    bool
	legs  int
	white bool // a metered entrance has carried a leg of it (carriedWhite)
	idle  *time.Timer
	start flowStart // until ready: what its legs bring, not read by them before
}

type bondTable struct {
	mu     sync.Mutex
	m      map[string]*srvBond
	perKey map[string]int // bonds in m by key label

	// gone holds, for bondIdle, the bonds whose target ended or never
	// answered: a leg of one that comes late (the legs of a new bond start
	// apart, each with JoinCreate) is told so at once and does not make the
	// bond and dial its target anew (KV-R6). They are apart from m: one that
	// is over takes none of a key's bonds nor of bondMax. Its size is
	// bounded: bury sweeps what has run out once per bondIdle, and past
	// bondTombMax a bond is not kept.
	gone  map[string]bondTomb
	swept time.Time
}

// bondTomb is what is kept of a bond that is over: the CLOSE code its late
// legs get, and until when.
type bondTomb struct {
	code byte
	till time.Time
}

// bondTombMax caps the bonds remembered as over.
const bondTombMax = bondMax

var bonds = &bondTable{m: map[string]*srvBond{}, perKey: map[string]int{}, gone: map[string]bondTomb{}}

// bury drops sb as drop does and, if it was still there, remembers it as
// over for bondIdle; under mu.
func (t *bondTable) bury(key string, sb *srvBond, code byte, now time.Time) {
	if !t.drop(key, sb) {
		return // idled out, or a test emptied the table: no leg is on its way
	}
	if now.Sub(t.swept) >= time.Duration(bondIdle.Load()) {
		for k, tb := range t.gone {
			if !now.Before(tb.till) {
				delete(t.gone, k)
			}
		}
		t.swept = now
	}
	if len(t.gone) < bondTombMax {
		t.gone[key] = bondTomb{code: code, till: now.Add(time.Duration(bondIdle.Load()))}
	}
}

// buried reports whether the bond under key is over, and the CLOSE code for
// a leg that asks for it; under mu.
func (t *bondTable) buried(key string, now time.Time) (byte, bool) {
	tb, ok := t.gone[key]
	if ok && !now.Before(tb.till) {
		delete(t.gone, key)
		ok = false
	}
	return tb.code, ok
}

// drop removes sb from the table if it is still there; under mu.
func (t *bondTable) drop(key string, sb *srvBond) bool {
	if t.m[key] != sb {
		return false
	}
	delete(t.m, key)
	if t.perKey[sb.label]--; t.perKey[sb.label] <= 0 {
		delete(t.perKey, sb.label)
	}
	return true
}

// isWhite tells whether the bond is here and a metered entrance has carried it.
func (t *bondTable) isWhite(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	sb := t.m[key]
	return sb != nil && sb.white
}

// anyWhite tells whether any bond of label is such.
func (t *bondTable) anyWhite(label string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.perKey[label] == 0 {
		return false
	}
	for _, sb := range t.m {
		if sb.label == label && sb.white {
			return true
		}
	}
	return false
}

func bondKey(label string, sid [SessionIDLen]byte) string {
	return label + "/" + hex.EncodeToString(sid[:])
}

type legRW struct {
	io.Reader
	io.Writer
	body io.Closer
}

func (l *legRW) Close() error { return l.body.Close() }

// join serves one leg of a bond (a stream whose first frame was JOIN). The
// bond is keyed by the key's label and the client's session id, so one key
// can never reach another's flow. The first leg with JoinCreate dials the
// target; the others attach to it.
// route is the name the leg came under (the request's host): each route to a
// server has its own, which is how the metrics tell the legs apart.
func (s *Server) join(label, route string, body []byte, up io.ReadCloser, down io.Writer, ks *keyStat) {
	sid, flags, network, addr, err := ParseJoin(body)
	if err != nil {
		s.Metrics.bondRefused(route, "badjoin")
		return
	}
	if network != NetTCP {
		s.Metrics.bondRefused(route, "network")
		down.Write(CloseFrames(1))
		return
	}
	key := bondKey(label, sid)

	bonds.mu.Lock()
	sb := bonds.m[key]
	creator := false
	if sb == nil {
		if code, over := bonds.buried(key, time.Now()); over {
			bonds.mu.Unlock()
			why := "nobond"
			if code == 1 {
				why = "dial" // as the legs that waited for the dial were told
			}
			s.Metrics.bondRefused(route, why)
			down.Write(CloseFrames(code))
			return
		}
		if flags&JoinCreate == 0 || len(bonds.m) >= bondMax ||
			(s.BondMaxPerKey > 0 && bonds.perKey[label] >= s.BondMaxPerKey) {
			why := "nobond" // a rejoin to a bond that is gone (ended, idled out, a restart)
			if flags&JoinCreate != 0 {
				why = "limit"
			}
			bonds.mu.Unlock()
			s.Metrics.bondRefused(route, why)
			down.Write(CloseFrames(2)) // no such bond
			return
		}
		sb = &srvBond{label: label, b: NewBond(), ready: make(chan struct{})}
		sb.b.OnLegEnd = s.Metrics.bondLegEnd
		sb.b.Pad = s.Pad
		bonds.m[key] = sb
		bonds.perKey[label]++
		creator = true
	}
	sb.legs++
	sb.white = sb.white || isMetered(up)
	if sb.idle != nil {
		sb.idle.Stop()
		sb.idle = nil
	}
	bonds.mu.Unlock()

	defer func() {
		bonds.mu.Lock()
		sb.legs--
		if sb.legs == 0 && bonds.m[key] == sb {
			sb.idle = time.AfterFunc(time.Duration(bondIdle.Load()), func() {
				bonds.mu.Lock()
				drop := sb.legs == 0 && bonds.drop(key, sb)
				bonds.mu.Unlock()
				if drop {
					sb.b.Abort(1, errBondClosed)
				}
			})
		}
		bonds.mu.Unlock()
	}()

	leg := sb.start.leg(up)
	if creator {
		go s.bondTarget(key, sb, addr, ks)
	}
	select {
	case <-sb.ready:
	case <-time.After(30 * time.Second):
		s.Metrics.bondRefused(route, "dialwait")
		return
	}
	if !sb.ok {
		s.Metrics.bondRefused(route, "dial")
		down.Write(CloseFrames(1))
		return
	}
	s.Metrics.bondLegStart(route)
	sb.b.RunLegSpare(&legRW{Reader: leg, Writer: down, body: leg}, true, route, flags&JoinSpare != 0)
}

// bondTailWait is how long the target may take over the client's last bytes
// once the client has closed the bond.
var bondTailWait = waitVar(10 * time.Second)

// bondDrainWait is how long the client may be silent over the answer's tail
// once both directions have ended.
var bondDrainWait = waitVar(10 * time.Second)

// bondTarget dials the bond's target and pumps it to and from the bond until
// both directions end, then drops the bond.
func (s *Server) bondTarget(key string, sb *srvBond, addr string, ks *keyStat) {
	code := byte(2) // what a late leg is told: no such bond
	defer func() {
		bonds.mu.Lock()
		bonds.bury(key, sb, code, time.Now())
		bonds.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	remote, err := s.dialTCP(ctx, addr, &sb.start)
	cancel()
	if err != nil {
		s.log("bond dial %s: %v", addr, err)
		s.Metrics.dialFailed(err)
		code = 1
		close(sb.ready)
		sb.b.Abort(1, err)
		s.Metrics.bondEnd(sb.b.Stats())
		return
	}
	defer remote.Close()
	sb.ok = true
	close(sb.ready)
	b := sb.b
	// ctx ends with the bond: a pump held by the key's rate lets go then.
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	upDone := make(chan struct{})   // the client's side has ended
	downDone := make(chan struct{}) // nothing more is read from the target
	var written atomic.Uint64       // the client's bytes the target has taken
	go func() {                     // the bond ended: free the target
		<-b.quit
		cancel()
		if b.closedErr() == errBondClosed && written.Load() < b.Received() {
			// The client closed it after its last bytes: those taken in
			// still go to the target, as a closed socket's would.
			t := time.NewTimer(time.Duration(bondTailWait.Load()))
			defer t.Stop()
		tail:
			for _, done := range []<-chan struct{}{upDone, downDone} {
				select {
				case <-done:
				case <-t.C:
					break tail // it ticks once: the time is for both
				}
			}
		}
		remote.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	downEnded := make(chan struct{})  // the target's side has ended
	upMoved := make(chan struct{}, 1) // the client has sent payload
	// A reset is told once: the write that meets it takes it, and the read
	// beside it then sees a plain end.
	var upReset atomic.Bool
	// Once the target has ended its side and the client's reader has taken
	// all of it, the client has a while to end its own, counted from its last
	// payload; one that never does would hold the bond, its legs and their
	// places in the key's stream limit for as long as its connections live
	// (the same wait a plain stream has, closeEndWait). A client still
	// reading is not on this clock, however slow: its tail is not cut.
	go func() {
		select {
		case <-downEnded:
		case <-upDone:
			return
		case <-b.quit:
			return
		}
		if !b.WaitRead() {
			return
		}
		t := time.NewTimer(time.Duration(closeEndWait.Load()))
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if !b.Done() {
					bondEndCuts.Add(1)
				}
				b.Abort(1, errBondClosed)
				return
			case <-upMoved:
				t.Reset(time.Duration(closeEndWait.Load()))
			case <-upDone:
				return
			case <-b.quit:
				return
			}
		}
	}()
	go func() { // target -> client
		defer wg.Done()
		defer close(downDone)
		p := make([]byte, 32*1024)
		for {
			n, err := remote.Read(p)
			if n > 0 {
				if _, werr := b.Write(p[:n]); werr != nil {
					// The bond is over and its target is closed above. Until
					// then it is read, so that it goes on taking the tail.
					io.Copy(io.Discard, remote)
					return
				}
				ks.addDown(ctx, n)
			}
			if err != nil {
				if err == io.EOF && !upReset.Load() {
					b.CloseWrite()
				} else {
					b.CloseWriteReset()
				}
				close(downEnded)
				return
			}
		}
	}()
	go func() { // client -> target
		defer wg.Done()
		defer close(upDone)
		p := make([]byte, 32*1024)
		for {
			n, err := b.Read(p)
			if n > 0 {
				select {
				case upMoved <- struct{}{}:
				default:
				}
				ks.noteTorrent(p[:n])
				if _, werr := remote.Write(p[:n]); werr != nil {
					// The target is gone; what it said before that is still
					// on its way to the client, and its reader above tells
					// the client of the end.
					upReset.Store(!afterFin(werr))
					io.Copy(io.Discard, b)
					return
				}
				written.Add(uint64(n))
				ks.addUp(ctx, n)
				select { // the wait runs from when the target took it
				case upMoved <- struct{}{}:
				default:
				}
			}
			if err == io.EOF {
				closeWrite(remote)
				return
			}
			if err != nil {
				remote.Close()
				return
			}
		}
	}()
	wg.Wait()
	if !b.Drain(time.Duration(bondDrainWait.Load())) {
		b.Abort(CloseReset, errBondClosed) // the tail did not get through
	}
	b.Close()
	s.Metrics.bondEnd(b.Stats())
}
