package kilvater

import (
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// WhiteZone tells from a client's address whether a metered entrance is for
// it. The entrances are paid for the mobile networks under the white lists:
// there no packet reaches a foreign server, so an address that is not a mobile
// carrier's, or one from which the same key is served by a free entrance, has a
// free way in.
type WhiteZone struct {
	Mobile      map[netip.Prefix]bool // the carriers' networks; empty: no address is told apart
	Ours        []netip.Prefix        // relays and CDN edges: an address that is not the client's own
	RefuseHome  bool                  // refuse an IPv4 address outside Mobile, not only count it
	RefuseHome6 bool                  // the same for an IPv6 address; its networks are fewer and less sure, so it has its own switch
	RefuseOpen  bool                  // refuse a key at an address in the open list, not only count it

	has4, has6 bool // Mobile names networks of the family; with none its addresses are not told apart (SetWhiteZone)
}

// whiteFrom is where a stream at a metered entrance came from.
type whiteFrom int

const (
	fromUnknown whiteFrom = iota // no address of the client's own, or no list of its family to tell by
	fromMobile
	fromHome
	fromOpen
	fromHome6 // as fromHome, of an IPv6 address
)

var whiteFromNames = [...]string{"unknown", "mobile", "home", "open", "home6"}

// notClient tells an address that is surely not a client's: this host's, a
// private network's, a relay's.
func (z *WhiteZone) notClient(a netip.Addr) bool {
	return !a.IsGlobalUnicast() || a.IsPrivate() ||
		slices.ContainsFunc(z.Ours, func(p netip.Prefix) bool { return p.Contains(a) })
}

// whiteCrowd is who came to the always metered entrances since the start, by
// where from: what a refusal would touch, told before it is turned on.
type whiteCrowd struct {
	mu    sync.Mutex
	keys  [len(whiteFromNames)]map[string]struct{}
	addrs [len(whiteFromNames)]map[netip.Addr]struct{}
	// The keys from home that no free entrance served at that address then, by
	// network: a carrier missing in WhiteZone.Mobile shows here.
	nets map[netip.Prefix]map[string]struct{}
}

const whiteNetsMax = 3000

func (c *whiteCrowd) addNet(label string, a netip.Addr) {
	bits := 16
	if a.Is6() {
		bits = 40 // a carrier splits its /32 among regions, and may have homes in it
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.nets[p] == nil {
		if len(c.nets) >= whiteNetsMax {
			return
		}
		if c.nets == nil {
			c.nets = map[netip.Prefix]map[string]struct{}{}
		}
		c.nets[p] = map[string]struct{}{}
	}
	c.nets[p][label] = struct{}{}
}

// netKeys returns how many keys addNet had from each network.
func (c *whiteCrowd) netKeys() map[netip.Prefix]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[netip.Prefix]int, len(c.nets))
	for p, keys := range c.nets {
		out[p] = len(keys)
	}
	return out
}

const whiteCrowdMax = 50000 // of each

func (c *whiteCrowd) add(from whiteFrom, label string, a netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keys[from] == nil {
		c.keys[from], c.addrs[from] = map[string]struct{}{}, map[netip.Addr]struct{}{}
	}
	if len(c.keys[from]) < whiteCrowdMax {
		c.keys[from][label] = struct{}{}
	}
	if a.IsValid() && len(c.addrs[from]) < whiteCrowdMax {
		c.addrs[from][a] = struct{}{}
	}
}

func (c *whiteCrowd) sizes(from int) (keys, addrs int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.keys[from]), len(c.addrs[from])
}

// SetWhiteZone replaces the networks and what is refused. Safe while serving.
func (s *Server) SetWhiteZone(z WhiteZone) {
	z.has4, z.has6 = false, false
	for p := range z.Mobile {
		if p.Addr().Is4() {
			z.has4 = true
		} else {
			z.has6 = true
		}
	}
	s.zone.Store(&z)
}

// WhitePair is a key (by label) at an address.
type WhitePair struct {
	Label string
	Addr  netip.Addr
}

// SetWhiteOpen replaces who has a free way in now: the pairs that free
// entrances serve (WhiteSeen, of every process of the host). The pair, not the
// address and the key each by itself: subscribers of a carrier share an address,
// and a key's devices may be in different places. Safe while serving.
func (s *Server) SetWhiteOpen(open map[WhitePair]bool) {
	s.zoneOpen.Store(&open)
	if s.Metrics != nil {
		s.Metrics.whiteOpen.Store(int64(len(open)))
	}
}

const (
	// whiteSeenDown is what the client has to confirm on a stream before it
	// proves a way in: under the white lists a connection stalls after its first
	// tens of kilobytes. What was only written may still sit in a buffer on the way.
	whiteSeenDown = 128 << 10
	// whiteSeenFor is how long a confirmation proves it. Short: a client that
	// has just entered the zone is refused till then.
	whiteSeenFor = 10 * time.Second
)

// whiteSeen is when each pair was last heard at a free entrance, and each key
// at one metered in bonds only, whose edge has to filter by itself.
type whiteSeen struct {
	mu    sync.Mutex
	pairs map[WhitePair]time.Time
	doors map[string]time.Time
	swept time.Time
}

// sweep forgets who was not heard for whiteSeenFor; under mu.
func (w *whiteSeen) sweep(now time.Time) {
	for p, at := range w.pairs {
		if now.Sub(at) > whiteSeenFor {
			delete(w.pairs, p)
		}
	}
	for l, at := range w.doors {
		if now.Sub(at) > whiteSeenFor {
			delete(w.doors, l)
		}
	}
	w.swept = now
}

// WhiteSeen returns the pairs that free entrances of this process serve now,
// and the keys now at the entrances metered in bonds only.
func (s *Server) WhiteSeen(now time.Time) (pairs []WhitePair, doors []string) {
	w := &s.seen
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sweep(now)
	for p := range w.pairs {
		pairs = append(pairs, p)
	}
	for l := range w.doors {
		doors = append(doors, l)
	}
	return pairs, doors
}

// watchSeen wraps what comes up a stream to note its client in seen. The front
// proxy has to give a free entrance's client address in X-Real-IP; without it,
// and for the v1 keys, whose label is everyone's, nothing is noted.
func (s *Server) watchSeen(r *http.Request, label string, up io.ReadCloser) io.ReadCloser {
	z := s.zone.Load()
	if z == nil || len(z.Mobile) == 0 || label == LabelV1 || s.whiteHost(r.Host, false) {
		return up
	}
	sr := &seenReader{ReadCloser: up, s: s, p: WhitePair{Label: label}}
	if !s.whiteHost(r.Host, true) {
		sr.p.Addr = parseAddr(r.Header.Get("X-Real-IP"))
		if !sr.p.Addr.IsValid() || z.notClient(sr.p.Addr) {
			return up
		}
	}
	return sr
}

// seenReader notes a client at a free entrance by what it confirms to have got
// on this stream, and one at an entrance metered in bonds only by any byte of
// a bond's leg: a stream of its own may have come there past the metered edge.
type seenReader struct {
	io.ReadCloser
	s    *Server
	p    WhitePair // no address: an entrance metered in bonds only
	leg  bool      // its first frame was a JOIN
	last time.Time
}

func (r *seenReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 && r.leg && !r.p.Addr.IsValid() {
		r.note()
	}
	return n, err
}

func (r *seenReader) note() {
	now := time.Now()
	if now.Sub(r.last) <= time.Second {
		return
	}
	r.last = now
	w := &r.s.seen
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pairs == nil {
		w.pairs, w.doors = map[WhitePair]time.Time{}, map[string]time.Time{}
	}
	if now.Sub(w.swept) > whiteSeenFor {
		w.sweep(now) // no one may be asking WhiteSeen
	}
	if r.p.Addr.IsValid() {
		w.pairs[r.p] = now
	} else {
		w.doors[r.p.Label] = now
	}
}

// noteGot takes the client's word that it has got n bytes on the stream whose
// upload up is. Called by the stream's reader, only when n has grown.
func noteGot(up io.Reader, n uint64) {
	if h, ok := up.(*headReader); ok {
		up = h.r
	}
	if r, ok := up.(*seenReader); ok && r.p.Addr.IsValid() && n >= whiteSeenDown {
		r.note()
	}
}

// edgeClient is the client's address by the CDN edge's word: the last
// X-Forwarded-For entry, the one the edge itself added. X-Real-IP is the
// front proxy's, and names the edge there.
func edgeClient(h http.Header) netip.Addr {
	x := h.Values("X-Forwarded-For")
	if len(x) == 0 {
		return netip.Addr{}
	}
	v := x[len(x)-1]
	return parseAddr(v[strings.LastIndexByte(v, ',')+1:])
}

func parseAddr(v string) netip.Addr {
	a, _ := netip.ParseAddr(strings.TrimSpace(v))
	return a.Unmap()
}

func (s *Server) whiteFrom(a netip.Addr, label string) whiteFrom {
	z := s.zone.Load()
	if !a.IsValid() || z != nil && z.notClient(a) {
		return fromUnknown
	}
	from := fromUnknown
	if z != nil && (a.Is4() && z.has4 || a.Is6() && z.has6) {
		from = fromHome
		least, most := 8, 32
		if a.Is6() {
			from, least, most = fromHome6, 16, 64
		}
		for bits := least; bits <= most; bits++ {
			if p, _ := a.Prefix(bits); z.Mobile[p] {
				from = fromMobile
				break
			}
		}
	}
	// Home decides over open, but an IPv6 one only once it is refused itself:
	// while it is only counted, "refuse open" still holds for it.
	if open := s.zoneOpen.Load(); from != fromHome && (from != fromHome6 || !z.RefuseHome6) && open != nil && (*open)[WhitePair{label, a}] {
		return fromOpen
	}
	return from
}

// outOfZone tells whether a stream at host from such a place is refused.
func (s *Server) outOfZone(from whiteFrom, host string) bool {
	z := s.zone.Load()
	return z != nil && (from == fromHome && z.RefuseHome || from == fromHome6 && z.RefuseHome6 || from == fromOpen && z.RefuseOpen) && s.whiteHost(host, false)
}

// refuseOutOfZone counts a stream at an always metered entrance by where it
// came from, and aborts it, before it is answered, if that is a place such an
// entrance is not for. A flow it carried before is not spared. A bond asks a
// leg that ran out of tries again while none carries the flow and another
// still tries (wire/bond.go); clients before 26.12.2026 do not, and their flows that enter
// the zone after that end with their other legs.
func (s *Server) refuseOutOfZone(r *http.Request, label string) {
	if s.Metrics == nil || !s.whiteHost(r.Host, false) {
		return
	}
	addr := edgeClient(r.Header)
	from := s.whiteFrom(addr, label)
	s.Metrics.whiteCrowd.add(from, label, addr)
	if open := s.zoneOpen.Load(); (from == fromHome || from == fromHome6) && (open == nil || !(*open)[WhitePair{label, addr}]) {
		s.Metrics.whiteCrowd.addNet(label, addr)
	}
	// By entrance: a CDN that gives its own address for the client's shows
	// here, before anyone is refused by it. whiteHost keeps the names few.
	host := bareHost(r.Host)
	n, ok := s.Metrics.whiteFrom.Load(host)
	if !ok {
		n, _ = s.Metrics.whiteFrom.LoadOrStore(host, new([len(whiteFromNames)]atomic.Int64))
	}
	n.(*[len(whiteFromNames)]atomic.Int64)[from].Add(1)
	if s.outOfZone(from, r.Host) {
		s.Metrics.whiteOut[from].Add(1)
		panic(http.ErrAbortHandler)
	}
}
