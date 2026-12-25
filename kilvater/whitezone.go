package kilvater

import (
	"net/http"
	"net/netip"
	"strings"
)

// WhiteZone tells from a client's address whether a metered entrance is for
// it. The entrances are paid for the mobile networks under the white lists:
// there no packet reaches a foreign server, so an address that is not a mobile
// carrier's, or one that reaches this server by itself, has a free way in.
type WhiteZone struct {
	Mobile     map[netip.Prefix]bool // the carriers' networks; empty: no address is told apart
	RefuseHome bool                  // refuse an address outside Mobile, not only count it
	RefuseOpen bool                  // refuse an address in the open list, not only count it
}

// whiteFrom is where a stream at a metered entrance came from.
type whiteFrom int

const (
	fromUnknown whiteFrom = iota // no address, an IPv6 one, or no list to tell by
	fromMobile
	fromHome
	fromOpen
)

var whiteFromNames = [...]string{"unknown", "mobile", "home", "open"}

// SetWhiteZone replaces the networks and what is refused. Safe while serving.
func (s *Server) SetWhiteZone(z WhiteZone) { s.zone.Store(&z) }

// SetWhiteOpen replaces the addresses that reach this server by themselves
// now. Safe while serving.
func (s *Server) SetWhiteOpen(open map[netip.Addr]bool) { s.zoneOpen.Store(&open) }

// clientAddr is the client's address by the CDN edge's word: the last
// X-Forwarded-For entry, the one the edge itself added, or X-Real-IP.
func clientAddr(h http.Header) netip.Addr {
	v := h.Get("X-Real-IP")
	if x := h.Values("X-Forwarded-For"); len(x) > 0 {
		v = x[len(x)-1]
		v = v[strings.LastIndexByte(v, ',')+1:]
	}
	a, _ := netip.ParseAddr(strings.TrimSpace(v))
	return a.Unmap()
}

func (s *Server) whiteFrom(a netip.Addr) whiteFrom {
	if !a.IsValid() {
		return fromUnknown
	}
	from := fromUnknown
	if z := s.zone.Load(); z != nil && len(z.Mobile) > 0 && a.Is4() {
		from = fromHome
		for bits := 8; bits <= 32; bits++ {
			if p, _ := a.Prefix(bits); z.Mobile[p] {
				from = fromMobile
				break
			}
		}
	}
	if open := s.zoneOpen.Load(); from != fromHome && open != nil && (*open)[a] {
		return fromOpen
	}
	return from
}

// refuseOutOfZone counts a stream at an always metered entrance by where it
// came from, and aborts it, before it is answered, if that is a place such an
// entrance is not for. A flow it carried before is not spared: the client has
// another way back to it.
func (s *Server) refuseOutOfZone(r *http.Request) {
	if s.Metrics == nil || !s.whiteHost(r.Host, false) {
		return
	}
	from := s.whiteFrom(clientAddr(r.Header))
	s.Metrics.whiteFrom[from].Add(1)
	z := s.zone.Load()
	if z == nil || !(from == fromHome && z.RefuseHome || from == fromOpen && z.RefuseOpen) {
		return
	}
	s.Metrics.whiteOut.Add(1)
	panic(http.ErrAbortHandler)
}
