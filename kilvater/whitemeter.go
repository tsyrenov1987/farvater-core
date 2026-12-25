package kilvater

import (
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
)

// WhiteHosts names the entrances whose traffic is counted apart: the CDN
// edges the operator pays for by the gigabyte. The value says when the host is
// one: always, or only as a leg of a bond. A cover name may lead both to a
// plain relay (a stream of its own) and to a CDN edge (a bond's leg).
type WhiteHosts map[string]WhiteWhen

type WhiteWhen int

const (
	WhiteAlways WhiteWhen = iota
	WhiteInBond
)

// SetWhiteHosts replaces the metered entrances. It is safe to call while
// serving; streams already open keep the choice they started with.
func (s *Server) SetWhiteHosts(h WhiteHosts) {
	s.white.Store(&h)
	if s.Metrics != nil {
		s.Metrics.whiteHosts.Store(int64(len(h)))
	}
}

// WhiteHostCount is the number of metered entrances now.
func (s *Server) WhiteHostCount() int {
	if h := s.white.Load(); h != nil {
		return len(*h)
	}
	return 0
}

func (s *Server) whiteHost(host string, bond bool) bool {
	hosts := s.white.Load()
	if hosts == nil {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	when, ok := (*hosts)[strings.ToLower(host)]
	return ok && (when == WhiteAlways || bond)
}

// SetWhiteBlocked replaces the keys (by label) that may not use the metered
// entrances: a stream that asks for one is reset (behind a CDN the client may
// see the edge's own 502 instead), and the client goes on by its other
// entrances. Flows a metered entrance carried before live on, across a RESUME
// or a bond leg's rejoin too, and are counted. Safe on a nil *Metrics.
func (m *Metrics) SetWhiteBlocked(labels map[string]bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.whiteOff = labels
	m.whiteBlocked.Store(int64(len(labels)))
	for label, ks := range m.keys {
		ks.whiteOff.Store(labels[label])
	}
}

// whiteRefused tells whether the key may not have a new stream at this
// entrance, and counts it.
func (s *Server) whiteRefused(host string, bond bool, ks *keyStat) bool {
	if ks == nil || !ks.whiteOff.Load() || !s.whiteHost(host, bond) {
		return false
	}
	s.Metrics.whiteRefused.Add(1)
	return true
}

// refuseWhiteEarly aborts the request of a key that may not use this entrance
// before it is answered: a client takes a 200 for the entrance's word that it
// serves, and a bond then keeps its datagrams on that leg. What the stream is
// for is not known yet, so a key with a flow that may come back here is let on
// to frames.
func (s *Server) refuseWhiteEarly(host, label string, ks *keyStat) {
	if ks == nil || !ks.whiteOff.Load() || s.sess.anyWhite(label) || bonds.anyWhite(label) {
		return
	}
	if s.whiteRefused(host, false, ks) {
		panic(http.ErrAbortHandler)
	}
}

// carriedWhite tells whether the stream's first frame continues a flow that a
// metered entrance has carried: refused, that flow would end, since under the
// white lists there may be no other way back to it. A flow that only free
// entrances carried is not let over to a metered one.
func (s *Server) carriedWhite(label string, f opened) bool {
	if f.typ == FrameJoin {
		sid, _, _, _, err := ParseJoin(f.body)
		return err == nil && bonds.isWhite(bondKey(label, sid))
	}
	if len(f.body) < 1+SessionIDLen || f.body[0] != NetResume {
		return false
	}
	return s.sess.isWhite(sessKey{label, SessionID(f.body[1 : 1+SessionIDLen])})
}

// meterWhite wraps a stream's two directions in the key's white counters if it
// came through a metered entrance, and returns them as they are otherwise.
func (s *Server) meterWhite(host string, bond bool, up io.ReadCloser, down io.Writer, ks *keyStat) (io.ReadCloser, io.Writer) {
	if ks == nil || !s.whiteHost(host, bond) {
		return up, down
	}
	return &meteredReader{up, &ks.whiteUp}, &meteredWriter{down, &ks.whiteDown}
}

// isMetered tells whether a stream's upload comes through a metered entrance.
func isMetered(up io.Reader) bool {
	_, ok := up.(*meteredReader)
	return ok
}

type meteredReader struct {
	io.ReadCloser
	n *atomic.Int64
}

func (r *meteredReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.n.Add(int64(n))
	return n, err
}

type meteredWriter struct {
	io.Writer
	n *atomic.Int64
}

func (w *meteredWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.n.Add(int64(n))
	return n, err
}

// GathersWrites passes on the answer of the writer underneath (Gatherer).
func (w *meteredWriter) GathersWrites() bool {
	g, ok := w.Writer.(Gatherer)
	return ok && g.GathersWrites()
}
