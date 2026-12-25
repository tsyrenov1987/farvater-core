package kilvater

import (
	"io"
	"net"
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

// meterWhite wraps a stream's two directions in the key's white counters if it
// came through a metered entrance, and returns them as they are otherwise.
func (s *Server) meterWhite(host string, bond bool, up io.ReadCloser, down io.Writer, ks *keyStat) (io.ReadCloser, io.Writer) {
	if ks == nil || !s.whiteHost(host, bond) {
		return up, down
	}
	return &meteredReader{up, &ks.whiteUp}, &meteredWriter{down, &ks.whiteDown}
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
