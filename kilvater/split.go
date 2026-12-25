package kilvater

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The split transport carries a tunnel stream as separate HTTP requests, the
// way XHTTP's packet-up does, so that it passes through a CDN that will not
// stream a request body (Yandex Cloud CDN allows no POST without asking its
// support, and buffers what it does allow):
//
//	GET <base>/<sid>/d          the downlink: one long streamed response
//	GET <base>/<sid>/u/<seq>    the uplink, a piece per request, carried in
//	                            the X-Sd-0..X-Sd-N headers (base64url)
//	POST <base>/<sid>/u/<seq>   the same piece in the body, where POST passes
//
// sid is the session id, 16 random bytes in base64url (22 characters); seq
// counts the uplink pieces from 0. Every request carries its own tag over its
// own path, so a request with a stolen sid but no key goes to the decoy like
// any other. The streams in both directions are sealed (seal.go): a CDN ends
// TLS and would otherwise see the frames, the OPEN frame's target with them.
//
// A piece with the X-Sd-Fin header ends the uplink after it: the server's
// reader gets EOF, as on a POST stream whose body ended.

const (
	SplitSIDLen    = 22 // base64url of 16 bytes
	SplitHeader    = "X-Sd-"
	SplitFinHeader = "X-Sd-Fin"

	// How long a session waits for its downlink, or for the next uplink piece
	// while the downlink is gone, before it is dropped.
	splitIdle = 30 * time.Second
	// The most uplink bytes a session holds out of order (a piece ahead of one
	// that has not arrived yet). Past it the session is broken.
	splitMaxPending = 4 << 20
	// The most pieces it holds so, whatever they weigh: an empty piece costs
	// memory too, and no bytes. A client has at most splitInFlight (12) on
	// their way at once.
	splitMaxAhead = 256
	// The downlink sends a PAD after this much quiet, so a CDN or proxy that
	// drops idle responses does not cut the stream. Yandex Cloud CDN kept a
	// response through 40 s of quiet and cut it at 70 s (measured 18.11).
	splitKeepalive = 15 * time.Second
)

// A session whose downlink has not come yet is held by nothing but its key's
// tag: it has no place in the key's stream limit. What such sessions may hold
// is bounded here, per key and for the server, so a key cannot fill the
// memory with uplink pieces of sessions it never opens (KV-02). A client's
// own pieces run ahead of its downlink by at most splitInFlight pieces, and a
// flow's last piece often arrives after its downlink has gone and makes a
// session of its own for splitIdle: the counts are generous for that.
const (
	splitOrphanKeySess  = 1024
	splitOrphanSess     = 16384
	splitOrphanKeyBytes = 16 << 20
	splitOrphanBytes    = 256 << 20
)

var errSplitPending = errors.New("kilvater: split uplink too far ahead")

// SplitExtOK says whether e (without the dot) may end a split path: one to
// five lowercase letters or digits, the way a media file's extension looks.
func SplitExtOK(e string) bool {
	if len(e) < 1 || len(e) > 5 {
		return false
	}
	for i := 0; i < len(e); i++ {
		if c := e[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

type splitKind int

const (
	splitNone splitKind = iota
	splitDown
	splitUp
)

// parseSplitPath reads a split request's path: the sid and, for an uplink
// piece, its number.
func parseSplitPath(p string) (kind splitKind, sid string, seq uint64) {
	parts := strings.Split(p, "/")
	n := len(parts)
	// A client behind a CDN that wants files ("ext=ts" on the link) ends the
	// last segment in an extension: <sid>/d.ts, <sid>/u/<n>.ts. The tag still
	// covers the path as sent.
	if i := strings.LastIndexByte(parts[n-1], '.'); i > 0 && SplitExtOK(parts[n-1][i+1:]) {
		parts[n-1] = parts[n-1][:i]
	}
	switch {
	case n >= 3 && parts[n-1] == "d" && len(parts[n-2]) == SplitSIDLen:
		return splitDown, parts[n-2], 0
	case n >= 4 && parts[n-2] == "u" && len(parts[n-3]) == SplitSIDLen:
		q, err := strconv.ParseUint(parts[n-1], 10, 32)
		if err != nil {
			return splitNone, "", 0
		}
		return splitUp, parts[n-3], q
	}
	return splitNone, "", 0
}

type splitSess struct {
	label string
	key   Key
	sid   []byte

	mu      sync.Mutex
	next    uint64
	pend    map[uint64][]byte
	pending int
	finAt   int64 // the piece after which the uplink ends; -1 none yet
	downOn  bool
	last    time.Time
	err     error
	done    chan struct{} // closed by drop: the session is over and its reaper leaves

	wmu sync.Mutex // one writer to pw at a time, in order
	pr  *io.PipeReader
	pw  *io.PipeWriter

	// Under the table's mu: the session has had no downlink yet, and the
	// bytes of uplink it has been charged for while so.
	orphan      bool
	orphanV2    bool
	orphanBytes int
}

type splitTable struct {
	mu sync.Mutex
	m  map[string]*splitSess

	orphans     int            // sessions with no downlink yet
	orphanBytes int            // uplink bytes they were given
	keyOrphans  map[string]int // the same per v2 key
	keyBytes    map[string]int
}

// charge counts n more uplink bytes to a session that has no downlink yet,
// or refuses them when its key or the server holds enough of such already.
func (t *splitTable) charge(s *splitSess, n int) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !s.orphan {
		return true
	}
	if t.orphanBytes+n > splitOrphanBytes || (s.orphanV2 && t.keyBytes[s.label]+n > splitOrphanKeyBytes) {
		return false
	}
	s.orphanBytes += n
	t.orphanBytes += n
	if s.orphanV2 {
		t.keyBytes[s.label] += n
	}
	return true
}

// adopt takes s off the count of sessions without a downlink; under mu.
func (t *splitTable) adopt(s *splitSess) {
	if !s.orphan {
		return
	}
	s.orphan = false
	t.orphans--
	t.orphanBytes -= s.orphanBytes
	if s.orphanV2 {
		if t.keyOrphans[s.label]--; t.keyOrphans[s.label] <= 0 {
			delete(t.keyOrphans, s.label)
		}
		if t.keyBytes[s.label] -= s.orphanBytes; t.keyBytes[s.label] <= 0 {
			delete(t.keyBytes, s.label)
		}
	}
}

// get finds the session, or makes it when fresh allows (the key is within
// its limits) and there is room for one more without a downlink.
func (t *splitTable) get(sid string, id Identity, now time.Time, fresh, down bool) (*splitSess, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]*splitSess{}
		t.keyOrphans = map[string]int{}
		t.keyBytes = map[string]int{}
	}
	if s, ok := t.m[sid]; ok {
		// A session belongs to the key that opened it: another key's tag on
		// the same sid is refused, not joined.
		return s, s.label == id.Label() && s.key == id.Key()
	}
	// Strict: one session id has one spelling, not four.
	raw, err := base64.RawURLEncoding.Strict().DecodeString(sid)
	if err != nil || len(raw) != 16 {
		return nil, false
	}
	// The room is for sessions made by an uplink piece. A downlink is the
	// session's owner arriving, taken off the count as soon as it is made:
	// it is never refused for the pieces that came with no one behind them.
	if !fresh || (!down && (t.orphans >= splitOrphanSess || (id.V2 && t.keyOrphans[id.Label()] >= splitOrphanKeySess))) {
		return nil, false
	}
	pr, pw := io.Pipe()
	s := &splitSess{label: id.Label(), key: id.Key(), sid: raw, pend: map[uint64][]byte{}, finAt: -1, last: now, done: make(chan struct{}), pr: pr, pw: pw,
		orphan: true, orphanV2: id.V2}
	t.m[sid] = s
	t.orphans++
	if id.V2 {
		t.keyOrphans[s.label]++
	}
	go t.reap(sid, s)
	return s, true
}

// reap drops a session that has had no downlink, or no uplink piece while
// the downlink is gone, for splitIdle. It leaves as soon as the session is
// dropped by anyone: a session whose downlink has ended keeps downOn, and a
// reaper that waited for it to clear stayed for the life of the process
// (08.12: 35 593 of 38 343 goroutines of a node were reapers of ended sessions).
func (t *splitTable) reap(sid string, s *splitSess) {
	tk := time.NewTicker(splitIdle / 3)
	defer tk.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-tk.C:
		}
		s.mu.Lock()
		idle := !s.downOn && time.Since(s.last) > splitIdle
		s.mu.Unlock()
		if idle {
			t.drop(sid, s, io.ErrClosedPipe)
			return
		}
	}
}

func (t *splitTable) drop(sid string, s *splitSess, err error) {
	t.mu.Lock()
	if t.m[sid] == s {
		delete(t.m, sid)
	}
	t.adopt(s)
	t.mu.Unlock()
	s.mu.Lock()
	if s.err == nil {
		s.err = err
		close(s.done)
	}
	s.mu.Unlock()
	s.pw.CloseWithError(err)
	s.pr.CloseWithError(err)
}

// put takes an uplink piece and writes every piece now in order to the pipe.
// The write blocks until the tunnel reads it, so a fast uploader is held at
// the speed of the target, and the piece's response waits with it.
func (s *splitSess) put(seq uint64, data []byte, fin bool) error {
	s.mu.Lock()
	s.last = time.Now()
	if s.err != nil {
		s.mu.Unlock()
		return s.err
	}
	if seq >= s.next {
		if _, dup := s.pend[seq]; !dup {
			s.pend[seq] = data
			s.pending += len(data)
		}
		if fin {
			s.finAt = int64(seq)
		}
	}
	if s.pending > splitMaxPending || len(s.pend) > splitMaxAhead {
		s.mu.Unlock()
		return errSplitPending
	}
	s.mu.Unlock()

	s.wmu.Lock()
	defer s.wmu.Unlock()
	for {
		s.mu.Lock()
		d, ok := s.pend[s.next]
		if !ok {
			s.mu.Unlock()
			return nil
		}
		delete(s.pend, s.next)
		s.pending -= len(d)
		end := s.finAt == int64(s.next)
		s.next++
		s.mu.Unlock()
		if len(d) > 0 {
			if _, err := s.pw.Write(d); err != nil {
				return err
			}
		}
		if end {
			s.pw.Close()
			return nil
		}
	}
}

// serveSplit handles an admitted split request (ServeHTTP has verified its
// tag and parsed its path).
func (s *Server) serveSplit(w http.ResponseWriter, r *http.Request, id Identity, kind splitKind, sid string, seq uint64) {
	// A key over its byte limit opens no new session; a running one goes on.
	fresh := !(id.V2 && s.Metrics != nil && s.MaxBytesPerKey > 0 &&
		s.Metrics.stat(id.Label()).windowBytes(time.Now(), s.MaxBytesWindow) >= s.MaxBytesPerKey)
	// A piece ahead of or behind a downlink refused for its place would leave a
	// session no one ends before splitIdle.
	out := kind == splitUp && s.outOfZone(s.whiteFrom(edgeClient(r.Header), id.Label()), r.Host)
	ss, ok := s.split.get(sid, id, time.Now(), fresh && !out, kind == splitDown)
	if !ok {
		if out {
			panic(http.ErrAbortHandler)
		}
		s.Decoy.ServeHTTP(w, r)
		return
	}
	switch kind {
	case splitUp:
		data, fin, err := splitPiece(r)
		if err == nil && !s.split.charge(ss, len(data)) {
			err = errSplitPending
		}
		if err == nil {
			err = ss.put(seq, data, fin)
		}
		if err != nil {
			s.split.drop(sid, ss, err)
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	case splitDown:
		ss.mu.Lock()
		taken := ss.downOn
		ss.downOn = true
		ss.mu.Unlock()
		s.split.mu.Lock()
		s.split.adopt(ss)
		s.split.mu.Unlock()
		if taken {
			s.Decoy.ServeHTTP(w, r) // one downlink per session
			return
		}
		ks, ok := s.admit(id, time.Now())
		if !ok {
			s.Metrics.limitReject()
			s.split.drop(sid, ss, io.ErrClosedPipe)
			s.Decoy.ServeHTTP(w, r)
			return
		}
		defer s.Metrics.closeStream(ks)
		defer s.split.drop(sid, ss, io.EOF)
		// The uplink is not this request's body: when the downlink goes away
		// (the edge cut it, the client's network died) nothing else ends a
		// read of the session's pipe, and the stream would stay, with its
		// place in the key's limit, for the life of the process.
		defer context.AfterFunc(r.Context(), func() { s.split.drop(sid, ss, io.ErrClosedPipe) })()
		s.refuseOutOfZone(r, id.Label())
		// Verified, but this downlink was already served on this host, by a
		// sister process or before a restart: a replay (salt.go). After the
		// key's limits, so that a key at its limit leaves no files.
		if !s.SplitSeen.first(id, sid, time.Now()) {
			s.Verifier.replays.Add(1)
			s.Metrics.authFailKey(id, FailReplay)
			s.Decoy.ServeHTTP(w, r)
			return
		}
		fl, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		var ka *keepalive
		defer func() {
			if ka != nil {
				ka.stop()
			}
		}()
		answer := func() io.Writer {
			h := w.Header()
			h.Set("Content-Type", "text/event-stream")
			h.Set("Cache-Control", "no-store")
			h.Set("X-Accel-Buffering", "no")
			w.WriteHeader(http.StatusOK)
			fl.Flush()
			out := &tailFlushed{w: w, f: fl}
			sealed := NewSealWriter(out, ss.key, ss.sid, SealDown)
			if id.wantsSalt(r.URL.Path) {
				var err error
				if sealed, err = NewSaltedWriter(out, ss.key, ss.sid); err != nil {
					return nil
				}
			}
			ka = newKeepalive(sealed, s.splitKeepaliveFor(r.Host))
			return ka
		}
		up := io.NopCloser(NewSealReader(ss.pr, ss.key, ss.sid, SealUp))
		if !s.frames(r.Context(), r.Host, ss.label, s.watchSeen(r, ss.label, &splitUpReader{Reader: up, ss: ss}), answer, ks) {
			panic(http.ErrAbortHandler)
		}
	}
}

// splitKeepaliveFor is the quiet a downlink asked for under host may keep
// before a PAD goes (Server.SplitKeepalive).
func (s *Server) splitKeepaliveFor(host string) time.Duration {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if d := s.SplitKeepalive[strings.ToLower(host)]; d > 0 {
		return d
	}
	if d := s.SplitKeepalive[""]; d > 0 {
		return d
	}
	return splitKeepalive
}

// tailFlushed writes each sealed record as two chunks, all but its last
// byte and then that byte. Yandex Cloud CDN passes the head of a large chunk
// at once but holds the rest until the next chunk from the origin arrives
// (measured 18.11: of a 5885-byte chunk 1.3-2.6 KB came at once and the rest
// only with the next chunk, four seconds on); a TLS handshake's last flight
// then sat at the edge and the flow stalled. A one-byte chunk after it lets
// the whole record through, and passes itself.
type tailFlushed struct {
	w http.ResponseWriter
	f http.Flusher
}

func (fw *tailFlushed) Write(p []byte) (int, error) {
	if len(p) < 2 {
		n, err := fw.w.Write(p)
		fw.f.Flush()
		return n, err
	}
	n, err := fw.w.Write(p[:len(p)-1])
	fw.f.Flush()
	if err != nil {
		return n, err
	}
	m, err := fw.w.Write(p[len(p)-1:])
	fw.f.Flush()
	return n + m, err
}

// splitUpReader closes the session's pipe when the tunnel is done with it.
type splitUpReader struct {
	io.Reader
	ss *splitSess
}

func (u *splitUpReader) Close() error { return u.ss.pr.Close() }

// splitPiece reads an uplink piece: the request body for a POST, else the
// X-Sd-0..N headers in order.
func splitPiece(r *http.Request) ([]byte, bool, error) {
	fin := r.Header.Get(SplitFinHeader) != ""
	if r.Method == http.MethodPost {
		b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
		if err == nil && len(b) > 1<<20 {
			err = errSplitPending
		}
		return b, fin, err
	}
	var out []byte
	for i := 0; ; i++ {
		v := r.Header.Get(SplitHeader + strconv.Itoa(i))
		if v == "" {
			return out, fin, nil
		}
		b, err := base64.RawURLEncoding.DecodeString(v)
		if err != nil {
			return nil, false, err
		}
		out = append(out, b...)
	}
}

// keepalive writes a PAD frame through w after every quiet spell of d, and
// serialises the writes so a PAD never lands inside another frame.
//
// Once stop returns nothing writes through w again: w ends at the handler's
// ResponseWriter, which net/http recycles as soon as the handler returns, and
// a PAD let through after that dereferences a nil bufio.Writer and takes the
// whole process down (ams1 kilvaterd-ycdn, 27.11 03:28Z).
type keepalive struct {
	mu      sync.Mutex
	w       io.Writer
	last    time.Time
	done    chan struct{}
	stopped bool
}

func newKeepalive(w io.Writer, d time.Duration) *keepalive {
	k := &keepalive{w: w, last: time.Now(), done: make(chan struct{})}
	go func() {
		t := time.NewTicker(d / 3)
		defer t.Stop()
		for {
			select {
			case <-k.done:
				return
			case <-t.C:
				k.mu.Lock()
				if !k.stopped && time.Since(k.last) >= d {
					WritePad(k.w)
					k.last = time.Now()
				}
				k.mu.Unlock()
			}
		}
	}()
	return k
}

func (k *keepalive) Write(p []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.stopped {
		return 0, io.ErrClosedPipe
	}
	k.last = time.Now()
	return k.w.Write(p)
}

// stop waits out a write in progress and refuses every later one.
func (k *keepalive) stop() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.stopped {
		k.stopped = true
		close(k.done)
	}
}
