package kilvater

import (
	"io"
	"math/rand/v2"
	"strings"
	"sync"
	"time"
)

// PadMode is how hard the shaper works to make a tunnel's record sizes and
// timing look less like one long bulk transfer and more like ordinary web
// traffic. The zero value is PadModerate, so a Server or client that sets
// nothing still gets the default shaping.
//
// The shaping is one-sided and needs no agreement: it only changes how DATA is
// split into frames and how many PAD frames ride between them. A peer running
// v1 (or PadOff) reads the stream exactly as before — it already joins DATA
// frames back together and ignores PAD — so every mode interoperates with
// every other, in both directions.
type PadMode int

const (
	// PadModerate (the default) breaks the run of max-size records a bulk
	// transfer would otherwise be into a spread of sizes, with the odd PAD
	// mixed in. It roughly doubles the frame count and adds well under 1 % to
	// the bytes, and starts no background goroutine.
	PadModerate PadMode = iota
	// PadOff reproduces v1 framing exactly: DATA in 16 KiB chunks, no extra
	// PAD. The opening PAD (WritePad) is unchanged in every mode.
	PadOff
	// PadHeavy leans further toward a web-like size distribution (more small
	// records) and, on top of the inline PAD, sends a small PAD during a pause
	// so a silent connection is not plainly idle. It costs more frames and a
	// little steady traffic while idle.
	PadHeavy
	// PadSite sends bulk the way the web server in front sends a file: all
	// the frames of one write leave together, in full-size DATA frames, with
	// no PAD between them. Behind nginx that comes out as runs of full TLS
	// records with a short one now and then, which is what a download of the
	// decoy's own files looks like (docs/KILVATER.md §8, measured); the spread
	// of sizes PadModerate draws is not something that server ever emits. The
	// opening of a stream is padded as in the other modes.
	PadSite
)

func (m PadMode) String() string {
	switch m {
	case PadOff:
		return "off"
	case PadHeavy:
		return "heavy"
	case PadSite:
		return "site"
	default:
		return "moderate"
	}
}

// ParsePadMode reads a mode name, defaulting an empty or unknown value to
// PadModerate so an old share link without the parameter, or one from a newer
// build naming a mode this one does not know, still runs (seamlessly, at the
// default).
func ParsePadMode(s string) PadMode {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "off", "none", "0":
		return PadOff
	case "heavy", "max", "high":
		return PadHeavy
	case "site":
		return PadSite
	default:
		return PadModerate
	}
}

// defaultIdlePad is how long a PadHeavy connection may stay silent before it
// sends a small PAD. The real wait jitters up from here so the gaps are not a
// clock.
const defaultIdlePad = 500 * time.Millisecond

// Shaper writes a tunnel's DATA and PAD frames to one direction of a stream,
// sizing and spacing them by its PadMode. One Shaper serves one direction; the
// two directions of a tunnel each have their own. All writes go through its
// lock, so the idle-PAD goroutine (PadHeavy) and the data writer never cut
// into each other's frames.
type Shaper struct {
	w    io.Writer
	mode PadMode
	idle time.Duration

	mu     sync.Mutex
	active bool // data written since the last idle tick
	early  int  // writes still padded as the opening of a stream (earlyWrites)

	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

// NewShaper returns a Shaper writing to w in the given mode. For PadHeavy it
// starts the idle-PAD goroutine; Close stops it.
func NewShaper(w io.Writer, mode PadMode) *Shaper {
	return newShaper(w, mode, defaultIdlePad)
}

func newShaper(w io.Writer, mode PadMode, idle time.Duration) *Shaper {
	s := &Shaper{w: w, mode: mode, idle: idle}
	if mode != PadOff {
		s.early = earlyWrites
	}
	if mode == PadHeavy {
		s.stop = make(chan struct{})
		s.done = make(chan struct{})
		s.active = true // first tick waits for a real pause, not the open
		go s.idleLoop()
	}
	return s
}

// WriteData writes p as one or more DATA frames whose sizes follow the mode's
// distribution, with the occasional PAD frame between them. All of p is sent
// (or an error is returned); a reader reassembles it exactly, PAD or not.
func (s *Shaper) WriteData(p []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeDataLocked(p)
}

// WriteDataThen is WriteData with tail, frames made already, sent in the
// same Write as the last piece of p: the flow's last bytes and its CLOSE
// leave as one record, not a record of 5 bytes after them (KS-009). The
// pieces before the last are cut exactly as WriteData cuts them.
func (s *Shaper) WriteDataThen(p, tail []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	hw := &holdLast{w: s.w}
	s.w = hw
	err := s.writeDataLocked(p)
	s.w = hw.w
	if err != nil {
		return err
	}
	_, err = s.w.Write(append(hw.held, tail...))
	return err
}

// holdLast passes every Write on but the last, which it keeps.
type holdLast struct {
	w    io.Writer
	held []byte
}

func (h *holdLast) Write(p []byte) (int, error) {
	if h.held != nil {
		if _, err := h.w.Write(h.held); err != nil {
			return 0, err
		}
	}
	h.held = append([]byte{}, p...)
	return len(p), nil
}

func (s *Shaper) writeDataLocked(p []byte) error {
	s.active = true
	if s.early > 0 {
		s.early--
		if len(p) > 0 && len(p) <= earlyMax {
			return s.writeEarlyLocked(nil, p)
		}
	}
	if s.mode == PadSite {
		b := make([]byte, 0, len(p)+4*(len(p)/MaxFrame+1))
		for len(p) > 0 {
			n := min(len(p), MaxFrame)
			b = AppendFrame(b, FrameData, p[:n])
			p = p[n:]
		}
		if g, ok := s.w.(Gatherer); ok && g.GathersWrites() {
			// The writer cuts frames itself; cut here, the reader on the
			// other side could take a piece before the burst's tail is
			// written, and the tail would leave as a record of its own.
			_, err := s.w.Write(b)
			return err
		}
		for len(b) > 0 {
			n := min(len(b), sitePiece)
			if _, err := s.w.Write(b[:n]); err != nil {
				return err
			}
			b = b[n:]
		}
		return nil
	}
	for len(p) > 0 {
		n := s.nextChunk(len(p))
		if err := WriteFrame(s.w, FrameData, p[:n]); err != nil {
			return err
		}
		p = p[n:]
		if len(p) > 0 && s.inlinePad() {
			if err := s.writePadLocked(inlinePadSize(s.mode)); err != nil {
				return err
			}
		}
	}
	return nil
}

// The first writes of a stream are what gives a tunnelled TLS session away: an
// inner ClientHello, ServerHello and Finished have sizes of their own, and a
// record that is "that size plus a constant" still shows them. So each of a
// stream's first earlyWrites writes (per direction), when it is small, goes
// out as DATA and a PAD together in one Write — one TLS record — whose PAD is
// sized the way XTLS Vision sizes its own: a short write is brought up to
// 900 bytes plus a random 0–499, a longer one gets a random 0–255. A write
// above earlyMax is bulk already and is left to the chunker. A reader that
// predates this skips the PAD like any other, so either side may turn it on
// alone. PadOff sends none.
const (
	earlyWrites = 8
	earlyMax    = 4096
	earlyFloor  = 900
)

// sitePiece is how much of the frame stream PadSite hands down in one write:
// with the 9 bytes of an HTTP/2 frame header it is 16384, one full TLS record.
// A write of that size, flushed, reaches the proxy in front as one DATA frame
// and leaves it as one full record, which is what most of a file sent by that
// server is made of (measured on a live entry, docs/KILVATER.md §8). Where a
// kilvater frame starts and ends has nothing to do with it.
const sitePiece = 16384 - 9

// Gatherer is a writer that joins what is written to it and cuts it into
// frames of its own (the client's HTTP/2 request body). PadSite hands it a
// whole burst in one Write instead of pieces (KT-009).
type Gatherer interface{ GathersWrites() bool }

func earlyPadSize(n int) int {
	if n < earlyFloor {
		return earlyFloor - n + rand.IntN(500)
	}
	return rand.IntN(256)
}

// writeEarlyLocked writes head (frames already encoded, may be nil), p as one
// DATA frame (if any) and an early PAD in a single Write.
func (s *Shaper) writeEarlyLocked(head, p []byte) error {
	pad := earlyPadSize(len(head) + len(p))
	b := make([]byte, 0, len(head)+len(p)+pad+8)
	b = append(b, head...)
	if len(p) > 0 {
		b = AppendFrame(b, FrameData, p)
	}
	b = AppendFrame(b, FramePad, make([]byte, pad))
	_, err := s.w.Write(b)
	return err
}

// WriteOpening writes a stream's first record: head (the encoded OPEN frame),
// then p (the bytes the app already sent, if any), then a PAD, all in one
// Write, so the size of the OPEN — which follows the length of the target's
// name — never stands alone on the wire. In PadOff, or with p above earlyMax,
// head, the opening PAD and p go out one after another as v1 sent them.
func (s *Shaper) WriteOpening(head, p []byte) error {
	s.mu.Lock()
	if s.mode != PadOff && len(p) <= earlyMax {
		defer s.mu.Unlock()
		s.active = true
		if s.early > 0 {
			s.early--
		}
		return s.writeEarlyLocked(head, p)
	}
	s.mu.Unlock()
	if _, err := s.w.Write(head); err != nil {
		return err
	}
	if err := s.WritePad(); err != nil {
		return err
	}
	if len(p) > 0 {
		return s.WriteData(p)
	}
	return nil
}

// WritePad writes the opening PAD, a random 16–271 bytes, which varies the
// size of the first record a peer sees. Same range in every mode.
func (s *Shaper) WritePad() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active = true
	return s.writePadLocked(16 + rand.IntN(256))
}

// Close stops the idle goroutine (PadHeavy) and waits for it, so no PAD is
// written after Close returns. It does not close the underlying writer.
func (s *Shaper) Close() error {
	s.closeOnce.Do(func() {
		if s.stop != nil {
			close(s.stop)
			<-s.done
		}
	})
	return nil
}

func (s *Shaper) writePadLocked(n int) error {
	return WriteFrame(s.w, FramePad, make([]byte, n))
}

// idleLoop sends a small PAD whenever a whole interval passes with no data, so
// a PadHeavy connection in a lull still puts something on the wire.
func (s *Shaper) idleLoop() {
	defer close(s.done)
	t := time.NewTimer(s.jitterIdle())
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			s.mu.Lock()
			quiet := !s.active
			s.active = false
			if quiet {
				_ = s.writePadLocked(16 + rand.IntN(81)) // 16–96
			}
			s.mu.Unlock()
			t.Reset(s.jitterIdle())
		}
	}
}

func (s *Shaper) jitterIdle() time.Duration {
	if s.idle <= 0 {
		return defaultIdlePad
	}
	return s.idle + time.Duration(rand.Int64N(int64(s.idle/2)+1))
}

// nextChunk is how many bytes the next DATA frame carries: a size drawn for
// the mode, capped at what is left and at MaxFrame.
func (s *Shaper) nextChunk(remaining int) int {
	var sz int
	switch s.mode {
	case PadOff, PadSite:
		sz = MaxFrame
	case PadHeavy:
		sz = heavyChunk()
	default:
		sz = moderateChunk()
	}
	if sz > remaining {
		sz = remaining
	}
	if sz < 1 {
		sz = 1
	}
	return sz
}

// moderateChunk draws a DATA size for PadModerate: mostly large, but a real
// spread of medium and small, so the histogram is no longer a single spike at
// the maximum.
func moderateChunk() int {
	switch r := rand.IntN(100); {
	case r < 10:
		return 64 + rand.IntN(448) // 64–511
	case r < 35:
		return 1024 + rand.IntN(4977) // 1024–6000
	default:
		return 8000 + rand.IntN(MaxFrame-8000+1) // 8000–16384
	}
}

// heavyChunk draws a DATA size for PadHeavy: a larger mass of small records,
// closer to a browsing session, at the cost of more frames.
func heavyChunk() int {
	switch r := rand.IntN(100); {
	case r < 30:
		return 32 + rand.IntN(225) // 32–256
	case r < 65:
		return 256 + rand.IntN(2745) // 256–3000
	default:
		return 6000 + rand.IntN(MaxFrame-6000+1) // 6000–16384
	}
}

// inlinePad reports whether to slip a PAD frame in after a DATA frame.
func (s *Shaper) inlinePad() bool { return padInline(s.mode) }

// padInline is inlinePad for a writer that is not a Shaper (a bond's leg).
func padInline(mode PadMode) bool {
	switch mode {
	case PadHeavy:
		return rand.IntN(6) == 0
	case PadModerate:
		return rand.IntN(12) == 0
	default:
		return false
	}
}

func inlinePadSize(mode PadMode) int {
	if mode == PadHeavy {
		return 16 + rand.IntN(145) // 16–160
	}
	return 16 + rand.IntN(65) // 16–80
}
