// Package vkturn carries a path's TCP connection through VK's call relays
// (TURN): where an allow-list lets VK calls through and nothing else, the
// relays are the way out. The client spreads one KCP conversation over
// several relay allocations; the server on the node gathers it back and
// hands each stream to the node's own proxy inbound. The wire format is the
// one orden-vkturn's server speaks.
package vkturn

// Packets are sealed to look like SRTP video: a plain RTP header followed by
// what looks like encrypted media. VK's relays drop UDP that does not look
// like call media, and RTP with a running sequence passes at about 2 Mbit/s
// per allocation (measured 19.10.2026).

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	rtpLen   = 12
	sidLen   = 8
	Overhead = rtpLen + chacha20poly1305.NonceSizeX + sidLen + chacha20poly1305.Overhead
)

// SessionID ties together the channels of one client: each channel reaches
// the server from a different relay address.
type SessionID [sidLen]byte

// Stream is one RTP stream. Its header runs like a 30 fps video track
// (W-010): packets are grouped into frames, a frame shares one timestamp on
// the 90 kHz clock and its last packet carries the marker bit. A frame ends
// at a packet shorter than the stream's full size, or after a few packets.
// The timestamp never goes back and steps at least once per frame, which is
// what the server's replay check (LL-06a) relies on.
type Stream struct {
	mu    sync.Mutex
	ssrc  uint32
	seq   uint16
	ts    uint32
	born  time.Time
	base  uint32
	left  int  // packets the open frame may still take; 0 = no frame open
	full  int  // largest payload seen: a shorter one ends its frame
	ended bool // the last packet closed a frame
}

const tsStep = 3000 // 90 kHz / 30 fps

func NewStream() *Stream {
	var b [10]byte
	rand.Read(b[:])
	base := binary.BigEndian.Uint32(b[6:10])
	return &Stream{ssrc: binary.BigEndian.Uint32(b[:4]), seq: binary.BigEndian.Uint16(b[4:6]),
		ts: base, base: base, born: time.Now(), ended: true}
}

// next advances the stream by one packet of n payload bytes and reports its
// sequence, timestamp and marker.
func (st *Stream) next(n int) (seq uint16, ts uint32, marker bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.seq++
	if st.ended || n == 0 {
		// A new frame (a keepalive always opens one: its timestamp must move): the clock's timestamp, but at least one step on.
		clock := st.base + uint32(time.Since(st.born)*30/time.Second)*tsStep
		if int32(clock-st.ts) < tsStep {
			clock = st.ts + tsStep
		}
		st.ts = clock
		var r [1]byte
		rand.Read(r[:])
		st.left = 3 + int(r[0]%7) // 3..9 packets, about a frame at the channel's rate
	}
	st.left--
	short := n < st.full || n == 0 // an empty (keepalive) packet is a frame of its own
	if n > st.full {
		st.full = n
	}
	st.ended = short || st.left <= 0
	return st.seq, st.ts, st.ended
}

type Sealer struct{ key []byte }

func NewSealer(psk []byte) (*Sealer, error) {
	if len(psk) != chacha20poly1305.KeySize {
		return nil, errors.New("frame: psk must be 32 bytes")
	}
	return &Sealer{key: psk}, nil
}

// Seal appends one packet carrying payload for session sid to dst.
func (s *Sealer) Seal(dst []byte, st *Stream, sid SessionID, payload []byte) []byte {
	return s.seal(dst, st, sid, payload, 0)
}

// MaxPad bounds the RTP padding SealPad adds.
const MaxPad = 48

// SealPad is Seal with RTP padding (the P bit and 1..MaxPad trailing bytes),
// so empty frames do not all come out the same size. Only a peer whose Open
// strips padding reads it: send it once the other side is known to.
func (s *Sealer) SealPad(dst []byte, st *Stream, sid SessionID, payload []byte) []byte {
	var r [1]byte
	rand.Read(r[:])
	return s.seal(dst, st, sid, payload, 1+int(r[0])%MaxPad)
}

func (s *Sealer) seal(dst []byte, st *Stream, sid SessionID, payload []byte, pad int) []byte {
	seq, ts, marker := st.next(len(payload))
	var h [rtpLen]byte
	h[0], h[1] = 0x80, 0x60
	if pad > 0 {
		h[0] |= 0x20
	}
	if marker {
		h[1] |= 0x80
	}
	binary.BigEndian.PutUint16(h[2:], seq)
	binary.BigEndian.PutUint32(h[4:], ts)
	binary.BigEndian.PutUint32(h[8:], st.ssrc)
	dst = append(dst, h[:]...)
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	rand.Read(nonce)
	dst = append(dst, nonce...)
	plain := make([]byte, 0, sidLen+len(payload))
	plain = append(plain, sid[:]...)
	plain = append(plain, payload...)
	aead, _ := chacha20poly1305.NewX(s.key)
	dst = aead.Seal(dst, nonce, plain, h[:])
	if pad > 0 {
		p := make([]byte, pad)
		rand.Read(p)
		p[pad-1] = byte(pad)
		dst = append(dst, p...)
	}
	return dst
}

var ErrBad = errors.New("frame: not ours")

// Open checks and decrypts a packet; anything that is not ours is ErrBad.
func (s *Sealer) Open(pkt []byte) (SessionID, []byte, error) {
	sid, payload, _, err := s.OpenPad(pkt)
	return sid, payload, err
}

// OpenPad is Open that also reports whether the packet carried RTP padding,
// i.e. whether its sender reads padded packets itself.
func (s *Sealer) OpenPad(pkt []byte) (SessionID, []byte, bool, error) {
	var sid SessionID
	if len(pkt) < Overhead || pkt[0]&0xc0 != 0x80 {
		return sid, nil, false, ErrBad
	}
	padded := pkt[0]&0x20 != 0
	if padded {
		n := int(pkt[len(pkt)-1])
		if n == 0 || len(pkt)-n < Overhead {
			return sid, nil, false, ErrBad
		}
		pkt = pkt[:len(pkt)-n]
	}
	aead, _ := chacha20poly1305.NewX(s.key)
	nonce := pkt[rtpLen : rtpLen+chacha20poly1305.NonceSizeX]
	plain, err := aead.Open(nil, nonce, pkt[rtpLen+chacha20poly1305.NonceSizeX:], pkt[:rtpLen])
	if err != nil {
		return sid, nil, false, ErrBad
	}
	copy(sid[:], plain)
	return sid, plain[sidLen:], padded, nil
}
