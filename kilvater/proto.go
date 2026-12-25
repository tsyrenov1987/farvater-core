// Package kilvater holds the wire format of the private HTTPS transport shared
// by the client wire and the kilvaterd server (docs/KILVATER.md): the frames
// that ride inside one HTTP/2 stream, and the request tag that tells the
// tunnel apart from an ordinary visit. TLS 1.3 underneath carries all of the
// confidentiality and integrity; nothing here encrypts.
package kilvater

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Frame types. Type 4 carries one UDP datagram, its message boundary kept by
// the frame length: one frame is exactly one datagram, never split or joined.
const (
	FrameOpen  byte = 1 // body: network byte, target address
	FrameData  byte = 2 // body: payload (a TCP byte stream)
	FramePad   byte = 3 // body: ignored
	FrameDgram byte = 4 // body: one UDP datagram
	FrameClose byte = 5 // body: one code byte
)

// Networks named in an OPEN frame.
const (
	NetTCP byte = 1
	NetUDP byte = 2
)

// MaxFrame caps a frame body. A length above it is a protocol error, never an
// allocation (the 3-byte length field could otherwise ask for 16 MiB).
const MaxFrame = 16 << 10

var ErrFrameTooLong = errors.New("kilvater: frame too long")

// WriteFrame writes one frame: [type:1][length:3][body].
func WriteFrame(w io.Writer, typ byte, body []byte) error {
	if len(body) > MaxFrame {
		return ErrFrameTooLong
	}
	b := make([]byte, 4+len(body))
	b[0] = typ
	b[1], b[2], b[3] = byte(len(body)>>16), byte(len(body)>>8), byte(len(body))
	copy(b[4:], body)
	_, err := w.Write(b)
	return err
}

// AppendFrame appends one frame to b. The caller keeps body within MaxFrame.
// It lets several frames go out in one Write, and so in one TLS record.
func AppendFrame(b []byte, typ byte, body []byte) []byte {
	b = append(b, typ, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	return append(b, body...)
}

// Codes a CLOSE frame carries. A reader that knows none of them treats every
// CLOSE as the end of the stream, as v1 did.
const (
	CloseOK        byte = 0 // the target finished
	CloseDialFail  byte = 1 // the server could not reach the target
	CloseForbidden byte = 2 // the server will not dial this target
	// 3 is CloseGone (resume.go).
	CloseReset byte = 4 // the target's side broke off: what came down may be cut short
)

// WritePad writes a PAD frame of a random length, so the size of the first
// records a session puts on the wire varies run to run. The body is ignored
// on read; only its length, which TLS passes through to the record size,
// carries any signal.
func WritePad(w io.Writer) error {
	var n [1]byte
	rand.Read(n[:])
	return WriteFrame(w, FramePad, make([]byte, 16+int(n[0])))
}

// ErrTargetReset is the end of a flow whose target broke off (a reset, not an
// end of its own): what came before may be cut short. The path is not at fault.
var ErrTargetReset = errors.New("kilvater: the target reset the connection")

// endCode is the code of the CLOSE after the target's reader ended with err.
func endCode(err error) byte {
	if err == nil || err == io.EOF {
		return CloseOK
	}
	return CloseReset
}

// CloseFrames is a CLOSE with a PAD of a random 24–279 bytes before it, to
// go out in one Write: a CLOSE alone is a DATA frame of 5 bytes, a record
// of one fixed size at the end of every flow (KS-009). Every client skips a
// PAD wherever it comes, so the CLOSE reads as before.
func CloseFrames(code byte) []byte {
	var n [1]byte
	rand.Read(n[:])
	b := AppendFrame(make([]byte, 0, 290), FramePad, make([]byte, 24+int(n[0])))
	return AppendFrame(b, FrameClose, []byte{code})
}

// ReadFrame reads one frame into buf (grown as needed) and returns its type and body.
func ReadFrame(r io.Reader, buf []byte) (byte, []byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	if n > MaxFrame {
		return 0, nil, ErrFrameTooLong
	}
	if cap(buf) < n {
		buf = make([]byte, n)
	}
	buf = buf[:n]
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return h[0], buf, nil
}

// AppendAddr appends a target as [length:1]["host:port"].
func AppendAddr(b []byte, hostport string) ([]byte, error) {
	if len(hostport) == 0 || len(hostport) > 255 {
		return nil, errors.New("kilvater: bad address")
	}
	return append(append(b, byte(len(hostport))), hostport...), nil
}

// ParseAddr reads an address written by AppendAddr and returns it with the rest of b.
func ParseAddr(b []byte) (string, []byte, error) {
	if len(b) < 1 || len(b) < 1+int(b[0]) || b[0] == 0 {
		return "", nil, errors.New("kilvater: bad address")
	}
	n := int(b[0])
	addr := string(b[1 : 1+n])
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return "", nil, errors.New("kilvater: bad address")
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", nil, errors.New("kilvater: bad address")
	}
	return addr, b[1+n:], nil
}

// Key is a client key: 32 bytes, written as 64 hex in links.
type Key [32]byte

// ParseKey parses 64 hex. The error never repeats the input.
func ParseKey(s string) (Key, error) {
	var k Key
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(k) {
		return k, errors.New("kilvater: key must be 64 hex")
	}
	copy(k[:], b)
	return k, nil
}

// TagSize is the raw tag length: unix seconds (8) + nonce (8) + MAC (16).
const TagSize = 32

// TagWindow is how far a tag's clock may be from the server's.
const TagWindow = 2 * time.Minute

func mac(k Key, ts, nonce []byte, path string) []byte {
	m := hmac.New(sha256.New, k[:])
	m.Write([]byte("kilvater/1\x00"))
	m.Write(ts)
	m.Write(nonce)
	m.Write([]byte(path))
	return m.Sum(nil)[:16]
}

// NewTag makes the request tag for path (the URL path the request goes to),
// base64url without padding, ready for a cookie value.
func NewTag(k Key, path string, now time.Time) string {
	return newTag(k, path, now, tagNonce())
}

func tagNonce() (n [8]byte) {
	rand.Read(n[:])
	return n
}

func newTag(k Key, path string, now time.Time, nonce [8]byte) string {
	b := make([]byte, TagSize)
	binary.BigEndian.PutUint64(b[:8], uint64(now.Unix()))
	copy(b[8:16], nonce[:])
	copy(b[16:], mac(k, b[:8], b[8:16], path))
	return base64.RawURLEncoding.EncodeToString(b)
}

// verifiedV2 is Verify's non-negative result for an accepted v2 tag, which
// has no key index to return (the key is derived, not listed).
const verifiedV2 = 1 << 20

// keySet is a verifier's key material, immutable once built. A reload swaps
// the whole pointer atomically, so a concurrent Verify reads one consistent
// set; it gates only new streams, so a running tunnel is never touched.
type keySet struct {
	keys    []Key          // v1 flat keys, tried for a v1 tag
	masters []Key          // masters a v2 key may be derived from (none disables v2)
	revoked map[KeyID]bool // revoked v2 key ids
	allowed map[KeyID]bool // the only v2 key ids accepted; nil accepts any
}

// Verifier checks tags against its key material and refuses a tag seen before.
// It accepts both v1 tags (trying each flat key) and v2 tags (deriving the key
// from the master by the tag's key id), and reloads without cutting sessions.
type Verifier struct {
	set atomic.Pointer[keySet]

	mu     sync.Mutex
	seen   map[[16]byte]int64 // tag MAC/nonce → ts, for TagWindow
	pruned int64

	replays atomic.Int64 // tags rejected as replays, read by metrics

	// masterHits counts accepted v2 tags by the position of the master that
	// verified them (VerifierConfig order: Master, then Masters), so an operator
	// sees when nothing uses a master any more before dropping it.
	masterHits [maxMasterHits]atomic.Int64
}

func NewVerifier(keys []Key) *Verifier {
	v := &Verifier{seen: make(map[[16]byte]int64)}
	v.set.Store(&keySet{keys: keys})
	return v
}

// VerifierConfig is a verifier's key material, for NewVerifierConfig and
// Reload (the shape a kilvaterd reload reads from its files).
type VerifierConfig struct {
	Keys   []Key // v1 flat keys
	Master *Key  // optional master enabling v2 derived keys
	// Masters are further masters a v2 key is accepted under, tried after
	// Master. They let a node take keys derived from its node master
	// (NodeMaster) and, while clients move over, from the fleet master too.
	Masters []Key
	Revoked []KeyID // revoked v2 key ids
	// Allowed, when AllowList is set, are the only v2 key ids accepted: an id
	// a master would derive a key for is refused unless it is listed. This is
	// how a subscriber who is gone, deleted or paused loses the tunnel without
	// anyone having to remember the id to revoke. v1 keys are not affected.
	Allowed   []KeyID
	AllowList bool
}

// NewVerifierConfig builds a verifier from full key material (v1 keys, an
// optional v2 master, and a revocation list).
func NewVerifierConfig(cfg VerifierConfig) *Verifier {
	v := &Verifier{seen: make(map[[16]byte]int64)}
	v.Reload(cfg)
	return v
}

// Reload swaps in new key material. It does not touch live streams: Verify
// gates only new stream opens, so a reload (e.g. on SIGHUP to revoke one key)
// takes effect for the next authentication and leaves open tunnels running.
func (v *Verifier) Reload(cfg VerifierConfig) {
	rev := make(map[KeyID]bool, len(cfg.Revoked))
	for _, id := range cfg.Revoked {
		rev[id] = true
	}
	var masters []Key
	if cfg.Master != nil {
		masters = append(masters, *cfg.Master)
	}
	masters = append(masters, cfg.Masters...)
	var allowed map[KeyID]bool
	if cfg.AllowList {
		allowed = make(map[KeyID]bool, len(cfg.Allowed))
		for _, id := range cfg.Allowed {
			allowed[id] = true
		}
	}
	v.set.Store(&keySet{keys: cfg.Keys, masters: masters, revoked: rev, allowed: allowed})
}

// Identity names the key a tag authenticated as, for per-key accounting and
// limits. For a v2 tag it is the key id; for a v1 tag it is the key's index in
// the flat list. It is meaningful only when the tag was accepted.
type Identity struct {
	V2    bool
	KeyID KeyID // set when V2
	Index int   // the v1 key index when !V2

	key Key // the key the tag verified under; set only on accept

	ts    int64 // the tag's time and nonce, set only on accept (salt.go)
	nonce [8]byte
}

// Key is the tunnel key the tag verified under: the subscriber key derived
// from the master for v2, the listed key for v1. The split transport seals
// its streams with it (seal.go). Zero unless the tag was accepted.
func (id Identity) Key() Key { return id.key }

// Label is the metric label for this identity: the key id for v2, or "v1" for a
// v1 key. The flat v1 list is one shared label (the legacy shared key); the real
// key bytes never appear, only the id or the word "v1".
func (id Identity) Label() string {
	if id.V2 {
		return id.KeyID.String()
	}
	return LabelV1
}

// LabelV1 is the one label of every v1 client.
const LabelV1 = "v1"

const maxMasterHits = 4

// MasterHits returns how many v2 tags each configured master has verified, by
// position (Master first, then Masters), for metrics.
func (v *Verifier) MasterHits() []int64 {
	n := len(v.set.Load().masters)
	if n > maxMasterHits {
		n = maxMasterHits
	}
	out := make([]int64, n)
	for i := range out {
		out[i] = v.masterHits[i].Load()
	}
	return out
}

// Replays is the number of tags rejected as replays, for metrics.
func (v *Verifier) Replays() int64 { return v.replays.Load() }

// Verify reports whether tag is valid for path now: a non-negative result
// accepts it (the matching v1 key index, or verifiedV2 for a v2 tag), -1
// rejects. A tag already seen within its window is rejected as a replay.
func (v *Verifier) Verify(tag, path string, now time.Time) int {
	n, _ := v.VerifyIdentity(tag, path, now)
	return n
}

// VerifyIdentity is Verify plus the identity of the key that matched, for
// accounting and limits. The int is exactly Verify's; the Identity is
// meaningful only on accept. Call one of Verify/VerifyIdentity per request:
// both consume the replay window.
func (v *Verifier) VerifyIdentity(tag, path string, now time.Time) (int, Identity) {
	n, id, _ := v.VerifyDetail(tag, path, now)
	return n, id
}

// Reasons a v2 tag is refused, as VerifyDetail reports them.
const (
	FailNoV2    = "nov2"    // the server has no master
	FailWindow  = "window"  // the timestamp is outside TagWindow
	FailRevoked = "revoked" // the key id is revoked
	FailUnknown = "unknown" // the key id is not on the allow list
	FailMAC     = "mac"     // the MAC matches no master: a wrong or foreign key
	FailReplay  = "replay"  // the tag was seen before
)

// VerifyDetail is VerifyIdentity plus, on a refused v2 tag, why: the Identity
// then carries the key id the tag claimed (unverified — anyone can write any id
// into a tag) and the reason is one of the Fail* constants. For a refused v1 or
// malformed tag the Identity is zero and the reason empty.
func (v *Verifier) VerifyDetail(tag, path string, now time.Time) (int, Identity, string) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(tag)
	if err != nil {
		return -1, Identity{}, ""
	}
	set := v.set.Load()
	switch {
	case len(b) == TagSize:
		n, id := v.verifyV1(set, b, path, now)
		return n, id, ""
	case len(b) == tagV2Size && b[0] == tagVersion2:
		return v.verifyV2(set, b, path, now)
	default:
		return -1, Identity{}, ""
	}
}

func (v *Verifier) verifyV1(set *keySet, b []byte, path string, now time.Time) (int, Identity) {
	if !withinWindow(int64(binary.BigEndian.Uint64(b[:8])), now) {
		return -1, Identity{}
	}
	idx := -1
	for i, k := range set.keys {
		if hmac.Equal(mac(k, b[:8], b[8:16], path), b[16:]) {
			idx = i
			break
		}
	}
	if idx < 0 {
		return -1, Identity{}
	}
	if !v.firstSeen(b[:16], int64(binary.BigEndian.Uint64(b[:8])), now) {
		return -1, Identity{}
	}
	return idx, Identity{Index: idx, key: set.keys[idx], ts: int64(binary.BigEndian.Uint64(b[:8])), nonce: [8]byte(b[8:16])}
}

func (v *Verifier) verifyV2(set *keySet, b []byte, path string, now time.Time) (int, Identity, string) {
	var id KeyID
	copy(id[:], b[1:1+KeyIDSize])
	claimed := Identity{V2: true, KeyID: id}
	if len(set.masters) == 0 {
		return -1, claimed, FailNoV2
	}
	off := 1 + KeyIDSize
	ts := int64(binary.BigEndian.Uint64(b[off : off+8]))
	unlisted := set.allowed != nil && !set.allowed[id] && !set.revoked[id]
	if !withinWindow(ts, now) {
		if unlisted {
			return -1, claimed, FailUnknown
		}
		return -1, claimed, FailWindow
	}
	// The MAC is worked out before the lists are read, so a refusal takes the
	// same time whether or not the key id is on them: the timing of a refusal
	// does not tell which ids are listed (audit KL-09).
	tagMAC := b[off+16:]
	hit := -1
	var key Key
	for i, m := range set.masters {
		k := DeriveKey(m, id)
		if hmac.Equal(macV2(k, id, b[off:off+8], b[off+8:off+16], path), tagMAC) {
			hit, key = i, k
			break
		}
	}
	if set.revoked[id] {
		return -1, claimed, FailRevoked
	}
	if set.allowed != nil && !set.allowed[id] {
		return -1, claimed, FailUnknown
	}
	if hit < 0 {
		return -1, claimed, FailMAC
	}
	// Key the replay set by the MAC: unique per client, ts and nonce, so two
	// clients that pick the same nonce are not taken for a replay of each other.
	if !v.firstSeen(tagMAC, ts, now) {
		return -1, claimed, FailReplay
	}
	if hit < maxMasterHits {
		v.masterHits[hit].Add(1)
	}
	claimed.key, claimed.ts, claimed.nonce = key, ts, [8]byte(b[off+8:off+16])
	return verifiedV2, claimed, ""
}

func withinWindow(ts int64, now time.Time) bool {
	d := now.Unix() - ts
	w := int64(TagWindow / time.Second)
	return d <= w && d >= -w
}

// firstSeen records a 16-byte tag fingerprint and reports whether it is new
// within the window; a repeat is a replay. It prunes expired entries now and
// then so the set does not grow without bound.
func (v *Verifier) firstSeen(fp []byte, ts int64, now time.Time) bool {
	var id [16]byte
	copy(id[:], fp)
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, dup := v.seen[id]; dup {
		v.replays.Add(1)
		return false
	}
	if now.Unix()-v.pruned >= 10 {
		v.pruned = now.Unix()
		cut := now.Unix() - 2*int64(TagWindow/time.Second)
		for k, t := range v.seen {
			if t < cut {
				delete(v.seen, k)
			}
		}
	}
	v.seen[id] = ts
	return true
}

// CookieName is the cookie that carries the tag.
const CookieName = "_sid"

// String keeps a Key out of logs and error texts.
func (k Key) String() string { return "kilvater.Key(redacted)" }

// GoString does the same for %#v.
func (k Key) GoString() string { return k.String() }
