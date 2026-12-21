package kilvater

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// A split downlink is sealed under a key made of the tunnel key and the
// session id, both the client's. The CDN's edge sees the whole request, tag
// included, and may send it again; a server process that has not seen the tag
// (a sister service of the node, or the same one after a restart) would then
// seal a second, different answer under the same key and nonces, and the XOR
// of the two gives away both (audit K-6). Two things stand against that:
//
// The salt. A server mixes 16 random bytes of its own into the downlink key,
// so no two answers share one. It sends them in a first record sealed under a
// key of its own (dir "down salt"), and only to a client that reads them. Such
// a client says so in the tag of its downlink request: part of the nonce is a
// MAC over the path (NewSaltTag). An older server takes it for any nonce, and
// answers with a plain stream, which the client reads too; to anyone without
// the key it looks as random as before.
//
// The directory (SeenDir) covers the clients that came before the salt.

const (
	saltSize     = 16
	saltNonceRnd = 3 // random bytes of a marked nonce; the other five are the mark
	sealDownSalt = "down salt"
)

func saltMark(k Key, path string) []byte {
	m := hmac.New(sha256.New, k[:])
	m.Write([]byte("kilvater split salt\x00"))
	m.Write([]byte(path))
	return m.Sum(nil)[:8-saltNonceRnd]
}

// NewSaltTag is the tag of a split downlink request (v2 with a key id, else
// v1) from a client that reads a salted stream.
func NewSaltTag(id *KeyID, k Key, path string, now time.Time) string {
	n := tagNonce()
	copy(n[saltNonceRnd:], saltMark(k, path))
	if id != nil {
		return newTagV2(*id, k, path, now, n)
	}
	return newTag(k, path, now, n)
}

// wantsSalt reports whether the accepted tag over path was a NewSaltTag. An
// older client's random nonce passes for one once in 2^40 sessions.
func (id Identity) wantsSalt(path string) bool {
	return hmac.Equal(id.nonce[saltNonceRnd:], saltMark(id.key, path))
}

func saltedAEAD(k Key, sid, salt []byte) cipher.AEAD {
	return sealAEAD(k, append(sid[:len(sid):len(sid)], salt...), SealDown)
}

// NewSaltedWriter starts a salted downlink: it writes the salt record to w and
// returns the writer for the rest.
func NewSaltedWriter(w io.Writer, k Key, sid []byte) (*SealWriter, error) {
	var b [saltSize + 1 + 255]byte
	rand.Read(b[:])
	// Behind the salt, random bytes of a random length: no record of one
	// fixed size at the head of every downlink.
	n := saltSize + 1 + int(b[saltSize])
	if _, err := NewSealWriter(w, k, sid, sealDownSalt).Write(b[:n]); err != nil {
		return nil, err
	}
	return &SealWriter{w: w, a: saltedAEAD(k, sid, b[:saltSize])}, nil
}

// NewSaltedReader reads a downlink, salted or (from an older server) plain.
func NewSaltedReader(r io.Reader, k Key, sid []byte) *SealReader {
	s := NewSealReader(r, k, sid, SealDown)
	s.salted = func(ct []byte) cipher.AEAD {
		var nonce [chacha20poly1305.NonceSize]byte
		// Into a buffer of its own: a record that does not open as a salt is
		// still to be read as the first of a plain stream.
		b, err := sealAEAD(k, sid, sealDownSalt).Open(nil, nonce[:], ct, nil)
		if err != nil || len(b) < saltSize {
			return nil
		}
		return saltedAEAD(k, sid, b[:saltSize])
	}
	return s
}

// SeenDir remembers served split sessions in a directory that the kilvaterd
// processes of a host share and that outlives a restart (systemd's
// RuntimeDirectory= with RuntimeDirectoryPreserve=). A session is an empty
// file named by its downlink's tag, whose exclusive creation is the test; files
// lie in one directory per seenSpan of tag time, so a replay, whose tag is the
// same, looks in the same place, and old ones go a directory at a time.
type SeenDir struct {
	Path string
	Log  *log.Logger

	mu     sync.Mutex
	pruned time.Time
	logged time.Time
}

const seenSpan = 256 // seconds

// first records the session of an accepted tag and reports whether it is new.
// When the directory fails the session goes on: the process's own memory of
// tags still holds, and refusing would cut everyone off for a full disk.
func (d *SeenDir) first(id Identity, sid string, now time.Time) bool {
	if d == nil {
		return true
	}
	d.prune(now)
	dir := filepath.Join(d.Path, "split-"+strconv.FormatInt(id.ts/seenSpan, 10))
	// Hashed: the sid's alphabet is not checked yet, and no key id is left on disk.
	h := sha256.Sum256(fmt.Appendf(nil, "%s\x00%s\x00%d\x00%x", id.Label(), sid, id.ts, id.nonce))
	name := filepath.Join(dir, hex.EncodeToString(h[:16]))
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, fs.ErrNotExist) {
		if err = os.MkdirAll(dir, 0o700); err == nil {
			f, err = os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		}
	}
	if errors.Is(err, fs.ErrExist) {
		return false
	}
	if err != nil {
		d.complain(err, now)
		return true
	}
	f.Close()
	return true
}

// Check reports whether the directory can be written to.
func (d *SeenDir) Check() error {
	f, err := os.CreateTemp(d.Path, "check-")
	if err != nil {
		return err
	}
	f.Close()
	return os.Remove(f.Name())
}

// prune removes, about once a minute, the directories no valid tag can fall in.
func (d *SeenDir) prune(now time.Time) {
	d.mu.Lock()
	due := now.Sub(d.pruned) >= time.Minute
	if due {
		d.pruned = now
	}
	d.mu.Unlock()
	if !due {
		return
	}
	oldest := (now.Unix() - 2*int64(TagWindow/time.Second)) / seenSpan
	dirs, _ := filepath.Glob(filepath.Join(d.Path, "split-*"))
	for _, p := range dirs {
		n, err := strconv.ParseInt(filepath.Base(p)[len("split-"):], 10, 64)
		if err == nil && n < oldest {
			os.RemoveAll(p)
		}
	}
}

func (d *SeenDir) complain(err error, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.Log == nil || now.Sub(d.logged) < time.Hour {
		return
	}
	d.logged = now
	d.Log.Printf("split-seen-dir: %v (going on with this process's memory only)", err)
}
