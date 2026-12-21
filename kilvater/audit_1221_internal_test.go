package kilvater

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// K-5: Drain waits as long as the far end keeps taking the tail, and gives up
// a timeout after it stops.
func TestBondDrainWaitsWhileTailMoves(t *testing.T) {
	const timeout = 300 * time.Millisecond
	b := NewBond()
	defer b.Close()
	b.mu.Lock()
	b.finSet, b.finOff = true, 100
	b.mu.Unlock()
	take := func(n int) {
		for range n {
			time.Sleep(timeout / 3)
			b.mu.Lock()
			b.peerRcv += 10
			b.cond.Broadcast()
			b.mu.Unlock()
		}
	}
	go take(9) // 90 of 100, over three timeouts
	t0 := time.Now()
	if b.Drain(timeout) {
		t.Fatal("drained with 10 bytes not taken")
	}
	if d := time.Since(t0); d < 3*timeout || d > 8*timeout {
		t.Fatalf("gave up after %v; the far end moved for %v", d, 3*timeout)
	}
	go take(1)
	if !b.Drain(timeout) {
		t.Fatal("not drained though everything was taken")
	}
}

// K-3: empty pieces ahead of their turn are bounded too, and a client's own
// twelve in flight, the last of them empty, are well within.
func TestSplitEmptyPiecesBounded(t *testing.T) {
	fresh := func() *splitSess {
		pr, pw := io.Pipe()
		go io.Copy(io.Discard, pr)
		return &splitSess{pend: map[uint64][]byte{}, finAt: -1, pr: pr, pw: pw}
	}
	s := fresh()
	var err error
	n := 0
	for ; n < 10000 && err == nil; n++ {
		err = s.put(uint64(n+1), nil, false)
	}
	if err != errSplitPending || n != splitMaxAhead+1 {
		t.Fatalf("%d empty pieces kept, err=%v", n, err)
	}
	s = fresh()
	for q := 11; q >= 0; q-- {
		var d []byte
		if q < 11 {
			d = []byte("x")
		}
		if err := s.put(uint64(q), d, q == 11); err != nil {
			t.Fatalf("piece %d: %v", q, err)
		}
	}
	if s.next != 12 || len(s.pend) != 0 {
		t.Fatalf("next=%d, %d kept", s.next, len(s.pend))
	}
}

// K-6: two answers to one request share no key, and the client reads them.
func TestSaltedSeal(t *testing.T) {
	var k Key
	k[0] = 7
	sid := make([]byte, 16)
	msg := bytes.Repeat([]byte("A"), 3000)
	var streams [2][]byte
	for i := range streams {
		var b bytes.Buffer
		w, err := NewSaltedWriter(&b, k, sid)
		if err != nil {
			t.Fatal(err)
		}
		head := b.Len()
		w.Write(msg)
		w.Write(msg)
		streams[i] = b.Bytes()[head:]
		got, err := io.ReadAll(NewSaltedReader(&b, k, sid))
		if err != nil || !bytes.Equal(got, append(msg[:3000:3000], msg...)) {
			t.Fatalf("salted stream read back %d bytes, %v", len(got), err)
		}
	}
	if bytes.Equal(streams[0][2:34], streams[1][2:34]) {
		t.Fatal("one keystream for two answers")
	}
	// An older server's plain stream.
	var b bytes.Buffer
	w := NewSealWriter(&b, k, sid, SealDown)
	w.Write(msg)
	w.Write([]byte("tail"))
	if got, err := io.ReadAll(NewSaltedReader(&b, k, sid)); err != nil || len(got) != 3004 {
		t.Fatalf("plain stream read back %d bytes, %v", len(got), err)
	}
}

func TestSaltTag(t *testing.T) {
	var master Key
	master[3] = 9
	id := KeyIDFor(master, []byte("someone"))
	k := DeriveKey(master, id)
	v := NewVerifierConfig(VerifierConfig{Master: &master, Keys: []Key{k}})
	now := time.Now()
	const path = "/connect/x/d"
	for name, c := range map[string]struct {
		tag  string
		want bool
	}{
		"v2 salt": {NewSaltTag(&id, k, path, now), true},
		"v1 salt": {NewSaltTag(nil, k, path, now), true},
		"v2 old":  {NewTagV2(id, k, path, now), false},
		"v1 old":  {NewTag(k, path, now), false},
	} {
		n, who := v.VerifyIdentity(c.tag, path, now)
		if n < 0 || who.wantsSalt(path) != c.want {
			t.Errorf("%s: accepted=%v wantsSalt=%v", name, n >= 0, who.wantsSalt(path))
		}
	}
}

// K-6 for clients without the salt: a downlink request served by one process
// of a host is refused by another, and by the same one after a restart.
func TestSplitReplayAcrossProcesses(t *testing.T) {
	var k Key
	k[0] = 1
	dir := t.TempDir()
	const path = "/connect/" + testSplitSID + "/d"
	serve := func(seen *SeenDir, tag string) bool {
		decoy := false
		s := &Server{Verifier: NewVerifier([]Key{k}), SplitSeen: seen, Metrics: NewMetrics(nil),
			Decoy: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { decoy = true })}
		r := httptest.NewRequest("GET", path, nil)
		ctx, cancel := context.WithTimeout(r.Context(), 50*time.Millisecond)
		defer cancel()
		r = r.WithContext(ctx)
		r.AddCookie(&http.Cookie{Name: CookieName, Value: tag})
		s.ServeHTTP(httptest.NewRecorder(), r)
		return !decoy
	}
	tag := NewTag(k, path, time.Now())
	if !serve(&SeenDir{Path: dir}, tag) {
		t.Fatal("the first request was refused")
	}
	if serve(&SeenDir{Path: dir}, tag) {
		t.Fatal("a replay to a sister process was served")
	}
	if !serve(&SeenDir{Path: dir}, NewTag(k, path, time.Now())) {
		t.Fatal("a new tag was refused")
	}
	// A directory that cannot be written refuses no one.
	if !serve(&SeenDir{Path: filepath.Join(dir, "none\x00")}, NewTag(k, path, time.Now())) {
		t.Fatal("a broken directory refused a client")
	}
}

func TestSeenDirPrunes(t *testing.T) {
	d := &SeenDir{Path: t.TempDir()}
	t0 := time.Unix(1_800_000_000, 0)
	at := func(ts time.Time) Identity { return Identity{ts: ts.Unix()} }
	if !d.first(at(t0), "a", t0) || d.first(at(t0), "a", t0.Add(TagWindow)) {
		t.Fatal("a session was not remembered for its window")
	}
	later := t0.Add(20 * time.Minute)
	if !d.first(at(later), "b", later) {
		t.Fatal("a new session was refused")
	}
	if d.Check() != nil || (&SeenDir{Path: d.Path + "/none"}).Check() == nil {
		t.Fatal("Check took a good directory for a bad one, or the reverse")
	}
	if ds, _ := os.ReadDir(d.Path); len(ds) != 1 {
		t.Fatalf("%d directories left, want the current one", len(ds))
	}
}

// A key at its limit leaves no file behind, and a refused replay leaves no
// stream or session.
func TestSplitSeenAfterLimits(t *testing.T) {
	var master Key
	master[0] = 5
	id := KeyIDFor(master, []byte("someone"))
	k := DeriveKey(master, id)
	const path = "/connect/" + testSplitSID + "/d"
	dir := t.TempDir()
	server := func() *Server {
		return &Server{Verifier: NewVerifierConfig(VerifierConfig{Master: &master}), Metrics: NewMetrics(nil),
			SplitSeen: &SeenDir{Path: dir}, MaxStreamsPerKey: 1, Decoy: http.NotFoundHandler()}
	}
	get := func(s *Server, tag string) int {
		r := httptest.NewRequest("GET", path, nil)
		ctx, cancel := context.WithTimeout(r.Context(), 50*time.Millisecond)
		defer cancel()
		r = r.WithContext(ctx)
		r.AddCookie(&http.Cookie{Name: CookieName, Value: tag})
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code
	}
	files := func() int {
		fs, _ := filepath.Glob(filepath.Join(dir, "split-*", "*"))
		return len(fs)
	}
	s := server()
	who := Identity{V2: true, KeyID: id, key: k}
	ks, ok := s.admit(who, time.Now())
	if !ok {
		t.Fatal("the first stream was refused")
	}
	if c := get(s, NewTagV2(id, k, path, time.Now())); c != 404 || files() != 0 {
		t.Fatalf("a key at its limit: status %d, %d files", c, files())
	}
	s.Metrics.closeStream(ks)
	tag := NewTagV2(id, k, path, time.Now())
	if c := get(s, tag); c != 200 || files() != 1 {
		t.Fatalf("a key within its limit: status %d, %d files", c, files())
	}
	s = server()
	if c := get(s, tag); c != 404 {
		t.Fatalf("a replay got %d", c)
	}
	if ks, ok := s.admit(who, time.Now()); !ok {
		t.Fatal("a refused replay kept its stream")
	} else {
		s.Metrics.closeStream(ks)
	}
	s.split.mu.Lock()
	defer s.split.mu.Unlock()
	if len(s.split.m) != 0 {
		t.Fatal("a refused replay left its session")
	}
}
