package kilvater

import (
	"io"
	"strings"
	"testing"
	"time"
)

const testSplitSID = "AAAAAAAAAAAAAAAAAAAAAA"

// KV-02: sessions that never get a downlink are bounded per key and in all,
// by count and by the uplink bytes they hold; a downlink or a drop frees them.
func TestSplitOrphanLimits(t *testing.T) {
	var tb splitTable
	id := Identity{V2: true}
	a, ok := tb.get(testSplitSID, id, time.Now(), true, false)
	if !ok {
		t.Fatal("no session")
	}
	if _, ok := tb.get(strings.Repeat("B", 21)+"A", id, time.Now(), false, false); ok {
		t.Fatal("a key over its limits opened a session")
	}
	if !tb.charge(a, splitOrphanKeyBytes) {
		t.Fatal("bytes within the key's allowance were refused")
	}
	b, _ := tb.get(strings.Repeat("C", 21)+"A", id, time.Now(), true, false)
	if tb.charge(b, 1) {
		t.Fatal("a key past its allowance was given more")
	}
	if other, _ := tb.get(strings.Repeat("D", 21)+"A", Identity{V2: true, KeyID: KeyID{1}}, time.Now(), true, false); !tb.charge(other, 1) {
		t.Fatal("one key's sessions took another key's allowance")
	}
	tb.mu.Lock()
	tb.adopt(a) // its downlink came
	tb.mu.Unlock()
	if !tb.charge(b, 1) || !tb.charge(a, splitOrphanBytes) {
		t.Fatal("a session with a downlink still counts")
	}
	tb.drop(strings.Repeat("C", 21)+"A", b, io.EOF)
	tb.mu.Lock()
	n, by := tb.keyOrphans[id.Label()], tb.keyBytes[id.Label()]
	tb.mu.Unlock()
	if n != 0 || by != 0 {
		t.Fatalf("after the drop the key still holds %d sessions, %d bytes", n, by)
	}

	tb.mu.Lock()
	tb.orphans = splitOrphanSess
	tb.mu.Unlock()
	if _, ok := tb.get(strings.Repeat("E", 21)+"A", id, time.Now(), true, false); ok {
		t.Fatal("a session past the server's count was made")
	}
	// The downlink of a flow is not refused for them (review of KV-02).
	if _, ok := tb.get(strings.Repeat("F", 21)+"A", id, time.Now(), true, true); !ok {
		t.Fatal("a downlink was refused for the sessions left without one")
	}
}

// One session id has one spelling: the two spare bits of the last character
// must be zero, and the id is 16 bytes.
func TestSplitSIDStrict(t *testing.T) {
	var tb splitTable
	for _, sid := range []string{strings.Repeat("A", 21) + "B", "AAAA"} {
		if _, ok := tb.get(sid, Identity{}, time.Now(), true, false); ok {
			t.Fatalf("session made for sid %q", sid)
		}
	}
}
