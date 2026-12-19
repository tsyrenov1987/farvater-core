package kilvater

import (
	"testing"
	"time"
)

// Without an allow list every made-up id is a "mac" refusal of its own. A
// flood of them, each sent as often as it likes, must not push out a key
// that keeps failing, nor keep one that starts failing later from getting a
// label, nor change the labels faster than one in failEvictEvery (KV-12.4).
func TestMetricsFailLabelsGiveWaySlowly(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	m := NewMetrics(nil)
	m.now = func() time.Time { return clock }
	id := func(i int, salt byte) Identity {
		return Identity{V2: true, KeyID: KeyID{byte(i), byte(i >> 8), salt}}
	}
	real, late := id(0, 'r'), id(0, 'l')
	m.authFailKey(real, FailMAC)
	for r := 0; r < 2; r++ {
		for i := 0; i < 600; i++ {
			m.authFailKey(id(i, 'f'), FailMAC)
		}
	}
	labels := func() map[string]int64 {
		m.mu.Lock()
		defer m.mu.Unlock()
		out := map[string]int64{}
		for k, v := range m.fails {
			out[k.key] += v
		}
		return out
	}
	// 512 labels were free for the first 512 ids; of the 89 after them one
	// took the oldest label's place — the real key's, refused first — and the
	// rest went to "other" with it
	got := labels()
	if len(got) != maxFailLabels+1 {
		t.Fatalf("%d labels, want %d and other", len(got)-1, maxFailLabels)
	}
	if _, ok := got[real.Label()]; ok {
		t.Fatal("the label refused longest ago was not the one given up")
	}
	var total int64
	for _, v := range got {
		total += v
	}
	if total != 1201 {
		t.Fatalf("labels add up to %d refusals, want 1201: a label given up lost its count", total)
	}
	// a key that starts failing now waits out the minute under "other" …
	m.authFailKey(late, FailMAC)
	if _, ok := labels()[late.Label()]; ok {
		t.Fatal("two labels changed hands within failEvictEvery")
	}
	// … and then has its label, and keeps it and its count through a flood
	// for as long as it goes on failing
	clock = clock.Add(failEvictEvery)
	m.authFailKey(late, FailMAC)
	for min := 0; min < 3*maxFailLabels; min++ {
		clock = clock.Add(failEvictEvery)
		m.authFailKey(id(min, 'g'), FailMAC)
		m.authFailKey(late, FailMAC)
	}
	if got := labels(); got[late.Label()] != int64(1+3*maxFailLabels) || len(got) != maxFailLabels+1 {
		t.Fatalf("the failing key's label counts %d of %d refusals, %d labels", got[late.Label()], 1+3*maxFailLabels, len(got)-1)
	}
}

// A key that has got in here is told from a made-up id by that: a flood that
// sends the same ids round and round, each oftener than the key fails, does
// not take its label, and one that starts failing in the middle of the flood
// has a label at once (review of e8b2006).
func TestMetricsFailLabelsKeepKnownKeys(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	m := NewMetrics(nil)
	m.now = func() time.Time { return clock }
	id := func(i int, salt byte) Identity {
		return Identity{V2: true, KeyID: KeyID{byte(i), byte(i >> 8), salt}}
	}
	real, late := id(0, 'r'), id(0, 'l')
	m.stat(real.Label())
	m.stat(late.Label())
	for i := 0; i < 100; i++ {
		m.authFailKey(real, FailMAC)
	}
	count := func(id Identity) int64 {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.fails[failLabel{id.Label(), FailMAC}]
	}
	for sec := 0; sec < 1800; sec++ {
		clock = clock.Add(time.Second)
		for i := 0; i < 600; i++ {
			m.authFailKey(id(i, 'f'), FailMAC)
		}
		if sec%5 == 0 {
			m.authFailKey(real, FailMAC)
		}
		if sec == 900 {
			m.authFailKey(late, FailMAC)
			if count(late) != 1 {
				t.Fatal("a key that has got in waited for a label during a flood")
			}
		}
	}
	if got := count(real); got != 100+360 {
		t.Fatalf("the key's label counts %d of 460 refusals: the flood took it", got)
	}
	m.mu.Lock()
	n := len(m.failSeen)
	m.mu.Unlock()
	if n != maxFailLabels {
		t.Fatalf("%d labels, want %d", n, maxFailLabels)
	}
}

// When every label is a known key's, a flood finds no place and is counted
// under "other" without walking the labels at each refusal; once ids that
// never got in hold labels again, a known key still takes one at once.
func TestMetricsFailLabelsAllKnown(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	m := NewMetrics(nil)
	m.now = func() time.Time { return clock }
	id := func(i int, salt byte) Identity {
		return Identity{V2: true, KeyID: KeyID{byte(i), byte(i >> 8), salt}}
	}
	for i := 0; i < maxFailLabels; i++ {
		m.stat(id(i, 'k').Label())
		m.authFailKey(id(i, 'k'), FailMAC)
	}
	for sec := 0; sec < 300; sec++ {
		clock = clock.Add(time.Second)
		for i := 0; i < 50; i++ {
			m.authFailKey(id(i, 'f'), FailMAC)
		}
	}
	m.mu.Lock()
	other, full := m.fails[failLabel{"other", FailMAC}], m.failFull
	for i := 0; i < maxFailLabels; i++ {
		if m.fails[failLabel{id(i, 'k').Label(), FailMAC}] != 1 {
			t.Errorf("known key %d lost its label", i)
		}
	}
	m.mu.Unlock()
	if other != 300*50 {
		t.Fatalf("other counts %d of %d", other, 300*50)
	}
	if clock.Sub(full) >= failEvictEvery {
		t.Fatalf("the last look was %v ago: the flood is not walking the labels, but nor is anyone", clock.Sub(full))
	}
}
