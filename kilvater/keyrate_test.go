package kilvater

import (
	"testing"
	"time"
)

func TestPacerHoldsRate(t *testing.T) {
	p := newPacer(1 << 20) // 1 MiB/s, burst 256 KiB
	now := time.Unix(0, 0)
	var waited time.Duration
	for i := 0; i < 64; i++ { // 2 MiB in 32 KiB reads
		d := p.take(32<<10, now)
		waited += d
		now = now.Add(d)
	}
	// 2 MiB at 1 MiB/s with a 256 KiB start: 1.75 s of waiting.
	if waited < 1700*time.Millisecond || waited > 1800*time.Millisecond {
		t.Fatalf("waited %v for 2 MiB at 1 MiB/s, want ~1.75s", waited)
	}
}

func TestPacerWaitBounded(t *testing.T) {
	p := newPacer(64 << 10)
	if d := p.take(10<<20, time.Unix(0, 0)); d != pacerMaxWait {
		t.Fatalf("wait %v, want the %v cap", d, pacerMaxWait)
	}
}

func TestSetKeyRatesReachesOpenAndNewKeys(t *testing.T) {
	m := NewMetrics(nil)
	open := m.stat("aaaaaaaaaaaaaaaa")
	other := m.stat("bbbbbbbbbbbbbbbb")
	m.SetKeyRates(map[string]int64{"aaaaaaaaaaaaaaaa": 1 << 20, "cccccccccccccccc": 2 << 20})
	if open.pace.down.Load() == nil || open.pace.up.Load() == nil {
		t.Fatal("an open key did not get its limit")
	}
	if other.pace.down.Load() != nil {
		t.Fatal("a key without a rate got limited")
	}
	if later := m.stat("cccccccccccccccc"); later.pace.down.Load() == nil || later.pace.bps.Load() != 2<<20 {
		t.Fatal("a key that connected later did not get its limit")
	}
	p := open.pace.down.Load()
	m.SetKeyRates(map[string]int64{"aaaaaaaaaaaaaaaa": 1 << 20})
	if open.pace.down.Load() != p {
		t.Fatal("an unchanged rate reset the key's bucket")
	}
	m.SetKeyRates(nil)
	if open.pace.down.Load() != nil || open.pace.up.Load() != nil {
		t.Fatal("a lifted limit stayed")
	}
	var nilM *Metrics
	nilM.SetKeyRates(map[string]int64{"x": 1}) // must not panic
}

// KV-04: many streams of one key share its rate, and the debt of a burst is
// over within the wait bound.
func TestPacerSharedByStreamsAndDebtBounded(t *testing.T) {
	const rate = 100 << 10
	p := newPacer(rate)
	now := time.Unix(0, 0)
	// 32 streams, each moving a 32 KiB buffer and then sleeping what it is told.
	wake := make([]time.Time, 32)
	for i := range wake {
		wake[i] = now
	}
	moved := 0
	end := now.Add(60 * time.Second)
	for {
		i := 0
		for j := range wake {
			if wake[j].Before(wake[i]) {
				i = j
			}
		}
		if !wake[i].Before(end) {
			break
		}
		moved += 32 << 10
		wake[i] = wake[i].Add(p.take(32<<10, wake[i]))
	}
	if got := float64(moved) / 60; got > 1.3*rate {
		t.Fatalf("32 streams moved %.0f B/s at a rate of %d", got, rate)
	}
	// After any burst a small read waits no longer than the bound, and after
	// the bound has passed it does not wait at all.
	p.take(1<<30, end)
	if d := p.take(40, end); d > pacerMaxWait {
		t.Fatalf("a read waits %v after a burst, over the %v bound", d, pacerMaxWait)
	}
	if d := p.take(40, end.Add(pacerMaxWait+time.Second)); d != 0 {
		t.Fatalf("a read still waits %v once the bound has passed", d)
	}
}
