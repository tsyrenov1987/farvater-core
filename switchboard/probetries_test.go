package switchboard

import (
	"sync"
	"testing"
	"time"
)

// A probe that gave up on its third path: the two that refused the dial have
// their receipts already, the one it hung on gets its receipt as the flow
// closes. The list waits for that one (review of 609a58e).
func TestFailedProbeTriesWaitsForTheFlowItHungOn(t *testing.T) {
	var mu sync.Mutex
	rs := []ReceiptView{
		{Path: "p1", End: "dial-fail", WireMs: -1, Dst: "probe.example", At: 100},
		{Path: "p2", End: "dial-fail", WireMs: -1, Dst: "probe.example", At: 200},
		{Path: "px", End: "served", WireMs: 30, Dst: "other.example", At: 250},
	}
	receipts := func() []ReceiptView {
		mu.Lock()
		defer mu.Unlock()
		return append([]ReceiptView(nil), rs...)
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		rs = append(rs, ReceiptView{Path: "p3", End: "timeout", WireMs: 40, Dst: "probe.example", At: 300})
		mu.Unlock()
	}()
	got := FailedProbeTries(receipts, "probe.example", 50, 5*time.Second, 300*time.Millisecond)
	if len(got) != 3 || got[2] != "p3 timeout 40" {
		t.Fatalf("tries %v: want the three paths of the probe, the one it hung on last", got)
	}
	// A probe that failed at once opened no flow: nothing is waited for.
	t0 := time.Now()
	if got := FailedProbeTries(receipts, "nobody.example", 50, time.Millisecond, 300*time.Millisecond); len(got) != 0 || time.Since(t0) > 40*time.Millisecond {
		t.Fatalf("tries %v after %v: want none, at once", got, time.Since(t0))
	}
}

func TestJoinProbeTriesKeepsTheFirstProbe(t *testing.T) {
	got := JoinProbeTries([]string{"p1 timeout 5000"}, []string{"p2 served 200"})
	if len(got) != 2 || got[0] != "p1 timeout 5000" || got[1] != "p2 served 200" {
		t.Fatalf("joined %v", got)
	}
	long := JoinProbeTries([]string{"a", "b", "c", "d"}, []string{"e", "f", "g", "h"})
	if len(long) != probeTriesKeep || long[len(long)-1] != "h" {
		t.Fatalf("joined %v: want the last %d", long, probeTriesKeep)
	}
}
