package switchboard

import (
	"context"
	"testing"

	"github.com/tsyrenov1987/farvater-core/brain"
)

// The session's served and blocked counts go on across a network change,
// where a path's own counts are the new network's, and leave the
// switchboard's probes out: the journal's half-hour windows are their deltas.
func TestSessionCountsSpanNetworksAndLeaveProbesOut(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Ctx = "cell"
	cfg.ProbeURL = "https://speed.cloudflare.com/__down?bytes=262144"
	s, err := New(cfg, threeDead(t))
	if err != nil {
		t.Fatal(err)
	}
	s.count = func(context.Context, []string) int { return 1 }
	s.probe = func(context.Context, []string) bool { return false }
	s.observe(delivered("a"))
	s.observe(delivered("a"))
	s.observe(wireFailed("b"))
	closedEarly := brain.Receipt{Path: "c", AtMs: nowMs(), WireReadyMs: 20, FirstByteMs: -1, DownAtFail: -1, End: brain.EndLocalClose, Dst: "h"}
	s.observe(closedEarly) // no answer and no block signature: neither
	probe := delivered("c")
	probe.Dst = "speed.cloudflare.com"
	s.observe(probe)
	failedProbe := wireFailed("c")
	failedProbe.Dst = "speed.cloudflare.com"
	s.observe(failedProbe)

	st := s.Status()
	if st.Served != 2 || st.Blocked != 1 {
		t.Fatalf("served %d blocked %d, want 2 and 1", st.Served, st.Blocked)
	}
	s.SetNetwork("wifi:0a1b2c3d")
	s.observe(wireFailed("a"))
	st = s.Status()
	for _, p := range st.Paths {
		if p.ID == "a" && (p.Served != 0 || p.Blocked != 1) {
			t.Fatalf("path a on the new network: served %d blocked %d, want 0 and 1", p.Served, p.Blocked)
		}
	}
	if st.Served != 2 || st.Blocked != 2 {
		t.Fatalf("after the network change: served %d blocked %d, want 2 and 2", st.Served, st.Blocked)
	}
}

// A flow the phone slept through is neither served nor blocked for the
// session: the brain leaves it out of the evidence (drop_sleep), and the
// half-hour windows of a sleeping phone are not windows without delivery.
func TestSessionCountsLeaveSleepOut(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Ctx = "cell"
	s, err := New(cfg, threeDead(t))
	if err != nil {
		t.Fatal(err)
	}
	s.count = func(context.Context, []string) int { return 1 }
	s.probe = func(context.Context, []string) bool { return false }
	asleep := wireFailed("a")
	asleep.SleptMs = brain.SleepGraceMs
	s.observe(asleep)
	s.observe(wireFailed("b"))

	st := s.Status()
	if st.Blocked != 1 || st.Slept != 1 || st.Drops.Sleep != 1 {
		t.Fatalf("blocked %d slept %d drops.sleep %d, want 1, 1 and 1", st.Blocked, st.Slept, st.Drops.Sleep)
	}
}

// Flows on a network without the internet are not blocked flows for the
// session: the brain leaves them out (drop_netdown), and so does the count
// the journal's half-hour windows are made of.
func TestSessionCountsLeaveNetDownOut(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Ctx = "wifi"
	s, err := New(cfg, threeDead(t))
	if err != nil {
		t.Fatal(err)
	}
	s.probe = func(context.Context, []string) bool { return false }
	for _, p := range []string{"a", "b", "c", "a", "b", "c"} {
		s.observe(wireFailed(p))
	}
	st := s.Status()
	if st.Drops.NetDown == 0 {
		t.Fatalf("drops.netdown 0: the test network never went down")
	}
	if st.Blocked+int64(st.Drops.NetDown) != 6 {
		t.Fatalf("blocked %d drops.netdown %d, want them to make 6", st.Blocked, st.Drops.NetDown)
	}
}
