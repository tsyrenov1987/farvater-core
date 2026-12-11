package brain

import "testing"

// page is a 24 KB answer that came ansMs after the dial.
func page(path string, at, ansMs int64) Receipt {
	return Receipt{Path: path, AtMs: at, WireReadyMs: 30, FirstByteMs: ansMs + 10, AnswerMs: ansMs, Down: 24 << 10,
		DurMs: ansMs + 50, End: EndRemoteFin, DownAtFail: -1}
}

func lagPaths() []PathInfo {
	var paths []PathInfo
	for _, id := range []string{"a", "b", "c", "d", "e", "f"} {
		paths = append(paths, PathInfo{ID: id, SNI: id + ".ex", IP: "10.0.0." + id})
	}
	return paths
}

// A leader that delivers everything but answers 900 ms late (long round
// trips) gives no stall and no failure: only its answer time tells it apart
// from paths answering in 60 ms.
func TestLaggyLeaderHandsOverToAQuickerPath(t *testing.T) {
	ans := map[string]int64{"a": 900, "b": 900, "c": 900, "d": 60, "e": 60, "f": 60}
	for seed := uint64(1); seed <= 20; seed++ {
		br := New(DefaultConfig(), "t", lagPaths(), seed)
		now := int64(1000)
		br.Pick(now, "x", DstTLS443)
		if ans[br.Leader()] != 900 {
			continue // the test wants a late leader to start with
		}
		i := 0
		for ; i < 80 && ans[br.Leader()] == 900; i++ {
			now += 2000
			d := br.Pick(now, "x", DstTLS443)
			br.Observe(page(d.Primary, now+ans[d.Primary], ans[d.Primary]))
		}
		if ans[br.Leader()] != 60 {
			t.Fatalf("seed %d: leader %q answers in %d ms after %d pages", seed, br.Leader(), ans[br.Leader()], i)
		}
		if br.J.Count("lead_lag") != 1 {
			t.Fatalf("seed %d: lead_lag %d times, want 1", seed, br.J.Count("lead_lag"))
		}
		for k := 0; k < 80; k++ {
			now += 2000
			d := br.Pick(now, "x", DstTLS443)
			br.Observe(page(d.Primary, now+ans[d.Primary], ans[d.Primary]))
			if ans[br.Leader()] != 60 {
				t.Fatalf("seed %d, page %d after the hand-over: leader back to the late %q", seed, k, br.Leader())
			}
		}
	}
}

// Where every path answers late (a slow mobile network), the leader stays
// and probes take no more flows than ordinary exploration once
// SpeedProbeMax paths are measured.
func TestLaggyNetworkKeepsTheLeader(t *testing.T) {
	cfg := DefaultConfig()
	br := New(cfg, "t", lagPaths(), 7)
	now := int64(1000)
	off := 0
	for i := 0; i < 160; i++ {
		now += 2000
		d := br.Pick(now, "x", DstTLS443)
		if i >= 80 && d.Primary != br.Leader() {
			off++
		}
		br.Observe(page(d.Primary, now+900, 900+int64(i%7)*10))
	}
	if n := br.J.Count("lead_lag"); n != 0 {
		t.Fatalf("lead_lag %d times among equally late paths", n)
	}
	if share := float64(off) / 80; share > cfg.ExploreShare+0.05 {
		t.Fatalf("second half: %.2f of flows off the leader, want ≤ ExploreShare %.2f", share, cfg.ExploreShare)
	}
}

// A leader that answers quickly sends no flow to a lag probe.
func TestQuickLeaderIsNotProbedForLag(t *testing.T) {
	br := New(DefaultConfig(), "t", lagPaths(), 7)
	now := int64(1000)
	for i := 0; i < 80; i++ {
		now += 2000
		d := br.Pick(now, "x", DstTLS443)
		if d.Reason == "lag_probe" {
			t.Fatalf("lag probe at pick %d with a quick leader", i)
		}
		br.Observe(page(d.Primary, now+60, 60))
	}
}

// A path that answers soon but is shaped to 16 KB/s does not take the lead
// from a fast one that answers late: its downloads would crawl.
func TestQuickButShapedPathDoesNotTakeTheLead(t *testing.T) {
	paths := []PathInfo{{ID: "a", SNI: "a.ex", IP: "10.0.0.1"}, {ID: "b", SNI: "b.ex", IP: "10.0.0.2"}}
	br := New(DefaultConfig(), "t", paths, 7)
	now := int64(1000)
	br.Pick(now, "x", DstTLS443)
	lead := br.Leader()
	other := "a"
	if lead == "a" {
		other = "b"
	}
	for i := 0; i < 6; i++ {
		now += 2000
		r := bulk(lead, now, 100) // 10 MB/s
		r.AnswerMs = 900
		br.Observe(r)
		r = bulk(other, now, 64_000) // 16 KB/s
		r.AnswerMs = 60
		br.Observe(r)
		br.Pick(now, "x", DstTLS443)
	}
	if br.Leader() != lead || br.J.Count("lead_lag") != 0 {
		t.Fatalf("leader %q (lead_lag %d): the shaped %s took the lead from %s", br.Leader(), br.J.Count("lead_lag"), other, lead)
	}
}

// Every path shaped alike, over a transport that carries all flows of a path
// on one connection: the leader carries the load, so its answers queue behind
// its own downloads, while an idle path, as slow, answers at once. A leader
// already measured slow is left on goodput, not on answer time: an idle path
// whose goodput is not known does not take the lead for answering quicker.
func TestSlowLeaderIsNotLeftForAnIdlePathThatAnswersQuicker(t *testing.T) {
	br := New(DefaultConfig(), "t", lagPaths(), 7)
	now := int64(1000)
	br.Pick(now, "x", DstTLS443)
	lead := br.Leader()
	idle := "a"
	if lead == "a" {
		idle = "b"
	}
	for i := 0; i < 2; i++ { // the leader: 1 MB at 16 KB/s
		now += 1000
		br.NoteGoodput(lead, 1<<20, 64_000, now-64_000, now)
	}
	for i := 0; i < 6; i++ { // its answers, behind its own downloads
		now += 1000
		br.Observe(page(lead, now, 800))
	}
	for i := 0; i < 3; i++ { // the idle path's few answers
		now += 1000
		br.Observe(page(idle, now, 100))
	}
	now += 1000
	br.Pick(now, "x", DstTLS443)
	if br.Leader() != lead || br.J.Count("lead_lag") != 0 {
		t.Fatalf("leader %q (lead_lag %d): a slow leader left for %s, whose goodput is unknown, on answer time alone",
			br.Leader(), br.J.Count("lead_lag"), idle)
	}
}

// The computer's rule (desktop.Quick: 150 ms / x1.5 / 60 ms): a leader
// answering in 220 ms gives the lead to paths answering in 110 ms, where the
// phones' 300 ms / x2 / 250 ms keeps it.
func TestComputerLagHandsOverAt220ms(t *testing.T) {
	pc := DefaultConfig()
	pc.LagMs, pc.LagFactor, pc.LagGapMs = 150, 1.5, 60
	ans := map[string]int64{"a": 220, "b": 220, "c": 220, "d": 110, "e": 110, "f": 110}
	for _, tc := range []struct {
		name string
		cfg  Config
		want int64
	}{{"phone", DefaultConfig(), 220}, {"computer", pc, 110}} {
		tried := 0
		for seed := uint64(1); seed <= 20; seed++ {
			br := New(tc.cfg, "t", lagPaths(), seed)
			now := int64(1000)
			br.Pick(now, "x", DstTLS443)
			if ans[br.Leader()] != 220 {
				continue
			}
			tried++
			for i := 0; i < 120; i++ {
				now += 2000
				d := br.Pick(now, "x", DstTLS443)
				br.Observe(page(d.Primary, now+ans[d.Primary], ans[d.Primary]))
			}
			if got := ans[br.Leader()]; got != tc.want {
				t.Fatalf("%s, seed %d: leader answers in %d ms, want %d", tc.name, seed, got, tc.want)
			}
		}
		if tried == 0 {
			t.Fatalf("%s: no seed started on a 220 ms leader", tc.name)
		}
	}
}

// Under the computer's rule, paths that answer alike with jitter (150–210 ms)
// do not pass the lead around.
func TestComputerLagIgnoresJitter(t *testing.T) {
	pc := DefaultConfig()
	pc.LagMs, pc.LagFactor, pc.LagGapMs = 150, 1.5, 60
	for seed := uint64(1); seed <= 10; seed++ {
		br := New(pc, "t", lagPaths(), seed)
		now := int64(1000)
		for i := 0; i < 300; i++ {
			now += 2000
			d := br.Pick(now, "x", DstTLS443)
			ms := 150 + int64((i*37+int(seed)*11)%61)
			br.Observe(page(d.Primary, now+ms, ms))
		}
		if n := br.J.Count("lead_lag"); n != 0 {
			t.Fatalf("seed %d: lead_lag %d times among paths answering alike", seed, n)
		}
	}
}

// lagSamples answers are enough to tell the leader late: a leader that is
// half dead answers too seldom to gather more before the user gives up.
func TestLaggyLeaderOnLagSamples(t *testing.T) {
	br := New(DefaultConfig(), "t", lagPaths(), 1)
	now := int64(1000)
	br.setLeader("a", now, "test", "")
	for i := 0; i < lagSamples; i++ {
		now += 2000
		br.Observe(page("a", now, 900))
	}
	if _, late := br.laggyLeader(now); !late {
		t.Fatalf("a leader answering in 900 ms on %d answers is not told late", lagSamples)
	}
}
