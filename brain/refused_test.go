package brain

import (
	"fmt"
	"testing"
)

func refusedBy(path string, site int, now int64) Receipt {
	r := ok(0)
	r.Path, r.Dst, r.AtMs, r.DurMs = path, fmt.Sprintf("site-%d.example", site), now, 100
	r.Down, r.FirstByteMs, r.DstRefused = 0, -1, true
	return r
}

// A leader whose node reaches no site gives the lead to a path that delivers
// the probe; an answer between, or one site asked again, raises no doubt.
func TestLeaderThatReachesNoSiteIsSwept(t *testing.T) {
	paths := sweepPaths()
	br := New(DefaultConfig(), "t", paths, 7)
	now := warm(br, paths, 1000)
	br.Pick(now, "x", DstTLS443)
	lead := br.Leader()
	now += 2 * 60_000 // nothing answered for a while
	for i := 0; i < 20; i++ {
		br.NoteQuiet(refusedBy(lead, 0, now+int64(i)))
	}
	if br.SweepDue(now+20) != nil {
		t.Fatal("one dead site put the leader in doubt")
	}
	now += 1000
	for i := 0; i < RefusedDsts; i++ {
		now += 200
		br.NoteQuiet(refusedBy(lead, i, now))
	}
	probed := br.SweepDue(now)
	if len(probed) == 0 {
		t.Fatalf("no sweep after %d sites refused (%v)", RefusedDsts, br.J.Entries())
	}
	if br.Leader() != lead {
		t.Fatal("the lead moved before a path delivered")
	}
	fast := probed[0]
	if fast == lead {
		fast = probed[1]
	}
	br.Swept(fast, 256<<10, 40, true, now+40)
	for at := now + 100; at <= now+3000; at += 100 {
		br.SweepCheck(at)
	}
	if br.Leader() != fast {
		t.Fatalf("leader %s, want %s, the path that delivered", br.Leader(), fast)
	}
}

// An app that asks only a couple of sites still gets away from a node that
// reaches none, by the count of flows failed and the time (NoteQuiet).
func TestLeaderThatReachesNoneOfAFewSitesIsSwept(t *testing.T) {
	paths := sweepPaths()
	br := New(DefaultConfig(), "t", paths, 7)
	now := warm(br, paths, 1000)
	br.Pick(now, "x", DstTLS443)
	lead := br.Leader()
	now += 2 * 60_000
	for i := 0; i <= 13; i++ {
		br.NoteQuiet(refusedBy(lead, i%3, now+int64(i)*10_000))
	}
	if br.SweepDue(now+130_001) == nil {
		t.Fatalf("three sites refused for 130 s raise no doubt (%v)", br.J.Entries())
	}
}
