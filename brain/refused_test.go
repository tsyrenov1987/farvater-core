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
// reaches none, by the count of refusals and the time. One dead site, another
// path's refusals or an answer between them raise no doubt.
func TestLeaderThatReachesNoneOfAFewSitesIsSwept(t *testing.T) {
	for _, tc := range []struct {
		name  string
		sites int
		other bool // the refusals are another path's
		heard bool // the leader answers now and then
		want  bool
	}{
		{"two sites", 2, false, false, true},
		{"three sites", 3, false, false, true},
		{"one site", 1, false, false, false},
		{"another path's", 2, true, false, false},
		{"answers between", 2, false, true, false},
	} {
		paths := sweepPaths()
		br := New(DefaultConfig(), "t", paths, 7)
		now := warm(br, paths, 1000)
		br.Pick(now, "x", DstTLS443)
		path := br.Leader()
		for _, p := range paths {
			if tc.other && p.ID != br.Leader() {
				path = p.ID
			}
		}
		now += 2 * 60_000
		for i := 0; i <= 30; i++ {
			at := now + int64(i)*10_000
			br.NoteQuiet(refusedBy(path, i%tc.sites, at))
			if tc.heard && i%5 == 4 {
				r := ok(700)
				r.Path, r.AtMs, r.DurMs = path, at+1, 100
				br.NoteQuiet(r)
			}
		}
		if got := br.doubtAt != 0; got != tc.want {
			t.Errorf("%s: doubt %v, want %v (%v)", tc.name, got, tc.want, br.J.Entries())
		}
	}
}
