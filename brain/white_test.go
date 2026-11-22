package brain

import "testing"

// Allow-lists on: in the restricted network every path stays silent a while
// and the breaker trips them all, the path entering through an allow-listed
// address too, before the lists let it through. It is the one meant to pass
// in a restricted network: it leads at once, not after its cooldown runs out
// or the other trips age.
func TestRestrictedNetworkLeadsWithTheWhitePath(t *testing.T) {
	paths := []PathInfo{{ID: "a", SNI: "a.ex", IP: "10.0.0.1"}, {ID: "b", SNI: "b.ex", IP: "10.0.0.2"},
		{ID: "w", SNI: "w.ex", IP: "10.0.0.3", White: true}}
	br := New(DefaultConfig(), "cell", paths, 7)
	now := int64(1000)
	br.Pick(now, "x", DstTLS443)
	trip := func(p string) {
		for i := 0; i < 2; i++ {
			if ok, sig := br.Breaker.NoteSig(p, SigHandshake, now); ok {
				br.tripped(p, sig, now)
			}
		}
	}
	now += 1000
	br.EnterRestricted(now)
	now += 1000
	trip("a")
	now += 1000
	trip("b")
	now += 1000
	trip("w")
	for i := 0; i < 3; i++ {
		now += 100
		br.Pick(now, "x", DstTLS443)
		if br.Leader() != "w" {
			t.Fatalf("pick %d in the restricted network: leader %q, want the white path w", i, br.Leader())
		}
	}
}

// Cold start on a mobile network: until the leader answers, every flow also
// dials the allow-listed path, so where the lists silence the rest the first
// flow does not wait out silent dials. On Wi-Fi a mobile-only white path is
// not dialed so, and once the leader answers it is not either.
func TestWhitePathJoinsTheFirstDialsUntilTheLeaderAnswers(t *testing.T) {
	paths := []PathInfo{{ID: "a", SNI: "a.ex", IP: "10.0.0.1"}, {ID: "b", SNI: "b.ex", IP: "10.0.0.2"},
		{ID: "c", SNI: "c.ex", IP: "10.0.0.4"}, {ID: "w", SNI: "w.ex", IP: "10.0.0.3", White: true, Net: "cell"}}
	br := New(DefaultConfig(), "cell", paths, 7)
	now := int64(1000)
	d := br.Pick(now, "x", DstTLS443)
	if d.Primary != "w" && d.Secondary != "w" && d.Tertiary != "w" {
		t.Fatalf("cold start on cell: dials %q %q %q, want the white path w among them", d.Primary, d.Secondary, d.Tertiary)
	}
	wifi := New(DefaultConfig(), "wifi:home", paths, 7)
	if d := wifi.Pick(now, "x", DstTLS443); d.Tertiary == "w" {
		t.Fatalf("cold start on Wi-Fi: the mobile-only white path dialed third")
	}
	if l := br.Leader(); l != "w" {
		br.NoteAnswered(l, now, now+200)
		if d := br.Pick(now+300, "x", DstTLS443); d.Tertiary == "w" {
			t.Fatalf("leader %s answers: the white path still dialed third", l)
		}
	}
}

// Allow-lists come on under a leader that answered a moment ago: Pick keeps
// the white path out of the dials for LeadFreshMs, and a flow whose dials all
// hang gets it late, from LateWhite. Not when a white path is among its dials
// already, and not a mobile-only white path on Wi-Fi.
func TestLateWhiteJoinsAFlowWhoseDialsHang(t *testing.T) {
	paths := []PathInfo{{ID: "a", SNI: "a.ex", IP: "10.0.0.1"}, {ID: "b", SNI: "b.ex", IP: "10.0.0.2"},
		{ID: "c", SNI: "c.ex", IP: "10.0.0.4"}, {ID: "w", SNI: "w.ex", IP: "10.0.0.3", White: true, Net: "cell"}}
	br := New(DefaultConfig(), "cell", paths, 7)
	now := int64(1000)
	br.Pick(now, "x", DstTLS443)
	br.NoteAnswered(br.Leader(), now, now+200)
	now += 300
	if !br.leaderAnswers(now) {
		t.Fatalf("leader %s answered 100 ms ago and is not taken as answering", br.Leader())
	}
	if p := br.LateWhite(now+2000, []string{"a", "b"}); p != "w" {
		t.Fatalf("dials a b hung while the leader's answer is fresh: late white %q, want w", p)
	}
	if p := br.LateWhite(now+2000, []string{"a", "w"}); p != "" {
		t.Fatalf("a white path among the dials: late white %q, want none", p)
	}
	wifi := New(DefaultConfig(), "wifi:home", paths, 7)
	if p := wifi.LateWhite(now, []string{"a", "b"}); p != "" {
		t.Fatalf("on Wi-Fi: the mobile-only white path %q joins late", p)
	}
}

// The lists silenced the white path with the rest and the breaker tripped it,
// a plain path not yet: when the leader goes, the white path leads anew, not
// the plain one the lists still silence. Once a plain path has connected
// after the white path's trip, the trip is the white path's own: the lead
// goes by the measure.
func TestRestrictedNetworkLeadsWithTheWhitePathTrippedInTheSilence(t *testing.T) {
	paths := []PathInfo{{ID: "a", SNI: "a.ex", IP: "10.0.0.1"}, {ID: "b", SNI: "b.ex", IP: "10.0.0.2"},
		{ID: "w", SNI: "w.ex", IP: "10.0.0.3", White: true}}
	for _, plainBack := range []bool{false, true} {
		br := New(DefaultConfig(), "cell", paths, 7)
		now := int64(1000)
		br.Pick(now, "x", DstTLS443)
		trip := func(p string) {
			for i := 0; i < 2; i++ {
				if ok, sig := br.Breaker.NoteSig(p, SigHandshake, now); ok {
					br.tripped(p, sig, now)
				}
			}
		}
		now += 1000
		br.EnterRestricted(now)
		now += 1000
		trip("w")
		now += 500
		if plainBack {
			br.Diag.NoteWire("b", true, now)
		}
		if l := br.Leader(); l != "" {
			trip(l)
		}
		now += 100
		br.Pick(now, "x", DstTLS443)
		if l := br.Leader(); !plainBack && l != "w" {
			t.Fatalf("restricted network, w tripped in the silence, a plain path free: leader %q, want the white path w", l)
		} else if plainBack && l == "w" {
			t.Fatalf("a plain path connected after w tripped: the tripped w still leads")
		}
	}
}
