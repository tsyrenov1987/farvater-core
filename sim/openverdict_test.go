package sim

import (
	"testing"

	"github.com/tsyrenov1987/farvater-core/brain"
)

// probingPolicy drives the brain the way the switchboard does on a cellular
// network: when the brain wants the network asked directly (ZoneProbeDue),
// the allow-listed sites answer and foreign of the neutral foreign ones do.
type probingPolicy struct {
	BrainPolicy
	foreign int
	last    int64
}

func (p *probingPolicy) Pick(now int64, dst string, class brain.DstClass) brain.Decision {
	if p.B.ZoneProbeDue(now, p.last) {
		p.last = now
		p.B.NoteZoneProbe(true, p.foreign, now)
	}
	return p.B.Pick(now, dst, class)
}

// A cellular network as Tele2 in Ulan-Ude was on 10.12.2026 (journal of
// ORDEN-QER41, 06:57–07:27 UTC): neutral foreign sites answer when dialled
// directly, and the paths meant for the open internet mostly do not connect
// (relays 30 of 117 flows, kilvater in Russia 4 of 16, foreign 3 of 14); the
// Yandex CDN entries and the bond carry.
func scOpenButShut(seed uint64, shut bool) (Scenario, []brain.PathInfo) {
	var paths []PathModel
	var in []brain.PathInfo
	add := func(id, rail, door string, fail float64, rtt int64) {
		if !shut && door == "" && rail != "kilbond" {
			fail = 0.03 // the same network with the open internet as it should be
		}
		ip := "10.7." + itoa(len(paths)/200) + "." + itoa(len(paths)%200+1)
		paths = append(paths, PathModel{ID: id, SNI: id + ".ex", IP: ip, Rail: rail, RTTMs: rtt, GoodputBps: 2_000_000, WireFailProb: fail})
		in = append(in, brain.PathInfo{ID: id, SNI: id + ".ex", IP: ip, Rail: rail, Door: door})
	}
	for i := 0; i < 280; i++ {
		add("rux"+itoa(i), "xhttp", "", 0.74, 90)
	}
	for i := 0; i < 20; i++ {
		add("kilru"+itoa(i), "kilvater", "", 0.75, 80)
	}
	for i := 0; i < 30; i++ {
		add("foreign"+itoa(i), "reality", "", 0.79, 140)
	}
	for i := 0; i < 3; i++ {
		add("ycdn"+itoa(i), "kilvater", brain.DoorYandexCDN, 0.03, 120)
	}
	add("bond0", "kilbond", "", 0.05, 150)
	add("bond1", "kilbond", "", 0.05, 150)
	return Scenario{Name: "open_but_shut", Seed: seed, Paths: paths, Work: Workload{N: 1800, DurationMs: 30 * minute}}, in
}

func runProbing(seed uint64, foreign int, shut bool) (Result, *brain.Brain) {
	sc, in := scOpenButShut(seed, shut)
	b := brain.New(brain.DefaultConfig(), "cell", in, sc.Seed)
	return Run(sc, &probingPolicy{BrainPolicy: BrainPolicy{B: b}, foreign: foreign}, b.Gov), b
}

// plainLead returns how long, of [from, to), a path meant for the open
// internet led (plain), or one that is not (!plain), and the longest run of flows in a row not served on their
// first path, in ms from the first of them to the next one served.
func plainLead(res Result, b *brain.Brain, plain bool, from, to int64) (led, worst int64) {
	leader, at := "", int64(0)
	note := func(now int64) {
		if leader != "" && (leader[:4] != "ycdn" && leader[:4] != "bond") == plain {
			led += max(0, min(now, to)-max(at, from))
		}
	}
	for _, e := range b.J.Entries() {
		if len(e.Act) < 5 || e.Act[:5] != "lead_" {
			continue
		}
		note(e.AtMs)
		leader, at = e.Path, e.AtMs
		if e.Act == "lead_trip" {
			leader = ""
		}
	}
	note(to)
	run := int64(-1)
	for _, f := range res.Records {
		if f.Dead || f.StartMs < from {
			continue
		}
		if f.Success && !f.Retried {
			if run >= 0 {
				worst = max(worst, f.StartMs-run)
			}
			run = -1
		} else if run < 0 {
			run = f.StartMs
		}
	}
	return led, worst
}

// The direct verdict "open internet" speaks of neutral foreign sites, not of
// our paths. Where they answer and the paths meant for the open internet are
// shut, the lead stays with the paths that deliver: before, it went from a
// working bond to an untried open path at the verdict and after every trip
// (8.1 of 28 minutes under dead leaders, 184 leader trips in five runs).
func TestOpenVerdictWithShutPaths(t *testing.T) {
	var led int64
	trips := 0
	for seed := uint64(1); seed <= 5; seed++ {
		res, b := runProbing(seed, 3, true)
		l, _ := plainLead(res, b, true, 2*minute, 30*minute)
		led += l
		for _, e := range b.J.Entries() {
			if e.Act == "lead_trip" {
				trips++
			}
		}
	}
	t.Logf("open verdict, open paths shut: an open path leads %.1f of 28 min, %d leader trips in 5 runs", float64(led)/5/60000, trips)
	if led/5 > 2*minute {
		t.Errorf("an open path leads %.1f of 28 min on a network that shuts them; want under 2", float64(led)/5/60000)
	}
	if trips > 60 {
		t.Errorf("%d leader trips in 5 runs; want at most 60", trips)
	}
}

// And where the open internet is what the verdict says, the bond still steps
// back for an open path (owner, 18.11.2026: the paid door does not lead there).
func TestOpenVerdictWithOpenPaths(t *testing.T) {
	var led int64
	for seed := uint64(1); seed <= 5; seed++ {
		res, b := runProbing(seed, 3, false)
		l, _ := plainLead(res, b, false, 2*minute, 30*minute)
		led += l
	}
	t.Logf("open verdict, open paths work: a path that rides behind leads %.1f of 28 min", float64(led)/5/60000)
	if led/5 > minute {
		t.Errorf("a path that rides behind leads %.1f of 28 min on the open internet; want under 1", float64(led)/5/60000)
	}
}
