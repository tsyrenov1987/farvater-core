package sim

import (
	"testing"

	"github.com/tsyrenov1987/farvater-core/brain"
)

// A cellular network as Yota was on 14.12.2026 (journal of a Vlessa 2.0.14
// phone, audit white-transition WT-003): neutral foreign sites answer when
// dialled directly, the paths meant for the open internet answer once in a
// while and fail the rest (45 of them tripped in five minutes, the lead went
// from one to the next on "answers now"), and the VK and Yandex CDN entries
// carry.
func scOpenInBursts(seed uint64, fail float64) (Scenario, []brain.PathInfo) {
	var paths []PathModel
	var in []brain.PathInfo
	add := func(id, rail, door string, fail float64, rtt int64) {
		ip := "10.8." + itoa(len(paths)/200) + "." + itoa(len(paths)%200+1)
		paths = append(paths, PathModel{ID: id, SNI: id + ".ex", IP: ip, Rail: rail, RTTMs: rtt, GoodputBps: 2_000_000, WireFailProb: fail})
		in = append(in, brain.PathInfo{ID: id, SNI: id + ".ex", IP: ip, Rail: rail, Door: door})
	}
	for i := 0; i < 280; i++ {
		add("rux"+itoa(i), "xhttp", "", fail, 90)
	}
	for i := 0; i < 20; i++ {
		add("kilru"+itoa(i), "kilvater", "", fail, 80)
	}
	for i := 0; i < 30; i++ {
		add("foreign"+itoa(i), "reality", "", fail, 140)
	}
	for i := 0; i < 3; i++ {
		add("ycdn"+itoa(i), "kilvater", brain.DoorYandexCDN, 0.03, 120)
	}
	add("bond0", "kilbond", "", 0.05, 150)
	add("bond1", "kilbond", "", 0.05, 150)
	return Scenario{Name: "open_in_bursts", Seed: seed, Paths: paths, Work: Workload{N: 600, DurationMs: 10 * minute}}, in
}

// doorLeads returns when a path not meant for the open internet first took
// the lead and kept it for a minute, in ms from the start; the whole run when
// none did.
func doorLeads(b *brain.Brain, whole int64) int64 {
	at := int64(-1)
	for _, e := range b.J.Entries() {
		if len(e.Act) < 5 || e.Act[:5] != "lead_" {
			continue
		}
		door := e.Act != "lead_trip" && len(e.Path) >= 4 && (e.Path[:4] == "ycdn" || e.Path[:4] == "bond")
		switch {
		case door && at < 0:
			at = e.AtMs
		case !door && at >= 0 && e.AtMs-at < minute:
			at = -1
		}
	}
	if at < 0 {
		return whole
	}
	return at
}

func TestOpenVerdictOpenPathsInBurstsReachADoor(t *testing.T) {
	for _, fail := range []float64{0.77, 0.9, 0.96} {
		var sum, worst int64
		const seeds = 10
		for seed := uint64(1); seed <= seeds; seed++ {
			sc, in := scOpenInBursts(seed, fail)
			b := brain.New(brain.DefaultConfig(), "cell", in, sc.Seed)
			Run(sc, &probingPolicy{BrainPolicy: BrainPolicy{B: b}, foreign: 3}, b.Gov)
			at := doorLeads(b, sc.Work.DurationMs)
			sum += at
			worst = max(worst, at)
		}
		t.Logf("open paths fail %.0f%%: a door leads after %d s on average, %d s at worst", fail*100, sum/seeds/1000, worst/1000)
		if worst > 90_000 {
			t.Errorf("open paths fail %.0f%%: a door leads only after %d s at worst; want within 90", fail*100, worst/1000)
		}
	}
}
