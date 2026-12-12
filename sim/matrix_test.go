package sim

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/tsyrenov1987/farvater-core/brain"
)

// The matrix drives the brain the way the switchboard does (pick, the connect
// race and its retries, the receipts, the direct probes of the network, the
// sweep) through every network a phone can be on: cellular or Wi-Fi, what the
// network says when asked directly, and each class of path working, refusing,
// hanging, silent after the connection, failing every other time or cut at
// 16 KB. The same matrix runs over the Swift engine (farvater-engine,
// ScenarioTests): a complaint from a network is added here as that network.

type mState int

const (
	mOK mState = iota
	mRefuse
	mHang
	mBlackhole
	mFlaky
	mThrottle
)

func (s mState) String() string {
	return [...]string{"ok", "refuse", "hang", "blackhole", "flaky", "throttle"}[s]
}

const (
	probeOpen = iota // allow-listed and foreign sites answer
	probeZone        // only allow-listed sites answer
	probeNone        // one foreign site answers: the probe says nothing
)

type mWorld struct {
	net                    string
	probe                  int
	open, ycdn, bond, cdnv mState
}

func (w mWorld) name() string {
	return fmt.Sprintf("%s probe=%s open=%s ycdn=%s bond=%s cdnv=%s", strings.SplitN(w.net, ":", 2)[0],
		[...]string{"open", "zone", "none"}[w.probe], w.open, w.ycdn, w.bond, w.cdnv)
}

func (w mWorld) cell() bool { return strings.HasPrefix(w.net, "cell") }

func (w mWorld) state(class string) mState {
	switch class {
	case "ycdn":
		return w.ycdn
	case "bond":
		return w.bond
	case "cdnv":
		return w.cdnv
	}
	return w.open
}

// serviceable: some path meant for this network works. On cellular every
// class is; off cellular the paid doors are not, and the Yandex entry only
// where the network is a zone by its own word or by the open paths' silence.
func (w mWorld) serviceable() bool {
	if w.cell() {
		return w.open == mOK || w.ycdn == mOK || w.bond == mOK || w.cdnv == mOK
	}
	return w.open == mOK || w.ycdn == mOK && (w.probe == probeZone || w.open == mRefuse || w.open == mHang || w.open == mBlackhole)
}

func mClass(id string) string {
	switch id[0] {
	case 'y':
		return "ycdn"
	case 'b':
		return "bond"
	case 'v':
		return "cdnv"
	}
	return "open"
}

var mRTT = map[string]int64{"open": 150, "ycdn": 250, "bond": 300, "cdnv": 200}

func mCatalogue() []brain.PathInfo {
	var in []brain.PathInfo
	add := func(id, rail, door string) {
		in = append(in, brain.PathInfo{ID: id, SNI: id + ".ex", IP: "10.9.0." + itoa(len(in)+1), Rail: rail, Door: door})
	}
	for i := 1; i <= 3; i++ {
		add("o"+itoa(i), "kilvater", "")
	}
	add("o4", "reality", "")
	add("y1", "kilvater", brain.DoorYandexCDN)
	add("y2", "kilvater", brain.DoorYandexCDN)
	add("b1", "kilbond", "")
	add("b2", "kilbond", "")
	add("v1", "kilvater", brain.DoorCDNvideo)
	return in
}

type mEvent struct {
	at  int64
	seq int
	fn  func(at int64)
}

type mResult struct {
	flows, served, late, lateServed          int
	lateGap, earlyDark, delay                int64
	leadN, leadOK, leadOpen, changes, delayN int
}

func (r mResult) share() float64 {
	if r.late == 0 {
		return 1
	}
	return float64(r.lateServed) / float64(r.late)
}
func (r mResult) lead() float64 {
	if r.leadN == 0 {
		return 1
	}
	return float64(r.leadOK) / float64(r.leadN)
}
func (r mResult) openLead() float64 {
	if r.leadN == 0 {
		return 1
	}
	return float64(r.leadOpen) / float64(r.leadN)
}
func (r mResult) meanDelay() float64 {
	if r.delayN == 0 {
		return 0
	}
	return float64(r.delay) / float64(r.delayN) / 1000
}

// The switchboard's own timings (switchboard.DefaultConfig, sweep.go).
const (
	mDialTimeout  = 8000
	mFirstByte    = 6000
	mRefuseMs     = 200
	mWhiteEveryMs = 60_000
	mWant         = 64 * 1024
)

type mSim struct {
	b       *brain.Brain
	rng     *rand.Rand
	world   mWorld
	now     int64
	ev      []mEvent
	seq     int
	flowN   int
	zprobed int64
	probed  int64
	lastOK  int64
	leader  string
	lastD   brain.Decision
}

func newMSim(seed uint64, net string) *mSim {
	s := &mSim{rng: rand.New(rand.NewPCG(seed, seed+1)), zprobed: -1 << 40, probed: -1 << 40}
	s.b = brain.New(brain.DefaultConfig(), net, mCatalogue(), seed)
	return s
}

func (s *mSim) at(t int64, fn func(at int64)) {
	s.seq++
	s.ev = append(s.ev, mEvent{t, s.seq, fn})
}

func (s *mSim) flush(upTo int64) {
	for {
		sort.Slice(s.ev, func(i, j int) bool {
			return s.ev[i].at < s.ev[j].at || s.ev[i].at == s.ev[j].at && s.ev[i].seq < s.ev[j].seq
		})
		if len(s.ev) == 0 || s.ev[0].at > upTo {
			return
		}
		e := s.ev[0]
		s.ev = s.ev[1:]
		e.fn(e.at)
	}
}

// move puts the phone on another network.
func (s *mSim) move(w mWorld) {
	if s.world.net != "" && s.world.net != w.net {
		s.b.SwitchContext(w.net, s.now)
		s.zprobed, s.probed = -1<<40, -1<<40
	}
	s.world = w
}

func (s *mSim) foreign() int { return [...]int{3, 0, 1}[s.world.probe] }

// alive reports how a dial of path goes now.
func (s *mSim) dial(path string) mState {
	st := s.world.state(mClass(path))
	if st == mFlaky {
		if s.rng.Float64() < 0.5 {
			return mRefuse
		}
		return mOK
	}
	return st
}

func (s *mSim) observe(r brain.Receipt, probe bool) {
	r.Ctx = s.b.Ctx()
	s.b.Observe(r)
	if !probe {
		s.b.NoteQuiet(r)
	}
	s.house(r.AtMs)
}

// house is what the switchboard does after every receipt: the sweep the brain
// asks for, the check of a network no path connects on, the zone probe.
func (s *mSim) house(now int64) {
	if paths := s.b.SweepDue(now); len(paths) > 0 {
		s.sweep(paths, now)
	}
	if now-s.probed >= mWhiteEveryMs && s.b.NetDown(now) {
		s.probed = now
		ctx, since, f := s.b.Ctx(), now, s.foreign()
		s.at(now+1000, func(at int64) {
			if s.b.Ctx() != ctx {
				return
			}
			if s.b.AnsweredSince(since) || f >= brain.VerdictOpenAnswers {
				s.b.NetworkUp(at)
			} else {
				s.b.EnterRestricted(at)
			}
		})
	}
	if s.b.ZoneProbeDue(now, s.zprobed) {
		s.zprobed = now
		ctx, f := s.b.Ctx(), s.foreign()
		s.at(now+500, func(at int64) {
			if s.b.Ctx() == ctx {
				s.b.NoteZoneProbe(true, f, at)
			}
		})
	}
}

func (s *mSim) sweep(paths []string, now int64) {
	const body = 262144
	for _, p := range paths {
		st, rtt := s.dial(p), mRTT[mClass(p)]
		base := brain.Receipt{Path: p, WireReadyMs: -1, FirstByteMs: -1, DownAtFail: -1, Dst: "probe", DstClass: brain.DstTLS443}
		var bytes, ms int64
		whole := false
		switch st {
		case mRefuse:
			ms, base.End = mRefuseMs, brain.EndWireReset
		case mHang:
			ms, base.End = mDialTimeout, brain.EndTimeout
		case mBlackhole:
			ms, base.End, base.WireReadyMs, base.DownAtFail, base.Up = rtt+mFirstByte, brain.EndTimeout, rtt, 0, 800
		case mThrottle:
			bytes, ms = 16*1024, brain.ProbeCapMs
			base.End, base.WireReadyMs, base.FirstByteMs, base.AnswerMs, base.Down, base.DownAtFail, base.Stalls, base.Up = brain.EndStallAbandon, rtt, rtt+rtt/2, rtt+rtt/2, bytes, bytes, 1, 800
		default:
			bytes, ms, whole = body, rtt+rtt/2+body*1000/2_000_000, true
			base.End, base.WireReadyMs, base.FirstByteMs, base.AnswerMs, base.Down, base.BusyDown, base.BusyMs, base.Up = brain.EndRemoteFin, rtt, rtt+rtt/2, rtt+rtt/2, body, body, body*1000/2_000_000, 800
		}
		base.DurMs, base.AtMs = ms, now+ms
		s.at(now+ms, func(at int64) {
			s.observe(base, true)
			s.b.Swept(p, bytes, ms, whole, at)
		})
	}
	var check func(at int64)
	check = func(at int64) {
		if s.b.SweepCheck(at) {
			s.at(at+100, check)
		}
	}
	s.at(now+100, check)
}

// flow carries one connection of the app the way switchboard.flow.serve does.
// It returns when the app got its first byte (0: it never did).
func (s *mSim) flow(t int64) (servedAt int64) {
	dst := "site" + itoa(s.flowN%40)
	s.flowN++
	s.house(t)
	d := s.b.Pick(t, dst, brain.DstTLS443)
	s.lastD = d
	if d.Primary == "" {
		return 0
	}
	order := []string{d.Primary}
	for _, p := range []string{d.Secondary, d.Tertiary} {
		if p != "" && !slices.Contains(order, p) {
			order = append(order, p)
		}
	}
	rec := func(path string, now int64) brain.Receipt {
		return brain.Receipt{Path: path, AtMs: now, WireReadyMs: -1, FirstByteMs: -1, DownAtFail: -1, Dst: dst, DstClass: brain.DstTLS443, DurMs: now - t}
	}
	fail := func(path string, st mState, launched int64) int64 {
		at, end := launched+mRefuseMs, brain.EndWireReset
		if st == mHang {
			at, end = launched+mDialTimeout, brain.EndTimeout
		}
		r := rec(path, at)
		r.End = end
		s.at(at, func(int64) { s.observe(r, false) })
		return at
	}
	// The connect race: the next dial goes out a stagger after the last one,
	// or at once when a dial fails; the first one ready wins, and the dials
	// still hanging then are dropped without a receipt.
	type dialed struct {
		path     string
		st       mState
		at, done int64 // launched; ready or failed
	}
	var ds []dialed
	launch := func(path string, at int64) {
		st := s.dial(path)
		x := dialed{path: path, st: st, at: at}
		switch st {
		case mRefuse:
			x.done = at + mRefuseMs
		case mHang:
			x.done = at + mDialTimeout
		default:
			x.done = at + mRTT[mClass(path)]
		}
		ds = append(ds, x)
	}
	launch(order[0], t)
	asked := false
	timer := t + d.StaggerMs
	win := -1
	seen := map[int]bool{}
	for win < 0 {
		// The next thing to happen: a dial's result or the stagger timer.
		next, ni := int64(1<<62), -1
		for i, x := range ds {
			if !seen[i] && x.done < next {
				next, ni = x.done, i
			}
		}
		more := func(now int64) bool {
			if len(ds) < len(order) {
				return true
			}
			if asked {
				return false
			}
			asked = true
			s.flush(now)
			if p := s.b.LateWhite(now, order); p != "" {
				order = append(order, p)
				return true
			}
			return false
		}
		if (len(ds) < len(order) || !asked) && timer <= next {
			if more(timer) {
				launch(order[len(ds)], timer)
			}
			timer += d.StaggerMs
			continue
		}
		if ni < 0 {
			break
		}
		seen[ni] = true
		x := ds[ni]
		if x.st != mRefuse && x.st != mHang {
			win = ni
			break
		}
		fail(x.path, x.st, x.at)
		finished := len(seen) == len(ds)
		if len(ds) < len(order) || finished && more(x.done) {
			launch(order[len(ds)], x.done)
			timer = x.done + d.StaggerMs
		}
		if len(seen) == len(ds) && len(ds) == len(order) && asked {
			break
		}
	}
	if win < 0 {
		return 0
	}
	w := ds[win]
	if win == 0 || !seen[0] {
		first, lost, at := ds[0].path, win != 0, w.done
		s.at(at, func(at int64) {
			s.b.NoteRace(first, lost, t, at)
			if lost {
				s.house(at)
			}
		})
	}
	fbDeadline := d.FirstByteDeadlineMs
	if fbDeadline <= 0 {
		fbDeadline = mFirstByte
	}
	tried := map[string]bool{w.path: true}
	path, st, dialAt, ready := w.path, w.st, w.at, w.done
	for {
		rtt := mRTT[mClass(path)]
		switch st {
		case mBlackhole:
			at := ready + fbDeadline
			r := rec(path, at)
			r.WireReadyMs, r.End, r.DownAtFail, r.Up = ready-t, brain.EndTimeout, 0, 800
			s.at(at, func(int64) { s.observe(r, false) })
			next := ""
			for _, id := range order {
				if !tried[id] {
					next = id
					break
				}
			}
			if next == "" {
				return 0
			}
			tried[next] = true
			nst := s.dial(next)
			if nst == mRefuse || nst == mHang {
				fail(next, nst, at)
				return 0
			}
			path, st, dialAt, ready = next, nst, at, at+mRTT[mClass(next)]
			continue
		case mThrottle:
			fb := ready + rtt/2
			at := fb + 4000
			r := rec(path, at)
			r.WireReadyMs, r.FirstByteMs, r.AnswerMs = ready-t, fb-t, fb-dialAt
			r.Down, r.DownAtFail, r.Stalls, r.MaxGapMs, r.End, r.Up = 16*1024, 16*1024, 1, 4000, brain.EndStallAbandon, 800
			p := path
			s.at(fb, func(at int64) { s.b.NoteAnswered(p, t, at) })
			s.at(at, func(int64) { s.observe(r, false) })
			return 0
		}
		fb := ready + rtt/2
		busy := int64(mWant * 1000 / 2_000_000)
		at := fb + busy
		r := rec(path, at)
		r.WireReadyMs, r.FirstByteMs, r.AnswerMs = ready-t, fb-t, fb-dialAt
		r.Down, r.BusyDown, r.BusyMs, r.MaxGapMs, r.End, r.Up = mWant, mWant, busy, rtt, brain.EndRemoteFin, 800
		p := path
		s.at(fb, func(at int64) { s.b.NoteAnswered(p, t, at) })
		s.at(at, func(int64) { s.observe(r, false) })
		return fb
	}
}

// run drives a flow every two seconds for ms; the first early ms are the
// network being learnt.
func (s *mSim) run(ms, early int64, r *mResult) {
	start := s.now
	dark := start
	s.lastOK = 0
	for ; s.now < start+ms; s.now += 2000 {
		s.flush(s.now)
		t := s.now
		late := t-start >= early
		servedAt := s.flow(t)
		r.flows++
		if late {
			r.late++
		}
		if servedAt > 0 {
			r.served++
			if s.lastOK == 0 {
				r.earlyDark = t - start
			}
			if late {
				r.lateServed++
				r.lateGap = max(r.lateGap, t-max(dark, start+early))
				r.delay += servedAt - t
				r.delayN++
			}
			s.lastOK, dark = t, t
		}
		if l := s.b.Leader(); l != "" && late {
			r.leadN++
			if st := s.world.state(mClass(l)); st == mOK || st == mFlaky {
				r.leadOK++
			}
			if mClass(l) == "open" {
				r.leadOpen++
			}
		}
		if l := s.b.Leader(); l != s.leader {
			if late {
				r.changes++
			}
			s.leader = l
		}
	}
	if s.lastOK == 0 {
		r.earlyDark = ms
	}
	r.lateGap = max(r.lateGap, start+ms-max(dark, start+early))
	s.flush(s.now)
}

// mOpenLead is the share of the time after the early window an open path
// must lead on a network that is the open internet. mOpenLeadBack is the same
// on a network that was a zone a moment ago: two rules of the brain keep a
// door in the lead there by design, and neither stops the service — the
// paid door's hold against flapping (brain.StepBackHoldMs, ten minutes from
// the open leader's last loss) and the proof asked of a path once cut at
// 16 KB (three whole bodies). Before the fixes of 12.12.2026 the share
// there was 0.45–0.59 and less.
const (
	mOpenLead     = 0.9
	mOpenLeadBack = 0.7
)

func mFaults(w mWorld, r mResult) []string {
	if !w.serviceable() {
		return nil
	}
	var f []string
	if w.open == mOK && w.probe != probeZone && r.openLead() < mOpenLead {
		f = append(f, "zone-door-leads")
	}
	if r.share() < 0.9 {
		f = append(f, "served")
	}
	if r.lateGap > 45_000 {
		f = append(f, "gap")
	}
	// Paths that stall are told apart only by waiting each stall out.
	lim := int64(90_000)
	if w.open == mThrottle {
		lim = 150_000
	}
	if r.earlyDark > lim {
		f = append(f, "slow-start")
	}
	if r.lead() < 0.8 {
		f = append(f, "lead")
	}
	if r.meanDelay() > 1.2 {
		f = append(f, "delay")
	}
	return f
}

func mReport(t *testing.T, name string, lines []string) {
	dir := os.Getenv("SCENARIO_REPORT")
	if dir == "" {
		dir = t.TempDir()
	}
	_ = os.WriteFile(filepath.Join(dir, name), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

func TestEveryNetworkOfTheMatrix(t *testing.T) {
	if testing.Short() {
		t.Skip("the matrix takes minutes")
	}
	alive := []mState{mOK, mRefuse, mHang, mBlackhole, mFlaky, mThrottle}
	door := []mState{mOK, mHang}
	var lines, bad []string
	for _, net := range []string{"cell", "wifi:home"} {
		for probe := probeOpen; probe <= probeNone; probe++ {
			for _, o := range alive {
				for _, y := range []mState{mOK, mRefuse, mHang, mBlackhole} {
					for _, bo := range door {
						for _, v := range door {
							w := mWorld{net, probe, o, y, bo, v}
							for _, history := range []string{"cold", "after-open"} {
								for _, seed := range []uint64{7, 42} {
									s := newMSim(seed, net)
									if history == "after-open" {
										s.move(mWorld{net: net})
										var warm mResult
										s.run(600_000, 0, &warm)
									}
									s.move(w)
									var r mResult
									s.run(1_500_000, 180_000, &r)
									f := mFaults(w, r)
									l := fmt.Sprintf("%s/%d\t%s\tshare=%.2f\tlateGap=%d\tearlyDark=%d\tlead=%.2f\topenLead=%.2f\tdelay=%.2f\tchanges=%d",
										history, seed, w.name(), r.share(), r.lateGap/1000, r.earlyDark/1000, r.lead(), r.openLead(), r.meanDelay(), r.changes)
									if len(f) > 0 {
										l += "\tFAULT " + strings.Join(f, ",")
										bad = append(bad, l)
									}
									lines = append(lines, l)
								}
							}
						}
					}
				}
			}
		}
	}
	mReport(t, "go-scenarios-matrix.tsv", lines)
	if len(bad) > 0 {
		t.Errorf("%d of %d scenarios fail:\n%s", len(bad), len(lines), strings.Join(bad[:min(len(bad), 40)], "\n"))
	}
}

// The network turns: the open internet becomes something else under the
// phone, with no change of network, and later turns back.
func TestTheNetworkTurnsIntoAZoneAndBack(t *testing.T) {
	if testing.Short() {
		t.Skip("the matrix takes minutes")
	}
	var lines, bad []string
	for _, net := range []string{"cell", "wifi:home"} {
		for probe := probeOpen; probe <= probeNone; probe++ {
			for _, o := range []mState{mRefuse, mHang, mBlackhole, mFlaky, mThrottle} {
				for _, doors := range [][3]mState{{mOK, mOK, mOK}, {mOK, mHang, mHang}, {mHang, mOK, mHang}, {mHang, mHang, mOK}, {mBlackhole, mOK, mOK}} {
					for _, seed := range []uint64{7, 42} {
						open := mWorld{net: net}
						turned := mWorld{net, probe, o, doors[0], doors[1], doors[2]}
						s := newMSim(seed, net)
						for i, w := range []mWorld{open, turned, open} {
							s.move(w)
							var r mResult
							s.run(1_200_000, 180_000, &r)
							f := mFaults(w, r)
							if i == 2 && r.openLead() >= mOpenLeadBack {
								f = slices.DeleteFunc(f, func(x string) bool { return x == "zone-door-leads" })
							}
							l := fmt.Sprintf("leg%d/%d\t%s\tshare=%.2f\tlateGap=%d\tearlyDark=%d\tlead=%.2f\topenLead=%.2f\tdelay=%.2f\tchanges=%d",
								i, seed, turned.name(), r.share(), r.lateGap/1000, r.earlyDark/1000, r.lead(), r.openLead(), r.meanDelay(), r.changes)
							if len(f) > 0 {
								l += "\tFAULT " + strings.Join(f, ",")
								bad = append(bad, l)
							}
							lines = append(lines, l)
						}
					}
				}
			}
		}
	}
	mReport(t, "go-scenarios-turns.tsv", lines)
	if len(bad) > 0 {
		t.Errorf("%d of %d legs fail:\n%s", len(bad), len(lines), strings.Join(bad[:min(len(bad), 40)], "\n"))
	}
}

// The phone moves: home Wi-Fi, a cellular network of one kind, another Wi-Fi,
// and back, each with its own state of the paths.
func TestThePhoneMovesBetweenNetworks(t *testing.T) {
	if testing.Short() {
		t.Skip("the matrix takes minutes")
	}
	cells := []mWorld{
		{"cell", probeZone, mRefuse, mOK, mOK, mOK},
		{"cell", probeZone, mHang, mOK, mHang, mHang},
		{"cell", probeOpen, mRefuse, mOK, mHang, mHang},
		{"cell", probeOpen, mBlackhole, mHang, mOK, mHang},
		{"cell", probeNone, mHang, mHang, mHang, mOK},
		{"cell", probeOpen, mOK, mOK, mOK, mOK},
		{"cell", probeNone, mFlaky, mOK, mOK, mOK},
	}
	wifis := []mWorld{
		{"wifi:home", probeOpen, mOK, mOK, mOK, mOK},
		{"wifi:cafe", probeZone, mRefuse, mOK, mHang, mHang},
		{"wifi:work", probeOpen, mFlaky, mOK, mOK, mOK},
	}
	var lines, bad []string
	for ci, c := range cells {
		for wi, w := range wifis {
			for _, seed := range []uint64{7, 42} {
				s := newMSim(seed, wifis[0].net)
				for i, leg := range []mWorld{wifis[0], c, w, c, wifis[0], c} {
					s.move(leg)
					var r mResult
					s.run(600_000, 180_000, &r)
					f := mFaults(leg, r)
					l := fmt.Sprintf("c%d-w%d/%d leg%d\t%s\tshare=%.2f\tlateGap=%d\tearlyDark=%d\tlead=%.2f\topenLead=%.2f\tdelay=%.2f\tchanges=%d",
						ci, wi, seed, i, leg.name(), r.share(), r.lateGap/1000, r.earlyDark/1000, r.lead(), r.openLead(), r.meanDelay(), r.changes)
					if len(f) > 0 {
						l += "\tFAULT " + strings.Join(f, ",")
						bad = append(bad, l)
					}
					lines = append(lines, l)
				}
			}
		}
	}
	mReport(t, "go-scenarios-moves.tsv", lines)
	if len(bad) > 0 {
		t.Errorf("%d of %d legs fail:\n%s", len(bad), len(lines), strings.Join(bad[:min(len(bad), 40)], "\n"))
	}
}
