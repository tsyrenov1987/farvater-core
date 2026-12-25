package brain

import (
	"fmt"
	"sort"
)

// A sweep measures paths side by side: each gets the same volume probe at
// the same time, and the leader goes at once to a path that delivers it
// FasterFactor times and SweepGapMs sooner than the leader does. Receipts of
// the app's own flows find such a path too, but one flow at a time, and each
// flow sent to a bad path to learn that is a page or a video the user waits
// for. A sweep spends probes instead, only while the leader is in doubt:
//
//   - acute: the leader's breaker tripped, it stalled out, it lost two
//     connect races in a row or left two requests unanswered
//     (NoteUnanswered; any path may be the one that still delivers, so the
//     sweep takes the available paths);
//   - chronic: the leader is measured slow, answers late or holds flows back
//     (NoteSlow); the sweep takes the paths with no goodput or answer time of
//     their own yet.
//
// The probes go through the Governor like any dial: no SNI or address sees a
// handshake burst (§1), whatever the number of paths.
type sweepRun struct {
	at      int64
	why     string
	start   map[string]int64 // path → when its probe began
	done    map[string]int64 // path → ms its probe took to deliver the whole body
	failed  map[string]bool
	left    int
	decided bool
	got     map[string]int64 // path → body bytes its probe has in so far
	even    bool             // called off: the network is slow, not the leader
	evens   int              // sweeps called off in a row on this network, this one counted
	evenAt  int64            // when the sweep called off began; a zone check carries the last one's on
	zone    bool             // a zone check: its probes are evidence only, the lead does not move on them
}

// SweepEvenMs and SweepEvenWaitMs: a sweep SweepEvenMs old with no probe in
// whole, the leader's delivering and no other path's FasterFactor times and
// EvidenceBytes ahead of it, is called off: the network is slow, not the
// leader. On a weak cellular link the probes split one narrow channel
// with the app's flows: run to ProbeCapMs they take most of it, no probe
// comes in, the next sweep starts as the last ends, and probes left hanging
// trip healthy paths. The probes of a sweep called off are closed and are no
// evidence; the next sweep for a slow or unanswering leader waits
// SweepEvenWaitMs, twice that after each one called off in a row (up to four
// times), until the network changes or a sweep ends otherwise. An acute doubt
// (a trip, a stall-out, lost races) sweeps at once as before.
const (
	SweepEvenMs     = 3000
	SweepEvenWaitMs = 60_000
)

// SweepProgress takes the body bytes path's probe has in so far.
func (b *Brain) SweepProgress(path string, bytes int64) {
	if w := b.sw; w != nil && !w.decided {
		if _, ok := w.start[path]; ok {
			w.got[path] = bytes
		}
	}
}

// SweepEven reports whether the last sweep was called off: its probes still
// out are to be closed, and none of them is evidence.
func (b *Brain) SweepEven() bool { return b.sw != nil && b.sw.even }

// evenWait reports whether a sweep called off on this network holds the next
// one back still.
func (b *Brain) evenWait(now int64) bool {
	w := b.sw
	return w != nil && w.evenAt != 0 && w.evenAt >= b.switchedAt && now-w.evenAt < SweepEvenWaitMs<<min(w.evens-1, 2)
}

// callEven calls the sweep off if the network, not the leader, is slow.
func (b *Brain) callEven(now int64) {
	w := b.sw
	lead := b.leader
	if now-w.at < SweepEvenMs || len(w.done) > 0 || lead == "" || w.failed[lead] {
		return
	}
	mine := w.got[lead]
	if s := b.st[lead]; mine <= 0 && (now-w.at < 2*SweepEvenMs || s == nil || s.AnsweredAt < w.at) {
		// Nothing of the probe on the leader. It runs on, unless the leader
		// has answered the app's flows since the sweep began: then, twice
		// the wait gone, its probe is only starved on a thin channel.
		return
	}
	for p, n := range w.got {
		if p != lead && n > max(int64(b.cfg.FasterFactor*float64(mine)), EvidenceBytes) {
			return
		}
	}
	w.decided, w.even, w.evenAt = true, true, w.at
	w.evens++
	b.J.Add(now, "sweep_even", fmt.Sprintf("no probe in after %d ms, %d bytes on the leader and no path %.0f times ahead: the network is slow, not the leader", now-w.at, mine, b.cfg.FasterFactor), lead)
}

// SweepGapMs is the least a sweep's winner must deliver its probe sooner
// than the leader to take the lead: a second or so is noise between two
// healthy paths, not a reason to move.
const SweepGapMs = 1000

// ProbeCapMs: a probe still running this long is abandoned. A path that
// carried EvidenceBytes by then is measured at that goodput.
const ProbeCapMs = 20_000

// HeldMs and HeldBps: a flow that has spent HeldMs inside the site's records,
// bytes the server had sent already coming in at under HeldBps, is held back
// by its path. A healthy path hands over a 16 KB record in a round trip or
// two even in slow start; pauses between records (the site thinking, a
// keep-alive connection idle) do not count.
const (
	HeldMs  = 2000
	HeldBps = 32 * KB
)

// NoteSlow takes a flow on path found held back while it runs (HeldMs,
// HeldBps). A flow under BigBytes measures no goodput, so a leader shaped
// while it carries only such flows (a feed of short videos) is otherwise never
// found slow. Two of them make the leader suspect: a sweep measures it.
func (b *Brain) NoteSlow(path string, heldDown, heldMs, startMs, now int64) {
	if path != b.leader || startMs < b.leaderSince || startMs < b.switchedAt {
		return
	}
	b.slowAt = append(b.slowAt, now)
	if len(b.slowAt) > 8 {
		b.slowAt = b.slowAt[len(b.slowAt)-8:]
	}
	if n := b.heldSince(b.sweptAt); n >= 1 && n <= 2 { // the two that make it suspect, not a flood
		b.J.Add(now, "held", fmt.Sprintf("%d KB in %d ms inside the site's records, flow %d of 2", heldDown>>10, heldMs, n), path)
	}
}

// heldSince counts the flows on the leader held back since it took the lead
// and after since.
func (b *Brain) heldSince(since int64) int {
	n := 0
	for _, at := range b.slowAt {
		if at >= b.leaderSince && at > since {
			n++
		}
	}
	return n
}

// LeaderHeldMs: a flow on the leader held back this recently says the network
// is slow on the leader as well.
const LeaderHeldMs = 30_000

// LeaderHeld reports whether a flow on the leader was held back (NoteSlow)
// within LeaderHeldMs. A flow held back on a path that lost a sweep is then no
// slower than it would be on the leader, and closing it only starts its
// download over at the same speed (audit T-05, lab 22.11: a network slow on
// every path cut one download in twenty mid-way).
func (b *Brain) LeaderHeld(now int64) bool {
	return b.leader != "" && b.heldSince(now-LeaderHeldMs) > 0
}

// AskBytes and AskMs: a flow that answered every request within AskMs, then
// sent AskBytes or more and has heard nothing back for AskMs while the app
// waits, is left unanswered by its path. Fewer bytes are an HTTP/2
// connection's control frames (PING, WINDOW_UPDATE: 31-45 bytes on the wire,
// two at the end of a download) or a close_notify, which expect no answer.
const (
	AskBytes = 128
	AskMs    = 2000
)

// NoteUnanswered takes a flow on path left unanswered (AskBytes, AskMs). A
// connection the app keeps open and the TSPU freezes under it shows nothing
// else: no record is cut, the request is small, and the app waits for its own
// timeout, 25 s and more, before it dials again. Two of them put the leader
// in doubt: a sweep probes it beside the other paths, and the flows waiting
// on a leader that does not deliver its probe are closed (ProbeLost). A
// messenger's long poll on a healthy leader costs a sweep, no more.
func (b *Brain) NoteUnanswered(path string, startMs, now int64) {
	if path != b.leader || startMs < b.leaderSince || startMs < b.switchedAt {
		return
	}
	b.unheardAt = append(b.unheardAt, now)
	if len(b.unheardAt) > 8 {
		b.unheardAt = b.unheardAt[len(b.unheardAt)-8:]
	}
	if n := b.unheardSince(b.sweptAt); n >= 1 && n <= 2 {
		b.J.Add(now, "unanswered", fmt.Sprintf("a request unanswered for %d ms, flow %d of 2", AskMs, n), path)
	}
}

// QuietFails flows failed and none delivered for QuietMs put the leader in
// doubt (NoteQuiet); each doubt in a row with nothing delivered between
// doubles the wait, up to QuietMs<<QuietMaxRuns.
const (
	QuietFails   = 6
	QuietMs      = 120_000
	QuietMaxRuns = 4
)

// NoteQuiet takes every receipt of the app's flows, the ones Observe then
// leaves out of the evidence as well; the sweeps' own probes do not come here,
// or a dead network's failed probes would call the next sweep. A connection
// dead under a phone that slept fails every flow, each dropped as slept: none
// counts against the path, and the leader keeps the lead while nothing gets
// through, for an hour and more in the field until the network changed.
// QuietFails flows failed and none delivered for QuietMs put the leader in
// doubt: a sweep probes it beside the other paths, and a path that delivers
// its probe takes the lead from one that does not. A leader that delivers its
// probe keeps it, and the next doubt waits twice as long. Flows the system or
// a network change cut say nothing of the paths.
func (b *Brain) NoteQuiet(r Receipt) {
	if _, ok := b.st[r.Path]; !ok {
		return
	}
	now := r.AtMs
	if r.Path == b.leader && r.FirstByte() {
		b.refusedDst, b.refusedRuns = nil, 0
	}
	if r.Delivered() {
		b.quietFrom, b.quietFails, b.quietRuns = 0, 0, 0
		return
	}
	if r.DstRefused {
		b.noteRefused(r)
		return
	}
	if r.Sig() == SigNone || b.blockedAt != 0 && now >= b.blockedAt-BlockSlackMs || now-r.DurMs < b.switchedAt {
		return
	}
	if b.quietFails == 0 {
		b.quietFrom = now
	}
	b.quietFails++
	wait := int64(QuietMs) << min(b.quietRuns, QuietMaxRuns)
	if b.quietFails < QuietFails || now-b.quietFrom < wait {
		return
	}
	b.doubtAt = now
	b.quietRuns++
	b.J.Add(now, "lead_quiet", fmt.Sprintf("%d flows failed, none delivered for %d s", b.quietFails, (now-b.quietFrom)/1000), b.leader)
	b.quietFrom, b.quietFails = 0, 0
}

// RefusedDsts: how many different sites the leader's node says it cannot reach,
// with not one answer from the leader between, before the leader is in doubt.
// Each doubt in a row doubles it, up to RefusedDsts<<RefusedMaxRuns.
const (
	RefusedDsts    = 4
	RefusedMaxRuns = 3
)

// noteRefused takes a flow whose node said it could not reach the site. One
// such answer is the site's fault and never the path's (drop_dst). But a node
// that has lost its own way out (its DNS, its exit) says so of every site, and
// with each answer dropped it would lead for ever. RefusedDsts sites in a row
// put the leader in doubt (two or three do too, with QuietFails
// answers over QuietMs: an app may ask no more), no more: a sweep asks every path for the same
// probe, and only a path that delivers it takes the lead (AG-007).
func (b *Brain) noteRefused(r Receipt) {
	if r.Path != b.leader || r.Dst == "" || r.AtMs-r.DurMs < max(b.leaderSince, b.switchedAt) {
		return
	}
	if b.refusedDst == nil || b.refusedFrom < b.switchedAt {
		b.refusedDst, b.refusedFrom, b.refusedN = map[string]bool{}, r.AtMs, 0
	}
	b.refusedDst[r.Dst] = true
	b.refusedN++
	n, runs := len(b.refusedDst), min(b.refusedRuns, RefusedMaxRuns)
	few := n > 1 && b.refusedN >= QuietFails && r.AtMs-b.refusedFrom >= QuietMs<<runs
	if n < RefusedDsts<<runs && !few {
		return
	}
	b.doubtAt = r.AtMs
	b.refusedDst = nil
	b.refusedRuns++
	b.J.Add(r.AtMs, "lead_refused", fmt.Sprintf("the node could not reach %d sites in a row, and none answered", n), b.leader)
}

// unheardSince counts the flows on the leader left unanswered since it took
// the lead and after since.
func (b *Brain) unheardSince(since int64) int {
	n := 0
	for _, at := range b.unheardAt {
		if at >= b.leaderSince && at > since {
			n++
		}
	}
	return n
}

// ProbeLost returns when path last lost a sweep without delivering its probe
// while another path delivered, if it has not led since; 0 if not.
func (b *Brain) ProbeLost(path string) int64 { return b.probeLost[path] }

// NoteRace takes a connect race a flow's first dial was in: lost when another
// path's dial came up first while it still hung. A leader whose dials hang
// while the runner-up's connect (an allow list, a block of new handshakes)
// has every flow rescued by the connect-stage retry, so none files a receipt
// against it, and it keeps the lead at the cost of the stagger on every flow.
// Two races lost in a row put it in doubt, which answers on connections
// already open do not end: a race it wins does.
func (b *Brain) NoteRace(path string, lost bool, startMs, now int64) {
	if path != b.leader || startMs < b.leaderSince || startMs < b.switchedAt {
		return
	}
	if !lost {
		b.raceLost, b.raceDoubt = 0, 0
		return
	}
	if b.raceLost++; b.raceLost == 2 {
		b.raceDoubt = now
		b.J.Add(now, "lead_race", "lost 2 connect races in a row: its dials hang while another path's come up", path)
	}
}

// suspect reports whether two flows on the leader were held back since it
// took the lead and since the last sweep, and its own fresh goodput (a big
// flow's, a probe's) does not say otherwise.
func (b *Brain) suspect(now int64) bool {
	if b.leader == "" {
		return false
	}
	if bps, _, fresh := b.st[b.leader].Goodput(now, b.cfg.GoodputFreshMs); fresh && bps >= b.cfg.SlowBps {
		return false
	}
	return b.heldSince(max(b.sweptAt, now-b.cfg.GoodputFreshMs-1)) >= 2
}

// SweepDue returns the paths to probe now, the leader first, and marks the
// sweep begun; nil when no sweep is due. The caller reports each probe with
// Swept and calls SweepCheck while they run.
func (b *Brain) SweepDue(now int64) []string {
	if b.cfg.SweepMs <= 0 || b.sw != nil && b.sw.left > 0 || b.sweptAt != 0 && now-b.sweptAt < b.cfg.SweepMs {
		return nil
	}
	avail := b.available(now)
	_, slow := b.slowLeader(now)
	_, lag := b.laggyLeader(now)
	held := !slow && b.suspect(now)
	// A doubt the leader has answered since (the next leader delivers) is over.
	acute := b.doubtAt > b.sweptAt && (b.leader == "" || !b.leaderAnswers(now)) || b.raceDoubt > b.sweptAt
	unheard := b.unheardSince(max(b.sweptAt, now-LeadFreshMs)) >= 2
	if !acute && !unheard {
		if out := b.zoneCheck(avail, now); out != nil {
			return out
		}
	}
	if !acute && !b.cfg.SweepAlways && b.evenWait(now) {
		return nil
	}
	var cands []string
	why := ""
	switch {
	case acute || unheard || b.cfg.SweepAlways:
		switch {
		case acute:
			why = "the leader is in doubt"
		case unheard:
			why = "the leader leaves requests unanswered"
		default:
			why = "every sweep interval"
		}
		for _, p := range avail {
			if p != b.leader {
				cands = append(cands, p)
			}
		}
	case slow || held || lag && b.settled(b.st[b.leader], now):
		// A leader that only answers late has failed nothing: like lead_lag,
		// its sweep waits out MinLeadMs. On a far cellular link (Tele2 in
		// Buryatia, 09.12) every path answers in 0.3–0.6 s; a lag sweep each
		// minute handed the lead to a path whose one probe came in quick, it
		// tripped within a minute and the lead came back: 10–22 changes an
		// hour, each one breaking the app's flows.
		why = "the leader is slow"
		switch {
		case held:
			why = "the leader holds flows back"
		case !slow:
			why = "the leader answers late"
		}
		measured := 0
		for _, p := range avail {
			if p == b.leader {
				continue
			}
			bps, _, fresh := b.st[p].Goodput(now, b.cfg.GoodputFreshMs)
			_, n := b.st[p].Answer(now, b.cfg.GoodputFreshMs)
			// A leader that holds flows back has no goodput of its own to
			// weigh against a path measured fast: that path is the one to
			// probe beside it, or the sweep finds only the slow ones and
			// calls the network slow (audit T-05).
			if held && fresh && bps >= b.cfg.SlowBps {
				cands = append(cands, p)
				continue
			}
			if (!(slow || held) || fresh) && (!lag || n >= lagSamples) {
				measured++
				continue
			}
			cands = append(cands, p)
		}
		// Twice SweepMax paths measured and none better: the network is slow,
		// not the leader's path. Further sweeps would cost without finding.
		if b.cfg.SweepMax > 0 && measured >= 2*b.cfg.SweepMax {
			return nil
		}
	default:
		return nil
	}
	if len(cands) == 0 {
		return nil
	}
	// Paths measured least lately first, then by a draw biased toward a path
	// unlike the leader, as speed probes go.
	lead := b.info(b.leader)
	draw := map[string]float64{}
	for _, p := range cands {
		draw[p] = 0.85*b.st[p].Sample(b.rng) + 0.15*float64(diversity(b.info(p), lead))/3
	}
	sort.SliceStable(cands, func(i, j int) bool {
		si, sj := b.st[cands[i]].LastEvidenceMs, b.st[cands[j]].LastEvidenceMs
		if (si == 0) != (sj == 0) {
			return si == 0
		}
		return draw[cands[i]] > draw[cands[j]]
	})
	if n := b.cfg.SweepMax; n > 0 && len(cands) > n {
		cands = cands[:n]
	}
	out := cands
	if b.leader != "" && contains(avail, b.leader) {
		out = append([]string{b.leader}, cands...)
	}
	evens := 0
	if w := b.sw; w != nil && w.evenAt != 0 && w.evenAt >= b.switchedAt {
		evens = w.evens
	}
	b.sweptAt = now
	b.sw = &sweepRun{at: now, why: why, start: map[string]int64{}, done: map[string]int64{}, failed: map[string]bool{}, left: len(out), got: map[string]int64{}, evens: evens}
	for _, p := range out {
		b.sw.start[p] = now
	}
	b.J.Add(now, "sweep", fmt.Sprintf("%s: probing %d paths", why, len(out)), b.leader)
	return out
}

// ZoneCheckMs is how often, while a zone stands on the open paths' old
// failures (zoneStands), two of them are probed.
const ZoneCheckMs = 120_000

// ZoneCheckQuickMs is the wait instead after a check whose probes all came in
// whole (Swept): the open internet may be back, and the next answers settle it.
const ZoneCheckQuickMs = 30_000

// zoneCheck returns up to two paths meant for the open internet to probe
// while the zone stands on their old failures and a path not meant for it
// leads, and marks the sweep begun; nil when no check is due. With such a
// leader the open paths carry a flow only at their floor, once in FloorMs
// each: a network that turned back into the open internet kept the Yandex
// entry or the paid door in the lead for ten minutes and more (scenario
// matrix, 12.12.2026). The probes are the app's flows to the brain: two
// quick answers are the open internet's proof and end the zone, two failures
// renew it. The lead does not move on them.
func (b *Brain) zoneCheck(avail []string, now int64) []string {
	if now-b.zoneCheckAt < ZoneCheckMs || b.leader == "" || openPath(b.info(b.leader)) || b.Restricted() || b.Verdict(now) == VerdictZone {
		return nil
	}
	// Also while a path that rides behind leads with no zone in sight: no
	// flow goes to the open paths then, and stepBack waits for one of them
	// to answer.
	if b.zoneSeen == 0 && !b.backSeat(b.info(b.leader), now) {
		return nil
	}
	var cands []string
	for _, p := range avail {
		if openPath(b.info(p)) {
			cands = append(cands, p)
		}
	}
	// First the paths that answered since the zone was seen and did not fail
	// after: their next answers complete the proof (a path once cut at 16 KB
	// counts only after bigOK whole bodies). Then the ones tried longest ago.
	back := func(p string) bool {
		s := b.st[p]
		return s.cleanAt >= b.zoneSeen && s.cleanAt > s.blockAt
	}
	sort.SliceStable(cands, func(i, j int) bool {
		bi, bj := back(cands[i]), back(cands[j])
		if bi != bj {
			return bi
		}
		if bi {
			return b.st[cands[i]].cleanAt > b.st[cands[j]].cleanAt
		}
		return b.st[cands[i]].LastEvidenceMs < b.st[cands[j]].LastEvidenceMs
	})
	var out []string
	for _, p := range cands {
		if ip := b.info(p).IP; len(out) == 0 || ip == "" || ip != b.info(out[0]).IP {
			out = append(out, p)
		}
		if len(out) == 2 {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	b.zoneCheckAt = now
	// The wait a sweep called off left behind outlives the check: the check
	// is no sweep of the leader, and it runs through that wait.
	evens, evenAt := 0, int64(0)
	if w := b.sw; w != nil && w.evenAt != 0 && w.evenAt >= b.switchedAt {
		evens, evenAt = w.evens, w.evenAt
	}
	b.sw = &sweepRun{at: now, why: "the zone stands on old failures", zone: true, start: map[string]int64{}, done: map[string]int64{}, failed: map[string]bool{}, left: len(out), got: map[string]int64{}, evens: evens, evenAt: evenAt}
	for _, p := range out {
		b.sw.start[p] = now
	}
	b.J.Add(now, "sweep", fmt.Sprintf("%s: probing %d open paths", b.sw.why, len(out)), b.leader)
	return out
}

// Swept takes a probe's end: bytes carried in ms, whole if the body came in
// full. A whole body, or EvidenceBytes in a probe run to ProbeCapMs, measures
// the path's goodput.
func (b *Brain) Swept(path string, bytes, ms int64, whole bool, now int64) {
	if b.sw == nil {
		return
	}
	if _, ok := b.sw.start[path]; !ok {
		return
	}
	// A probe begun on a network the device has left says nothing about this one.
	if s := b.st[path]; b.sw.at >= b.switchedAt && ms > 0 && (whole || bytes >= EvidenceBytes && ms >= ProbeCapMs) {
		s.noteGoodput(bytes, ms, now)
	}
	if b.sw.at < b.switchedAt {
		b.sw.failed[path] = true // back, though it measured nothing here
		b.sw.left--
		return
	}
	if whole {
		b.sw.done[path] = ms
	} else {
		b.sw.failed[path] = true
	}
	b.sw.left--
	if w := b.sw; w.zone && !whole {
		b.zoneWhole = 0
	} else if w.zone && w.left == 0 && len(w.done) == len(w.start) {
		// Every probe of the zone check came in whole: the open internet may
		// be back, and the next check, ZoneCheckQuickMs on, settles it.
		b.zoneCheckAt = now - (ZoneCheckMs - ZoneCheckQuickMs)
		b.zoneWhole++
	}
	b.sweepVerdict(now)
}

// probing reports whether p's probe of the sweep under way is still out.
func (b *Brain) probing(p string) bool {
	w := b.sw
	if w == nil || w.left <= 0 {
		return false
	}
	if _, ok := w.start[p]; !ok {
		return false
	}
	_, done := w.done[p]
	return !done && !w.failed[p]
}

// SweepCheck lets the sweep decide on time: a leader whose probe has not
// come in FasterFactor times the winner's time is that much slower already.
// It reports whether the sweep is still out.
func (b *Brain) SweepCheck(now int64) bool {
	if b.sw == nil {
		return false
	}
	b.sweepVerdict(now)
	return b.sw.left > 0
}

func (b *Brain) sweepVerdict(now int64) {
	w := b.sw
	if w == nil || w.decided {
		return
	}
	if w.at < b.switchedAt || w.zone {
		w.decided = true // begun on a network the device has left; or a zone check
		return
	}
	best, bestMs := "", int64(0)
	for p, ms := range w.done {
		if b.held(p, now) || b.Breaker.Tripped(p, now) || b.asleep[p] {
			continue
		}
		if best == "" || ms < bestMs || ms == bestMs && p < best {
			best, bestMs = p, ms
		}
	}
	if best == "" {
		b.callEven(now)
		return
	}
	lead := b.leader
	if best == lead {
		w.decided = true
		return
	}
	gap := max(int64(b.cfg.FasterFactor*float64(bestMs)), bestMs+SweepGapMs)
	lms, ldone := w.done[lead]
	since, probed := w.start[lead]
	if !probed {
		since = w.at
	}
	why := ""
	switch {
	case lead == "":
		why = fmt.Sprintf("probe in %d ms, no leader", bestMs)
	case ldone && lms >= gap:
		why = fmt.Sprintf("probe in %d ms vs %d ms on %s", bestMs, lms, lead)
	case ldone:
		w.decided = true // the leader held its own
		return
	case w.failed[lead]:
		why = fmt.Sprintf("probe in %d ms, failed on %s", bestMs, lead)
	case now-since >= gap:
		why = fmt.Sprintf("probe in %d ms, not in %d ms on %s", bestMs, now-since, lead)
	default:
		return
	}
	w.decided = true
	if lead != "" {
		b.demoted[lead] = now
		if probed && !ldone {
			b.probeLost[lead] = now
		}
	}
	// So has every other path whose probe was still out (or failed) when
	// the best one's came back: a connect race or an explore can still put
	// a flow on it after the sweep (audit T-05).
	for p := range w.start {
		if _, done := w.done[p]; !done && p != best && p != lead {
			b.probeLost[p] = now
		}
	}
	b.setLeader(best, now, "lead_sweep", why)
}
