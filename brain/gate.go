package brain

import (
	"fmt"
	"slices"
	"strings"
)

// Two kinds of paths take flows only where they are meant to.
//
// On a cellular network every path is in the fan, whitelist zone or not
// (owner, 18.11.2026): nothing is gated there, and delivery sorts the paths.
// The rule of the same morning — CDNvideo and the bond only in a zone — took
// them and vkturn out of the fan each time the zone seemed over, the leader
// with them (iOS 69 on МТС: eight times in an hour).
//
// Off cellular, CDNvideo (catalogue "#door=cdnv") and the bond that carries a
// CDNvideo leg (rail "kilbond") take no flows: they ride a paid 10 Mbit/s
// door. Plain vkturn (rail "vkturn") rides VK's call relays on a pool of
// accounts that must not burn; off cellular it works in a whitelist zone,
// whether CDNvideo answers or not.
//
// A whitelist zone is assumed on a cellular network until the open internet
// proves itself there (Zone); on other networks it takes evidence. On
// cellular the zone no longer gates. The network is asked directly there
// (Verdict): in a zone the bond leads (bondLead), on the open internet the
// paid door and vkturn ride behind (backSeat).
//
// The Yandex CDN entry (catalogue "#door=ycdn", kilvater in split mode)
// takes flows only in a whitelist zone (Zone), on every network, cellular
// too (owner, 19.11.2026): elsewhere it stays out. Its answers prove nothing
// about the open internet.
//
// Outside its conditions a path stays in the catalogue and in memory and only
// takes no flows; the moment they hold, it is back in the fan. available()
// never narrows the fan to nothing, so a catalogue of only gated paths still
// runs.

// GateWindowMs is how fresh the evidence for the zone must be.
const GateWindowMs = 180_000

// DoorCDNvideo is the catalogue's "#door=" name of the CDNvideo entry.
const DoorCDNvideo = "cdnv"

// DoorYandexCDN is the catalogue's "#door=" name of the Yandex CDN entry.
const DoorYandexCDN = "ycdn"

// A door name ending in "@zone" or "@paid" gates its paths as the Yandex CDN
// entry or the CDNvideo entry are gated: a new CDN takes the rule it needs
// from the catalogue line, without an app update.
const (
	doorZoneSuffix = "@zone"
	doorPaidSuffix = "@paid"
)

func ycdnGated(p PathInfo) bool {
	return p.Door == DoorYandexCDN || strings.HasSuffix(p.Door, doorZoneSuffix)
}

func vkGated(p PathInfo) bool { return p.Rail == "vkturn" }

func cdnGated(p PathInfo) bool {
	return p.Door == DoorCDNvideo || strings.HasSuffix(p.Door, doorPaidSuffix) || p.Rail == "kilbond"
}

// cappedDoor reports whether p goes in at the CDNvideo entry and is not a
// bond: that entry is one machine whose channel, about 10 Mbit/s, every phone
// on it shares (owner, 05.12.2026: "low speed in the whitelist zone").
func cappedDoor(p PathInfo) bool {
	d := p.Door
	if i := strings.IndexByte(d, '@'); i >= 0 {
		d = d[:i]
	}
	return d == DoorCDNvideo && p.Rail != "kilbond"
}

// wideWhite reports whether p is an allow-listed path that does not squeeze
// through the capped entry: the Yandex CDN and VK CDN entries, or a bond,
// whose CDNvideo leg is the spare one.
func wideWhite(p PathInfo) bool {
	return !cappedDoor(p) && (p.Rail == "kilbond" || ycdnGated(p))
}

// uncapped returns, in a whitelist zone with the leader at the capped entry,
// a wide allow-listed path (wideWhite) that answered within GateWindowMs and
// delivers about as well as the leader: it takes the lead. The capped entry
// answers sooner, being in Russia, and is never measured under SlowBps, so
// neither a quicker answer nor a slow goodput would ever move the lead off
// it, while the wide paths carry several times more. "" otherwise.
func (b *Brain) uncapped(avail []string, now int64) (string, string) {
	if b.leader == "" || !cappedDoor(b.info(b.leader)) || !b.Zone(now) {
		return "", ""
	}
	ls := b.st[b.leader]
	var cands []string
	for _, p := range avail {
		s := b.st[p]
		if p == b.leader || !wideWhite(b.info(p)) || b.held(p, now) || b.Breaker.Tripped(p, now) || b.muchSlower(p, now) {
			continue
		}
		if s.AnsweredAt == 0 || s.AnsweredAt < now-GateWindowMs {
			continue
		}
		if s.evDelivB >= 0.5 && s.DelivMean() < ls.DelivMean()-b.cfg.LeaderDelta {
			continue
		}
		cands = append(cands, p)
	}
	if len(cands) == 0 {
		return "", ""
	}
	// answeredNow looks within LeadFreshMs only; past it, the latest answer.
	best := b.answeredNow(cands, now)
	if best == "" {
		for _, p := range cands {
			if best == "" || b.st[p].AnsweredAt > b.st[best].AnsweredAt {
				best = p
			}
		}
	}
	return best, fmt.Sprintf("whitelist zone: %s goes in at the capped CDNvideo entry, %s does not", b.leader, best)
}

// capBehind reports whether p, at the capped entry, is kept from taking the
// lead back from a wide allow-listed leader on a longer record or a quicker
// answer alone. A trip, stalls or a slow measure still move the lead to it.
func (b *Brain) capBehind(p string, now int64) bool {
	return b.leader != "" && cappedDoor(b.info(p)) && wideWhite(b.info(b.leader)) && b.Zone(now)
}

// gated returns the paths kept out of the fan right now (nil: none).
func (b *Brain) gated(now int64) map[string]bool {
	cell := b.cellular()
	if cell && !b.hasYCDN() {
		return nil // nothing is gated on cellular but the Yandex CDN entry
	}
	zone := b.Zone(now)
	var out map[string]bool
	for _, p := range b.paths {
		off := ycdnGated(p) && !zone
		if !cell {
			off = off || vkGated(p) && !zone || cdnGated(p) && !vkGated(p)
		}
		if off {
			if out == nil {
				out = map[string]bool{}
			}
			out[p.ID] = true
		}
	}
	return out
}

// hasYCDN reports whether the catalogue holds a Yandex CDN entry.
func (b *Brain) hasYCDN() bool {
	for _, p := range b.paths {
		if ycdnGated(p) {
			return true
		}
	}
	return false
}

// cellular reports whether the current network is a cellular one.
func (b *Brain) cellular() bool {
	kind, _, _ := strings.Cut(strings.TrimSuffix(b.ctx, RestrictedSuffix), ":")
	return kind == "cell"
}

// OpenAnswerMs is the answer time (Receipt.AnswerMs) under which a clean
// answer over a path meant for the open internet counts as the open internet
// getting through. In a whitelist zone the foreign paths that answer at all
// answer in 2–9 s at 1–3 KB/s (iOS 68 on МТС, 18.11.2026); one such answer
// used to cancel the zone and hide CDNvideo again.
const OpenAnswerMs = 2000

// OpenProofAnswers is how many quick clean answers over those paths prove the
// open internet; OpenProofKeepMs is how long the proof holds while no path
// fails after it.
const (
	OpenProofAnswers = 2
	OpenProofKeepMs  = 600_000
)

const openKeep = 4

func (s *PathState) noteOpen(now int64) {
	s.openAt = append(s.openAt, now)
	if len(s.openAt) > openKeep {
		s.openAt = s.openAt[1:]
	}
}

// openPath reports whether a path is meant for the open internet: the ones
// whose answers and failures tell a whitelist zone from the open internet.
func openPath(p PathInfo) bool { return !p.White && !vkGated(p) && !cdnGated(p) && !ycdnGated(p) }

// ZoneRelapseMs is how long the open internet's proof is not taken again
// after the zone came back over one: on a line where the open paths answer in
// bursts and die again (МТС, 18.11.2026) each burst used to end the zone,
// take CDNvideo, the bond and vkturn out of the fan with their leader, and
// the next two failures brought them back — eight times an hour.
const ZoneRelapseMs = 30 * 60_000

// relapseHolds reports whether the zone that came back over a proof still
// refuses a new one. Only on cellular: the bursts were МТС's, and off cellular
// (Wi-Fi, wired) the hold kept the zone, and Yandex CDN in the fan, for 30
// minutes after two failures while the open paths answered fresh at two
// addresses — 1.8 GB over Yandex CDN on Wi-Fi in a day (audit WX-001,
// 05.12.2026). Off cellular a fresh proof ends the zone at once.
func (b *Brain) relapseHolds(now int64) bool {
	return b.relapseAt > 0 && now-b.relapseAt < ZoneRelapseMs && b.cellular()
}

// openProof returns when the open internet last proved itself on this network:
// the latest of quick clean answers over paths meant for it at no fewer than
// OpenProofAnswers entry addresses, within OpenProofKeepMs; 0 when there is no
// such proof. One address answering proves that address: a CDN front that
// answered twice and then failed eleven flows ended the zone (iOS 69 on МТС,
// 18.11.2026). A path whose flows are cut at 16 KB proves nothing, nor does an
// answer the zone's return has refuted, nor any for ZoneRelapseMs after it.
func (b *Brain) openProof(now int64) int64 {
	if b.relapseHolds(now) {
		return 0
	}
	// Only whether OpenProofAnswers distinct addresses answered matters, not
	// which: the first ones are kept, with no map of every path's address
	// (this runs on each pick of the fan, over the whole catalogue).
	var addrs [OpenProofAnswers]string
	n, last := 0, int64(0)
	for _, p := range b.paths {
		s := b.st[p.ID]
		if !openPath(p) || s == nil || s.Cut16 {
			continue
		}
		for _, t := range s.openAt {
			if t >= now-OpenProofKeepMs && t <= now && t > b.relapseAt {
				addr := p.IP
				if addr == "" {
					addr = p.ID
				}
				if n < len(addrs) && !slices.Contains(addrs[:n], addr) {
					addrs[n] = addr
					n++
				}
				last = max(last, t)
			}
		}
	}
	if n < OpenProofAnswers {
		return 0
	}
	return last
}

// zoneEvident reports whether the whitelist zone is known rather than assumed:
// the brain is in a restricted network, or the network itself said so when
// asked directly (Verdict); a direct verdict of the open internet is its proof.
// With no verdict the paths' own record decides (inferZone).
func (b *Brain) zoneEvident(now int64) (evident bool, proof int64) {
	if b.Restricted() {
		return true, 0
	}
	switch b.Verdict(now) {
	case VerdictZone:
		return true, 0
	case VerdictOpen:
		// The verdict speaks of neutral foreign sites, not of our paths. 670HT
		// on МТС (12.12.2026): Wikipedia and GitHub answered all evening while
		// every open path failed to connect; the open verdict kept the Yandex
		// entries out and the lead went round the failing open paths. The open
		// paths failing after their last proof make it a zone all the same.
		// Two failures are not enough against the network's own word (an
		// address blocked, a node loaded, a poor radio): it takes
		// OpenVerdictSilent paths silent since the last proof and no open
		// path answering for OpenVerdictQuietMs (a leader that trips on a
		// working network fails three flows within seconds of its last
		// answer, and the bond then led for StepBackHoldMs), and stands
		// while a path not meant for the open internet leads, until the open
		// paths prove themselves again.
		n, proof := b.openSilent(now)
		if n >= OpenVerdictSilent && now-b.openAnswered() >= OpenVerdictQuietMs {
			b.zoneSeen = now
			return true, 0
		}
		// Yota, 14.12.2026 (audit white-transition): the open paths answered
		// once in a while, so the quiet never lasted, and the lead went round
		// 45 of them for five minutes on "answers now". Many silent against
		// few that answer is a zone as well, whenever the last answer came.
		if n >= OpenVerdictMany && n >= OpenVerdictRatio*b.openClean(now, proof) {
			b.zoneSeen = now
			return true, 0
		}
		// The network says open and its open paths answered at two addresses
		// since the zone was seen: they agree, and the hold of a zone that
		// came back over a proof (relapseHolds) does not outweigh both.
		if b.zoneSeen > 0 && b.openAnsweredTwo(b.zoneSeen) {
			b.zoneSeen, b.relapseAt = 0, 0
		}
		if b.zoneStands(proof, now) {
			return true, 0
		}
		return false, b.verdictAt
	}
	return b.inferZone(now)
}

// ZoneGuessed reports whether the zone is taken from the paths' record alone
// (inferZone): the network is not a restricted one and gave no direct verdict.
// For the journal: a window where the bond leads on a guess is told from one in
// a zone the network confirmed.
func (b *Brain) ZoneGuessed(now int64) bool {
	if b.Restricted() || b.Verdict(now) == VerdictZone {
		return false
	}
	evident, _ := b.inferZone(now)
	return evident
}

// inferZone is zoneEvident from the paths' record alone: at least two paths
// meant for the open internet failed to connect within GateWindowMs and after
// the open internet last proved itself (with no proof, a tripped one counts
// too), or the zone came back over a proof within ZoneRelapseMs. proof is
// openProof's. The paths fail for reasons of their own too (an address
// blocked, a node loaded, a poor radio), so this is a guess: it stands only
// until the network answers a direct probe.
func (b *Brain) inferZone(now int64) (evident bool, proof int64) {
	silent, proof := b.openSilent(now)
	if silent >= 2 {
		if proof > 0 {
			b.relapseAt = now // the proof did not hold
			b.J.Add(now, "zone_back", "open paths failed after the open internet's proof", "")
			proof = 0
		}
		b.zoneSeen = now
		return true, proof
	}
	if b.zoneStands(proof, now) {
		return true, 0
	}
	return b.relapseAt > 0 && now-b.relapseAt < ZoneRelapseMs && (b.cellular() || proof == 0), proof
}

// OpenVerdictSilent is how many paths meant for the open internet must be
// silent since its last proof to make a zone of a network whose direct
// verdict is the open internet (zoneEvident).
const OpenVerdictSilent = 3

// OpenVerdictQuietMs is how long no path meant for the open internet must
// have answered for that.
const OpenVerdictQuietMs = 30_000

// OpenVerdictMany silent paths meant for the open internet, and
// OpenVerdictRatio times more of them than of those that answered since,
// make a zone under the open verdict without the quiet (zoneEvident).
const (
	OpenVerdictMany  = 6
	OpenVerdictRatio = 3
)

// openClean counts the paths meant for the open internet whose last word in
// openSilent's window is a clean answer.
func (b *Brain) openClean(now, proof int64) (n int) {
	since := now - GateWindowMs
	if proof > 0 {
		since = max(since, proof+1)
	}
	for _, p := range b.paths {
		if !openPath(p) {
			continue
		}
		s := b.st[p.ID]
		if s == nil || s.cleanAt < since {
			continue
		}
		t := b.Diag.lastWireFail[p.ID]
		if m := b.mute[p.ID]; m > t {
			t = m
		}
		if s.cleanAt > t {
			n++
		}
	}
	return n
}

// zoneStands reports whether a zone read from the open paths' failures still
// stands though the failures have grown old. They grow old only because the
// open paths are tried less once another path leads: age alone is no word
// that the zone is over. Without this the door that carried was gated again
// every GateWindowMs, the lead went back to the dead open paths and round
// again (scenario matrix, 12.12.2026). While a path not meant for the open
// internet leads and is not tripped, the zone stands until the open paths
// prove themselves at two addresses after it was seen.
func (b *Brain) zoneStands(proof, now int64) bool {
	if b.zoneSeen == 0 {
		return false
	}
	if proof >= b.zoneSeen {
		b.zoneSeen = 0
		return false
	}
	return b.leader != "" && !openPath(b.info(b.leader)) && !b.Breaker.Tripped(b.leader, now)
}

// openAnsweredTwo reports whether paths meant for the open internet got quick
// clean answers at OpenProofAnswers addresses since since: openProof without
// the relapse hold.
func (b *Brain) openAnsweredTwo(since int64) bool {
	var addrs [OpenProofAnswers]string
	n := 0
	for _, p := range b.paths {
		s := b.st[p.ID]
		if !openPath(p) || s == nil || s.Cut16 {
			continue
		}
		for _, t := range s.openAt {
			if t >= since {
				addr := p.IP
				if addr == "" {
					addr = p.ID
				}
				if n < len(addrs) && !slices.Contains(addrs[:n], addr) {
					addrs[n] = addr
					n++
				}
				break
			}
		}
	}
	return n >= OpenProofAnswers
}

// openAnswered returns when a flow on a path meant for the open internet last
// ended with an answer and no block signature, quick or not; 0 when none did
// on this network. A first byte alone is not it: flows cut at 16 KB have one.
func (b *Brain) openAnswered() (at int64) {
	for _, p := range b.paths {
		if s := b.st[p.ID]; s != nil && openPath(p) {
			at = max(at, s.cleanAt)
		}
	}
	return at
}

// openSilent counts the paths meant for the open internet that failed to
// connect, or connected and brought no answer, within GateWindowMs and after
// the open internet last proved itself (with no proof, a tripped one counts
// too). proof is openProof's.
func (b *Brain) openSilent(now int64) (silent int, proof int64) {
	proof = b.openProof(now)
	since := now - GateWindowMs
	if proof > 0 {
		since = max(since, proof+1)
	}
	for _, p := range b.paths {
		if !openPath(p) {
			continue
		}
		// A path that connects and brings no answer is as silent as one that
		// does not connect: a zone lets the handshake to some addresses
		// through and drops what follows (scenario matrix, 12.12.2026).
		t, ok := b.Diag.lastWireFail[p.ID]
		if m, mok := b.mute[p.ID]; mok && m > t {
			t, ok = m, true
		}
		// One that answered cleanly after its failure is not silent.
		if ok && t >= since && b.st[p.ID].cleanAt <= t || proof == 0 && b.Breaker.Tripped(p.ID, now) {
			silent++
		}
	}
	return silent, proof
}

// Zone reports whether the network is a whitelist zone: the zone is evident
// (zoneEvident), or the network is cellular and the open internet has not
// proved itself on it (openProof). A phone starting on cellular does not know
// yet; until it does, CDNvideo, the bond and vkturn stay in the fan. Starting
// with them gated left a phone in a whitelist zone dialling only dead foreign
// paths, 15 s a try (iOS 68 / Android 60, 18.11.2026).
//
// Once the network has said it is the open internet (a direct verdict), that
// stands for this network after the verdict has aged out too: a phone waking
// from sleep on the same cellular network no longer assumes a zone, which put
// CDNvideo, the Yandex and VK CDN and the bond back in the fan for the first
// flows of every wake (owner, 09.12.2026: the allow-listed entries carry only
// in a whitelist zone). An evident zone, or another network, ends it; a phone
// that entered a zone asleep learns it from the next probes or two failures.
func (b *Brain) Zone(now int64) bool {
	evident, proof := b.zoneEvident(now)
	if evident {
		b.openKnown = false
		return true
	}
	return proof == 0 && b.cellular() && !b.openKnown
}

// bondLead returns the bond to lead with when the leader is to be chosen anew
// on a cellular network in an evident whitelist zone: there CDNvideo and VK
// carry the flows together (owner, 18.11.2026), and one leg failing does not
// cost the flow. A bond the breaker tripped or just dethroned is not it; ""
// outside those conditions.
func (b *Brain) bondLead(avail []string, now int64) string {
	if !b.cellular() {
		return ""
	}
	if evident, _ := b.zoneEvident(now); !evident {
		return ""
	}
	best, bestM := "", -1.0
	for _, p := range avail {
		if b.info(p).Rail != "kilbond" || b.Breaker.Tripped(p, now) || b.held(p, now) {
			continue
		}
		if m := b.st[p].Mean(); m > bestM {
			best, bestM = p, m
		}
	}
	return best
}

// bondHolds reports whether the leader is a bond that delivers: no flow of it
// left unanswered, its goodput not measured slow. Another path's longer record
// or quicker answer does not take the lead from it then; a trip, stalls, a
// run of failed flows, a sweep or a path measured several times faster do.
func (b *Brain) bondHolds(now int64) bool {
	if b.leader == "" || b.info(b.leader).Rail != "kilbond" {
		return false
	}
	_, slow := b.slowLeader(now)
	return !slow && !b.leaderUnheard(now)
}

// VKOpen reports whether plain vkturn paths may take flows: a cellular
// network, or a whitelist zone on any other.
func (b *Brain) VKOpen(now int64) bool { return b.cellular() || b.Zone(now) }

// CDNOpen reports whether CDNvideo paths and the bond may take flows: a
// cellular network.
func (b *Brain) CDNOpen(now int64) bool { return b.cellular() }

// Verdict is what the network itself said when asked directly, past the paths
// (switchboard.checkZone): allow-listed sites and neutral foreign sites are
// dialled side by side.
type Verdict int

const (
	VerdictUnknown Verdict = iota
	VerdictZone            // allow-listed sites answer, no foreign one does
	VerdictOpen            // both answer
)

func (v Verdict) String() string {
	return [...]string{"unknown", "zone", "open"}[v]
}

const (
	// VerdictConfirm is how many probes in a row must agree before the
	// verdict changes: one lost handshake is not a zone.
	VerdictConfirm = 2
	// VerdictOpenAnswers is how many foreign sites must answer for the open
	// internet; with fewer (and more than none) the probe says nothing: one
	// of them may be on an operator's list.
	VerdictOpenAnswers = 2
	// VerdictKeepMs is how long a verdict stands with no probe renewing it
	// (the phone slept, and may have moved).
	VerdictKeepMs = 15 * 60_000
	// How often the network is asked: until it has answered and while its
	// last answer is not confirmed; in a zone; on the open internet; and
	// while the paths' record disagrees with the verdict.
	ProbeUnsureMs = 10_000
	ProbeZoneMs   = 120_000
	ProbeOpenMs   = 300_000
	ProbeDoubtMs  = 60_000
)

// Verdict returns the network's direct verdict, VerdictUnknown off cellular
// and once it is older than VerdictKeepMs.
func (b *Brain) Verdict(now int64) Verdict {
	if b.verdict == VerdictUnknown || !b.cellular() || now-b.verdictAt > VerdictKeepMs {
		return VerdictUnknown
	}
	return b.verdict
}

// ZoneProbeDue reports whether the network is to be asked again, last asked
// at last. Only a cellular network not known as restricted is asked: whitelists are a mobile thing,
// and off cellular the zone gates on the paths' record as before.
func (b *Brain) ZoneProbeDue(now, last int64) bool {
	if !b.cellular() || b.Restricted() {
		return false // a restricted network is a zone already, and has its own check
	}
	every := int64(ProbeUnsureMs)
	if b.unclearRun >= VerdictConfirm {
		every = ProbeDoubtMs // the probe keeps saying nothing: asking faster will not help
	}
	if v := b.Verdict(now); v != VerdictUnknown && b.probeLast == v {
		every = ProbeOpenMs
		if v == VerdictZone {
			every = ProbeZoneMs
		}
		if ev, proof := b.inferZone(now); ev && v == VerdictOpen || proof > 0 && v == VerdictZone {
			every = ProbeDoubtMs
		}
	}
	return now-last >= every
}

// NoteZoneProbe takes one direct probe: whether an allow-listed site answered
// and how many of the neutral foreign sites did. No allow-listed answer means
// the network is down or the probe never left: it says nothing. A verdict
// changes on VerdictConfirm probes in a row; one that agrees with it renews it.
func (b *Brain) NoteZoneProbe(white bool, foreign int, now int64) {
	if !white || !b.cellular() {
		return
	}
	v := VerdictUnknown
	switch {
	case foreign >= VerdictOpenAnswers:
		v = VerdictOpen
	case foreign == 0:
		v = VerdictZone
	}
	if v == VerdictUnknown {
		b.probeLast, b.probeRun = VerdictUnknown, 0
		b.unclearRun++
		return
	}
	b.unclearRun = 0
	if v == b.probeLast {
		b.probeRun++
	} else {
		b.probeLast, b.probeRun = v, 1
	}
	was := b.Verdict(now)
	if v != was && b.probeRun < VerdictConfirm {
		return
	}
	b.verdict, b.verdictAt = v, now
	b.openKnown = v == VerdictOpen
	if v == was {
		return
	}
	b.J.Add(now, "zone_"+v.String(), fmt.Sprintf("asked directly: allow-listed sites answer, %d foreign; was %s", foreign, was), "")
	if v == VerdictOpen {
		b.stepBack(now)
	}
}

// backSeat reports whether p rides behind on this network: on a cellular
// network the open internet proved itself on directly, CDNvideo, the bond and
// vkturn stay in the fan (owner, 18.11.2026) but do not lead while a path
// meant for the open internet does the work — the door is paid and capped,
// the VK accounts must not burn. They get the stretched floor of an off-net
// path, are not chosen to lead anew over a free open path, and do not take
// the lead on a quicker answer alone (a Russian entry always answers
// sooner). Delivery still moves them: a leader that fails or is measured
// several times slower gives way to them like to any path.
func (b *Brain) backSeat(p PathInfo, now int64) bool {
	return (vkGated(p) || cdnGated(p)) && b.Verdict(now) == VerdictOpen
}

// front returns the paths of avail that may lead anew: all of them, or, where
// some ride behind (backSeat), the others the breaker has not tripped — when
// there are any.
func (b *Brain) front(avail []string, now int64) []string {
	// The open paths just lost the lead here (stepBack): for StepBackHoldMs
	// the ones that ride behind lead anew instead, the breaker willing.
	held := b.stepHeld(now)
	var out []string
	for _, p := range avail {
		if b.backSeat(b.info(p), now) == held && !b.Breaker.Tripped(p, now) {
			out = append(out, p)
		}
	}
	if len(out) == 0 || len(out) == len(avail) {
		return avail
	}
	return out
}

// StepBackHoldMs is how long a path that rides behind keeps the lead after a
// leader meant for the open internet tripped under the open verdict; StepTryMs
// is how often Pick asks stepBack again.
const (
	StepBackHoldMs = 10 * 60_000
	// ZoneChecksWhole: see stepHeld.
	ZoneChecksWhole = 2
	StepTryMs       = 1000
)

func (b *Brain) stepHeld(now int64) bool {
	// ZoneChecksWhole zone checks in a row with every probe whole end the
	// wait early: the open paths carry whole bodies again, which the ones
	// that armed it (QER41: 72–85 % of flows failed) do not.
	return b.stepHoldAt > 0 && now-b.stepHoldAt < StepBackHoldMs && b.zoneWhole < ZoneChecksWhole
}

// stepBack hands the lead from a path that rides behind to one meant for the
// open internet, once the open internet proved itself: a phone starts on
// cellular assuming a zone, and the paid door led from then on.
//
// The verdict is the network's answer about neutral foreign sites, not about
// our paths: on Tele2 they answered directly while the paths meant for the
// open internet failed 72–85 % of the flows (QER41, 10.12.2026). The lead went
// from a working allow-listed path to an untried open one six times in 80
// minutes, and then from one dead leader to the next, 15–75 s each, for up to
// seven minutes. So the lead goes only to an open path that answers now, and
// not for StepBackHoldMs after such a leader tripped; Pick asks again every
// StepTryMs, so on a network that is open the paid door still steps back with
// the first answer over an open path.
func (b *Brain) stepBack(now int64) {
	if b.leader == "" || !b.backSeat(b.info(b.leader), now) {
		return
	}
	if b.stepHeld(now) {
		return
	}
	// Nor while the open paths' own failures read as a zone under that
	// verdict (zoneEvident): the proof spoke of other sites.
	if evident, _ := b.zoneEvident(now); evident {
		return
	}
	front := b.front(b.available(now), now)
	if contains(front, b.leader) {
		return // nothing else is free
	}
	// Only to a path meant for the open internet. A Yandex CDN entry still in
	// the fan from the zone that just ended answered too; the lead went to it,
	// back to the bond on its record at the next pick, and that armed
	// StepBackHoldMs: the bond led for as long as the network stayed open
	// (scenario matrix, 12.12.2026).
	open := front[:0:0]
	for _, p := range front {
		if openPath(b.info(p)) {
			open = append(open, p)
		}
	}
	if l := b.answeredNow(open, now); l != "" {
		b.setLeader(l, now, "lead_open", "the open internet proved itself and "+l+" answers: the paid door steps back")
	}
}
