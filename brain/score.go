package brain

import (
	"math"
	"math/rand/v2"
	"sort"
)

// PathState is the evidence a brain holds about one path in one network context.
type PathState struct {
	evDelivA, evDelivB float64 // decayed evidence counts
	evFbA, evFbB       float64
	priorDelivA        float64 // weak prior pseudo-counts (already weighted and capped)
	priorDelivB        float64
	priorFbA, priorFbB float64
	GoodputBps         float64
	goodN              int   // samples behind GoodputBps this session
	goodAt             int64 // when the last one came
	Cut16              bool
	failBytes          []int64
	bigOK              int
	LastEvidenceMs     int64
	AnsweredAt         int64   // when a flow on the path last got an answer with no block signature
	openAt             []int64 // when flows on it got a quick clean answer (gate.go, OpenAnswerMs), the last openKeep
	cleanAt            int64   // when a flow on the path last ended with an answer and no block signature
	blockAt            int64   // when a flow on the path last ended with no answer or with a block signature
	lastDecayMs        int64
	fbTimes            []int64
	answers            []stamped // Receipt.AnswerMs, the last answerKeep
	recent             []int64
	stallRun           int
	Receipts           int
	Served             int // receipts whose first byte came with no block signature
	Blocked            int // receipts with a block signature; the rest closed before any answer

	// Flows that had their first byte, by the bytes that had come down when
	// they ended (volume.go): cut by a reset, cut by a stall, ended otherwise.
	CutReset, CutStall, Ended VolHist
	// Connections the path's flows shared, by the bytes they had carried when
	// they ended, and how (ConnEnd).
	ConnOurs, ConnFin, ConnReset, ConnDead VolHist
	// TLS handshakes made for the path, by the time since the previous one
	// to the same server name, and how they ended (handshake.go).
	HsOK, HsFail, HsTimeout HsHist
}

// MaxPriorWeight caps prior pseudo-counts so that five fresh receipts outweigh them.
const MaxPriorWeight = 4.0

// SetDelivPrior installs a weak delivery prior: Beta(a, b) scaled by weight and capped.
func (s *PathState) SetDelivPrior(a, b, weight float64) {
	if a < 0 || b < 0 || weight <= 0 {
		return
	}
	a, b = a*weight, b*weight
	if t := a + b; t > MaxPriorWeight {
		a, b = a*MaxPriorWeight/t, b*MaxPriorWeight/t
	}
	s.priorDelivA, s.priorDelivB = a, b
}

// SetFbPrior does the same for the first-byte posterior.
func (s *PathState) SetFbPrior(a, b, weight float64) {
	if a < 0 || b < 0 || weight <= 0 {
		return
	}
	a, b = a*weight, b*weight
	if t := a + b; t > MaxPriorWeight {
		a, b = a*MaxPriorWeight/t, b*MaxPriorWeight/t
	}
	s.priorFbA, s.priorFbB = a, b
}

func (s *PathState) decay(now, halfLifeMs int64) {
	if s.lastDecayMs == 0 {
		s.lastDecayMs = now
		return
	}
	dt := now - s.lastDecayMs
	if dt <= 0 || halfLifeMs <= 0 {
		return
	}
	f := math.Pow(0.5, float64(dt)/float64(halfLifeMs))
	s.evDelivA *= f
	s.evDelivB *= f
	s.evFbA *= f
	s.evFbB *= f
	s.lastDecayMs = now
}

// Observe folds one receipt into the state.
func (s *PathState) Observe(r Receipt, now, halfLifeMs int64) {
	s.decay(now, halfLifeMs)
	s.Receipts++
	switch {
	case r.Sig() != SigNone:
		s.Blocked++
	case r.FirstByte():
		s.Served++
	}
	s.noteFlowEnd(r)
	dv := r.DelivEvidence()
	switch dv {
	case 1:
		s.evDelivA++
	case -1:
		s.evDelivB++
	}
	switch r.FbEvidence() {
	case 1:
		s.evFbA++
	case -1:
		s.evFbB++
	}
	if r.AnswerMs > 0 && r.SleptMs < SleepGraceMs {
		s.answers = append(s.answers, stamped{now, r.AnswerMs})
		if len(s.answers) > answerKeep {
			s.answers = s.answers[1:]
		}
	}
	if r.FirstByte() {
		s.fbTimes = append(s.fbTimes, r.FirstByteMs)
		if len(s.fbTimes) > 20 {
			s.fbTimes = s.fbTimes[1:]
		}
	}
	if dv == -1 && r.DownAtFail >= 0 {
		s.failBytes = append(s.failBytes, r.DownAtFail)
		if len(s.failBytes) > 6 {
			s.failBytes = s.failBytes[1:]
		}
		if len(s.failBytes) >= 3 {
			if m := median(s.failBytes); m >= Cut16Lo && m <= Cut16Hi {
				s.Cut16 = true
				s.bigOK = 0
			}
		}
	}
	if !r.FirstByte() || r.Sig() != SigNone {
		s.blockAt = now
	}
	if r.FirstByte() && r.Sig() == SigNone {
		s.AnsweredAt = max(s.AnsweredAt, now)
		s.cleanAt = now
		if r.AnswerMs > 0 && r.AnswerMs <= OpenAnswerMs && r.SleptMs < SleepGraceMs {
			s.noteOpen(now)
		}
	}
	if r.Delivered() && r.Down >= 64*KB {
		s.bigOK++
		if s.bigOK >= 3 && s.Cut16 {
			s.Cut16 = false
			s.failBytes = nil
		}
	} else if dv == -1 {
		s.bigOK = 0
	}
	if r.FirstByte() && r.BusyDown >= BigBytes && !r.GoodputNoted {
		s.noteGoodput(r.BusyDown, r.BusyMs, now)
	}
	if r.Stalls > 0 {
		if !r.StallNoted {
			s.stallRun++
		}
	} else if dv == 1 {
		s.stallRun = 0
	}
	s.LastEvidenceMs = now
	s.recent = append(s.recent, now)
}

// noteGoodput folds one goodput sample: the rate while bytes were flowing. A
// throttled path is slow the whole time, an idle keep-alive connection only
// between its answers.
func (s *PathState) noteGoodput(busyDown, busyMs, now int64) {
	bps := float64(busyDown) * 1000 / float64(max(busyMs, minBusyMs))
	if s.goodN == 0 {
		s.GoodputBps = bps
	} else {
		s.GoodputBps = 0.7*s.GoodputBps + 0.3*bps
	}
	s.goodN++
	s.goodAt = now
}

// minBusyMs floors the busy clock: a fast flow can land inside a millisecond or two.
const minBusyMs = 20

// Goodput returns the path's goodput (bytes per second) and whether it was
// measured this session, at least once, within windowMs of now.
func (s PathState) Goodput(now, windowMs int64) (bps float64, samples int, fresh bool) {
	return s.GoodputBps, s.goodN, s.goodN > 0 && now-s.goodAt <= windowMs
}

type stamped struct{ at, v int64 }

const answerKeep = 20

// Answer returns the median answer time (Receipt.AnswerMs) of the samples
// taken within windowMs of now, and how many there are.
func (s PathState) Answer(now, windowMs int64) (ms int64, n int) {
	var v []int64
	for _, a := range s.answers {
		if now-a.at <= windowMs {
			v = append(v, a.v)
		}
	}
	if len(v) == 0 {
		return 0, 0
	}
	return median(v), len(v)
}

func median(v []int64) int64 {
	c := append([]int64(nil), v...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	return c[len(c)/2]
}

// DelivPosterior returns Beta(a, b) parameters for "a ≥16 KB flow completes without a stall".
func (s PathState) DelivPosterior() (a, b float64) {
	return 1 + s.priorDelivA + s.evDelivA, 1 + s.priorDelivB + s.evDelivB
}

// FbPosterior returns Beta(a, b) parameters for "the first byte arrives in time".
func (s PathState) FbPosterior() (a, b float64) {
	return 1 + s.priorFbA + s.evFbA, 1 + s.priorFbB + s.evFbB
}

// DelivMean and FbMean are posterior means.
func (s PathState) DelivMean() float64 { a, b := s.DelivPosterior(); return a / (a + b) }
func (s PathState) FbMean() float64    { a, b := s.FbPosterior(); return a / (a + b) }

// Mean is the expected probability that a new flow is served: deliv × first byte.
func (s PathState) Mean() float64 { return s.DelivMean() * s.FbMean() }

// Sample draws one Thompson sample of the same quantity.
func (s PathState) Sample(rng *rand.Rand) float64 {
	da, db := s.DelivPosterior()
	fa, fb := s.FbPosterior()
	return BetaSample(rng, da, db) * BetaSample(rng, fa, fb)
}

// RecentReceipts counts receipts inside the trailing window.
func (s *PathState) RecentReceipts(now, windowMs int64) int {
	i := 0
	for i < len(s.recent) && s.recent[i] < now-windowMs {
		i++
	}
	s.recent = s.recent[i:]
	return len(s.recent)
}

// P90FirstByteMs is the 90th percentile of observed first-byte times (1200 ms until 5 samples).
func (s PathState) P90FirstByteMs() int64 {
	if len(s.fbTimes) < 5 {
		return 1200
	}
	c := append([]int64(nil), s.fbTimes...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	return c[(len(c)*9)/10]
}

// ConsecutiveStalls is the current run of stalled flows; ResetStalls clears it.
func (s PathState) ConsecutiveStalls() int { return s.stallRun }
func (s *PathState) ResetStalls()          { s.stallRun = 0 }
