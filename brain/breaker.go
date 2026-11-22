package brain

// breaker.go — the anti-TSPU circuit breaker.
//
// The posterior/Thompson layer learns slowly and on purpose: it must not flap
// on noise. But a DPI box (TSPU) does not produce noise — it produces sharp,
// recognisable damage: injected RST mid-stream, a silent black hole after the
// handshake, a sudden goodput collapse, dropped SYNs. Waiting for five receipts
// and two consecutive stalls to react to that is too slow.
//
// The breaker makes the response ASYMMETRIC: promotion stays slow (the
// posterior gate in brain.go is untouched), demotion is immediate. One
// unambiguous block signature on a rail trips it at once; the rail is then
// avoided as a PRIMARY for a signature-dependent cooldown and the leader, if it
// was the one tripped, is dethroned on the spot.
//
// This is NOT narrowing the fan. The trip is client-side, per-user, reactive to
// measured delivery, and ALWAYS time-boxed: when the cooldown expires the rail
// re-enters selection and the exploration floor re-probes it. No rail is ever
// removed. It is the client-side mirror of the owner's no-narrowing rule: we
// heal a suffering user by ADDING live re-measurement across rails (storm mode),
// never by permanently taking a rail away.

// BlockSig is the kind of damage a receipt reveals.
type BlockSig int

const (
	SigNone      BlockSig = iota
	SigReset              // RST mid-stream (often with the cut16 fingerprint): active DPI reset
	SigHandshake          // failed before the wire was ready: dropped SYN / reset on connect / freeze
	SigBlackhole          // wire connected, no first byte, then timed out: silent drop after handshake
	SigThrottle           // first byte arrived, then goodput collapsed or stalled: shaping
)

func (s BlockSig) String() string {
	switch s {
	case SigReset:
		return "reset"
	case SigHandshake:
		return "handshake"
	case SigBlackhole:
		return "blackhole"
	case SigThrottle:
		return "throttle"
	}
	return "none"
}

// Hard reports whether a single occurrence of this signature trips a rail.
// A reset is unambiguous DPI action, so one is enough; the softer signatures
// can be transient and need to repeat inside the window.
func (s BlockSig) Hard() bool { return s == SigReset }

// classify reads the block signature out of a receipt.
func classify(r Receipt) BlockSig {
	if r.WireReadyMs < 0 {
		switch r.End {
		case EndWireReset, EndTimeout:
			return SigHandshake
		}
		return SigNone
	}
	if !r.FirstByte() {
		switch r.End {
		case EndWireReset, EndTimeout, EndStallAbandon:
			return SigBlackhole
		}
		return SigNone
	}
	switch r.End {
	case EndWireReset:
		return SigReset
	case EndStallAbandon:
		return SigThrottle
	case EndTimeout:
		return SigThrottle
	}
	if r.Stalls > 0 {
		return SigThrottle
	}
	return SigNone
}

// BreakerConfig holds the breaker thresholds. All numbers are hypotheses to be
// calibrated against a real RU cohort; they are deliberately conservative so
// the breaker never fights the slow learner on ordinary jitter.
type BreakerConfig struct {
	Enabled      bool               // master switch (off = pure slow learner, for ablation)
	WindowMs     int64              // counting / turbulence window
	SoftTrips    int                // soft signals inside the window that trip a rail
	Cooldown     map[BlockSig]int64 // per-signature avoid-as-primary duration
	StormRails   int                // distinct tripped rails in the window that raise storm mode
	StormExplore float64            // exploration share cap while a storm lasts
	StormFanout  bool               // dial a third, diverse rail while a storm lasts

	// A burst: resets on BurstRails distinct rails inside BurstMs. Measured on
	// the fleet (fvlog 19–21.11, audit P-04), 40 % of path failures came so,
	// three and more rails of one person within five seconds, and only 2 % of
	// them beside a network change: one cause behind them all (the radio, the
	// carrier's NAT), not a block on each rail. Each burst rail is avoided
	// BurstCooldownMs, not the reset's 90 s, so the person's best path leads
	// again in seconds. A rail gets this once per BurstRepeatMs: a reset on it
	// after that is taken as its own and keeps the full cooldown, so a block
	// that resets everything over and over still holds the rails off.
	BurstMs         int64
	BurstRails      int
	BurstCooldownMs int64
	BurstRepeatMs   int64
}

// DefaultBreakerConfig returns the design defaults.
func DefaultBreakerConfig() BreakerConfig {
	return BreakerConfig{
		Enabled:   true,
		WindowMs:  60_000,
		SoftTrips: 2,
		Cooldown: map[BlockSig]int64{
			SigReset:     90_000,
			SigBlackhole: 60_000,
			SigHandshake: 45_000,
			SigThrottle:  30_000,
		},
		StormRails:   2,
		StormExplore: 0.6,
		StormFanout:  true,

		BurstMs:         5_000,
		BurstRails:      3,
		BurstCooldownMs: 10_000,
		BurstRepeatMs:   120_000,
	}
}

type tripEvent struct {
	at   int64
	sig  BlockSig
	path string // fleet trips only
}

type railBreaker struct {
	trippedAt    int64
	trippedUntil int64
	sig          BlockSig
	soft         []tripEvent // soft signals still inside the window
	burstAt      int64       // when a burst last shortened this rail's trip
}

// Breaker tracks block signatures per rail and across the fleet.
type Breaker struct {
	cfg   BreakerConfig
	rails map[string]*railBreaker
	trips []tripEvent // fleet-wide trips, for storm detection
	burst []string    // rails the last NoteSig shortened as a burst (TakeBurst)
}

// NewBreaker builds a breaker.
func NewBreaker(cfg BreakerConfig) *Breaker {
	return &Breaker{cfg: cfg, rails: map[string]*railBreaker{}}
}

func (b *Breaker) rail(path string) *railBreaker {
	r := b.rails[path]
	if r == nil {
		r = &railBreaker{}
		b.rails[path] = r
	}
	return r
}

// Note folds one receipt in and reports whether it tripped the rail, and on
// which signature. A delivered flow clears the rail's soft history.
func (b *Breaker) Note(r Receipt, now int64) (bool, BlockSig) {
	return b.NoteSig(r.Path, classify(r), now)
}

// NoteSig folds one signature seen on a rail, from a receipt or from a flow
// still running.
func (b *Breaker) NoteSig(path string, sig BlockSig, now int64) (bool, BlockSig) {
	if !b.cfg.Enabled {
		return false, sig
	}
	rb := b.rail(path)
	if sig == SigNone {
		rb.soft = rb.soft[:0]
		return false, SigNone
	}
	if now < rb.trippedUntil {
		// Already tripped: one more signature is the same event. The flows a
		// wire carries on one connection (xhttp's and grpc's sixteen streams
		// on one h2) end together when it dies, each with its own receipt;
		// counted as trips, one rail's dead socket made a storm (StormRails
		// counts rails) and storm mode dialled more cold paths.
		return false, sig
	}
	trip := false
	if sig.Hard() {
		trip = true
	} else {
		cut := now - b.cfg.WindowMs
		kept := rb.soft[:0]
		for _, e := range rb.soft {
			if e.at >= cut {
				kept = append(kept, e)
			}
		}
		rb.soft = append(kept, tripEvent{at: now, sig: sig})
		if len(rb.soft) >= b.cfg.SoftTrips {
			trip = true
		}
	}
	if !trip {
		return false, sig
	}
	cd := b.cfg.Cooldown[sig]
	if cd == 0 {
		cd = 30_000
	}
	rb.trippedAt, rb.trippedUntil = now, now+cd
	rb.sig = sig
	rb.soft = rb.soft[:0]
	b.trips = append(b.trips, tripEvent{at: now, sig: sig, path: path})
	b.pruneTrips(now)
	b.noteBurst(now)
	return true, sig
}

// noteBurst shortens the trips of a burst (see BurstMs): when resets on
// BurstRails distinct rails fall inside BurstMs, each of them still held on
// its first reset since BurstRepeatMs is avoided BurstCooldownMs from its own
// trip. It never lengthens a trip and never removes a rail.
func (b *Breaker) noteBurst(now int64) {
	b.burst = b.burst[:0]
	if b.cfg.BurstRails < 2 || b.cfg.BurstMs <= 0 || b.cfg.BurstCooldownMs <= 0 {
		return
	}
	cut := now - b.cfg.BurstMs
	var in []string
	seen := map[string]bool{}
	for _, e := range b.trips {
		if e.at >= cut && e.sig == SigReset && !seen[e.path] {
			seen[e.path] = true
			in = append(in, e.path)
		}
	}
	if len(in) < b.cfg.BurstRails {
		return
	}
	for _, p := range in {
		rb := b.rails[p]
		if rb == nil || rb.sig != SigReset || now >= rb.trippedUntil {
			continue
		}
		if rb.burstAt > 0 && rb.trippedAt-rb.burstAt < b.cfg.BurstRepeatMs {
			continue // its second reset in a row: its own, the full cooldown stands
		}
		if until := rb.trippedAt + b.cfg.BurstCooldownMs; until < rb.trippedUntil {
			rb.trippedUntil = until
			rb.burstAt = rb.trippedAt
			b.burst = append(b.burst, p)
		}
	}
}

// TakeBurst returns the rails the last trip shortened as a burst, once.
func (b *Breaker) TakeBurst() []string {
	out := b.burst
	b.burst = nil
	return out
}

// Forgive takes back every trip and soft signal from since on: what the
// system did to the app's sockets then (Brain.Blocked) says nothing of the
// rails.
func (b *Breaker) Forgive(since int64) {
	for _, rb := range b.rails {
		if rb.trippedUntil > 0 && rb.trippedAt >= since {
			rb.trippedAt, rb.trippedUntil, rb.sig = 0, 0, SigNone
		}
		kept := rb.soft[:0]
		for _, e := range rb.soft {
			if e.at < since {
				kept = append(kept, e)
			}
		}
		rb.soft = kept
	}
	kept := b.trips[:0]
	for _, e := range b.trips {
		if e.at < since {
			kept = append(kept, e)
		}
	}
	b.trips = kept
}

func (b *Breaker) pruneTrips(now int64) {
	cut := now - b.cfg.WindowMs
	i := 0
	for i < len(b.trips) && b.trips[i].at < cut {
		i++
	}
	b.trips = b.trips[i:]
}

// Carry takes over the trips another breaker holds now on rails this one does
// not hold, except the rails in keep. A trip is copied with its own time and
// signature; the fleet-wide count for storms is left as it is.
func (b *Breaker) Carry(from *Breaker, keep map[string]bool, now int64) {
	for id, r := range from.rails {
		if keep[id] || now >= r.trippedUntil || b.Tripped(id, now) {
			continue
		}
		rb := b.rail(id)
		rb.trippedAt, rb.trippedUntil, rb.sig = r.trippedAt, r.trippedUntil, r.sig
	}
}

// Tripped reports whether a rail is currently avoided as a primary.
func (b *Breaker) Tripped(path string, now int64) bool {
	if !b.cfg.Enabled {
		return false
	}
	r := b.rails[path]
	return r != nil && now < r.trippedUntil
}

// TrippedSig returns the signature a rail tripped on (SigNone if not tripped).
func (b *Breaker) TrippedSig(path string, now int64) BlockSig {
	if !b.Tripped(path, now) {
		return SigNone
	}
	return b.rails[path].sig
}

// TrippedAt returns when a tripped rail tripped (0 when it is not tripped).
func (b *Breaker) TrippedAt(path string, now int64) int64 {
	if !b.Tripped(path, now) {
		return 0
	}
	return b.rails[path].trippedAt
}

// TrippedLeftMs returns how long a tripped rail stays avoided as a primary (0
// when it is not tripped): the countdown the apps show beside "bypassing".
func (b *Breaker) TrippedLeftMs(path string, now int64) int64 {
	if !b.Tripped(path, now) {
		return 0
	}
	return b.rails[path].trippedUntil - now
}

// Storm reports an active fleet-wide disturbance: several distinct rails tripped
// inside the window. During a storm the brain re-measures delivery across rails
// in parallel instead of leaning on one leader.
func (b *Breaker) Storm(now int64) bool {
	if !b.cfg.Enabled {
		return false
	}
	b.pruneTrips(now)
	// A rail trips at most once per cooldown (NoteSig), so the trips in the
	// window are distinct rails, but for one whose cooldown ran out inside it.
	return len(b.trips) >= b.cfg.StormRails
}
