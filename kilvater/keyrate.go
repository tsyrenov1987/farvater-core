package kilvater

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// pacer holds one direction of one key to a byte rate. It is a token bucket
// that may run into debt: a copy loop takes what it just moved and sleeps off
// whatever the key owes, so every stream and bond leg of the key shares one
// rate. A loop that sleeps stops reading its source, and the source's own
// flow control (TCP, the flow window) does the rest.
type pacer struct {
	rate  float64 // bytes per second
	burst float64

	mu     sync.Mutex
	tokens float64
	last   time.Time
}

// pacerMaxWait bounds one sleep, so a stream that ends while its key is deep
// in debt is not held long after it, and the debt itself: what a key owes
// past it is forgiven. At 2 s with no bound on the debt, K streams of a key
// each moved a buffer every 2 s whatever the rate (32 streams at 800 kbit
// ran five times over it), and the debt they ran up then held every later
// read of the key for the full 2 s, for minutes (KV-04).
const pacerMaxWait = 30 * time.Second

func newPacer(bytesPerSec int64) *pacer {
	r := float64(bytesPerSec)
	b := r / 4 // a quarter second of burst, at least two read buffers
	if b < 64<<10 {
		b = 64 << 10
	}
	return &pacer{rate: r, burst: b, tokens: b}
}

// take accounts n bytes and reports how long the caller should wait.
func (p *pacer) take(n int, now time.Time) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.last.IsZero() {
		p.tokens += now.Sub(p.last).Seconds() * p.rate
		if p.tokens > p.burst {
			p.tokens = p.burst
		}
	}
	p.last = now
	p.tokens -= float64(n)
	if p.tokens >= 0 {
		return 0
	}
	if floor := -p.rate * pacerMaxWait.Seconds(); p.tokens < floor {
		p.tokens = floor
	}
	return time.Duration(-p.tokens / p.rate * float64(time.Second))
}

// keyPace is a key's pair of pacers; nil pointers mean no limit.
type keyPace struct {
	up, down atomic.Pointer[pacer]
	bps      atomic.Int64 // the rate both are set to, 0 for none
}

func (kp *keyPace) set(bps int64) {
	if kp.bps.Load() == bps {
		return
	}
	kp.bps.Store(bps)
	if bps <= 0 {
		kp.up.Store(nil)
		kp.down.Store(nil)
		return
	}
	kp.up.Store(newPacer(bps))
	kp.down.Store(newPacer(bps))
}

// pace holds the caller for what n bytes cost at the key's rate. The wait is
// slept in steps: a rate that is changed or lifted meanwhile lets go of those
// already waiting under the old one. It ends at once when ctx does: a stream
// whose client has gone must not keep its place in the key's stream limit
// for the rest of a wait of up to pacerMaxWait (KV-R6).
func pace(ctx context.Context, at *atomic.Pointer[pacer], n int) {
	p := at.Load()
	if p == nil || n <= 0 {
		return
	}
	d := p.take(n, time.Now())
	if d <= 0 || ctx.Err() != nil {
		return
	}
	t := time.NewTimer(min(d, pacerStep))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if d -= pacerStep; d <= 0 || at.Load() != p {
			return
		}
		t.Reset(min(d, pacerStep))
	}
}

const pacerStep = time.Second

// SetKeyRates sets per-key byte rates (bytes per second, each direction on its
// own) by key label; keys not in rates run unlimited. It applies at once to
// open streams too, and to keys that connect later. Safe on a nil *Metrics.
func (m *Metrics) SetKeyRates(rates map[string]int64) {
	if m == nil {
		return
	}
	cp := make(map[string]int64, len(rates))
	for k, v := range rates {
		if v > 0 {
			cp[k] = v
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rates = cp
	for label, ks := range m.keys {
		ks.pace.set(cp[label])
	}
}

// KeyRates reports how many keys have a rate set.
func (m *Metrics) KeyRates() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.rates)
}
