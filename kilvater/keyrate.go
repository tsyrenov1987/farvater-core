package kilvater

import (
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
// in debt is not held long after it.
const pacerMaxWait = 2 * time.Second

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
	d := time.Duration(-p.tokens / p.rate * float64(time.Second))
	if d > pacerMaxWait {
		d = pacerMaxWait
	}
	return d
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

func pace(p *pacer, n int) {
	if p == nil || n <= 0 {
		return
	}
	if d := p.take(n, time.Now()); d > 0 {
		time.Sleep(d)
	}
}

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
