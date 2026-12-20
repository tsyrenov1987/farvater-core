package kilvater

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// shapedPipe is one direction of a leg: a bottleneck of rate bytes/s with a
// one-way delay, like a route through a relay (bytes leave the sender at the
// bottleneck's pace and arrive delay later). Writes block while the
// bottleneck queue holds more than queue bytes, as a socket buffer would.
type shapedPipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	rate   float64
	delay  time.Duration
	queue  int
	queued int
	free   time.Time // when the bottleneck is next idle
	q      []shapedSeg
	buf    []byte
	closed bool
	// freeze holds every byte that would arrive in [freezeAt, freezeAt+freezeFor)
	// until the end of it: a route that stalls (loss, a relay hiccup) but
	// does not die.
	freezeAt  time.Time
	freezeFor time.Duration
	slowRate  float64       // when set, the window above slows the route to this instead
	every     time.Duration // when set, the freeze comes again every this long
}

type shapedSeg struct {
	at time.Time
	p  []byte
}

func newShapedPipe(rate float64, delay time.Duration) *shapedPipe {
	s := &shapedPipe{rate: rate, delay: delay, queue: 64 << 10}
	s.cond = sync.NewCond(&s.mu)
	go func() {
		t := time.NewTicker(2 * time.Millisecond)
		defer t.Stop()
		for range t.C {
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				return
			}
			now := time.Now()
			if s.slowRate == 0 && s.frozen(now) {
				s.mu.Unlock()
				continue
			}
			for len(s.q) > 0 && !s.q[0].at.After(now) {
				s.buf = append(s.buf, s.q[0].p...)
				s.q = s.q[1:]
			}
			// bytes still in the bottleneck (not yet serialized)
			s.queued = 0
			if s.free.After(now) {
				s.queued = int(s.free.Sub(now).Seconds() * s.rate)
			}
			s.cond.Broadcast()
			s.mu.Unlock()
		}
	}()
	return s
}

// set changes the pipe's settings once it runs: its ticker reads them.
func (s *shapedPipe) set(f func(s *shapedPipe)) {
	s.mu.Lock()
	f(s)
	s.mu.Unlock()
}

func (s *shapedPipe) frozen(now time.Time) bool {
	if s.freezeAt.IsZero() || now.Before(s.freezeAt) {
		return false
	}
	d := now.Sub(s.freezeAt)
	if s.every > 0 {
		d %= s.every
	}
	return d < s.freezeFor
}

func (s *shapedPipe) write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for !s.closed && s.queued > s.queue {
		s.cond.Wait()
	}
	if s.closed {
		return 0, io.ErrClosedPipe
	}
	now := time.Now()
	if s.free.Before(now) {
		s.free = now
	}
	rate := s.rate
	if s.slowRate > 0 && !s.free.Before(s.freezeAt) && s.free.Before(s.freezeAt.Add(s.freezeFor)) {
		rate = s.slowRate
	}
	s.free = s.free.Add(time.Duration(float64(len(p)) / rate * float64(time.Second)))
	s.queued += len(p)
	s.q = append(s.q, shapedSeg{at: s.free.Add(s.delay), p: append([]byte(nil), p...)})
	return len(p), nil
}

func (s *shapedPipe) read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.buf) == 0 {
		if s.closed {
			return 0, io.EOF
		}
		s.cond.Wait()
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

func (s *shapedPipe) close() {
	s.mu.Lock()
	s.closed = true
	s.cond.Broadcast()
	s.mu.Unlock()
}

type shapedEnd struct {
	net.Conn
	in, out *shapedPipe
}

func (e *shapedEnd) Read(p []byte) (int, error)  { return e.in.read(p) }
func (e *shapedEnd) Write(p []byte) (int, error) { return e.out.write(p) }
func (e *shapedEnd) Close() error                { e.in.close(); e.out.close(); return nil }

type legShape struct {
	rate  float64 // bytes/s, both ways
	delay time.Duration
	queue int // bottleneck/socket buffer; 0 = 64 KiB
	// freeze the a->b direction for freezeFor, freezeAt after the start
	freezeAt, freezeFor time.Duration
	slowRate            float64
}

// shapedThroughput sends n bytes a->b over legs shaped as given and returns
// bytes per second.
func shapedThroughput(t *testing.T, n int, shapes []legShape) float64 {
	return shapedThroughputOld(t, n, shapes, false)
}

// lastAcks is the receiver's ACK count of the last shapedThroughputOld run.
var lastAcks int

// shapedThroughputOld is shapedThroughput with a receiver that speaks as an
// end without [leg] in its ACKs, if old.
func shapedThroughputOld(t *testing.T, n int, shapes []legShape, old bool) float64 {
	t.Helper()
	a, b := NewBond(), NewBond()
	b.ackNoLeg = old
	t.Cleanup(func() { a.Close(); b.Close() })
	for _, s := range shapes {
		ab, ba := newShapedPipe(s.rate, s.delay), newShapedPipe(s.rate, s.delay)
		if s.queue > 0 {
			ab.set(func(p *shapedPipe) { p.queue = s.queue })
			ba.set(func(p *shapedPipe) { p.queue = s.queue })
		}
		if s.freezeFor > 0 {
			at := time.Now().Add(s.freezeAt)
			ab.set(func(p *shapedPipe) { p.freezeAt, p.freezeFor, p.slowRate = at, s.freezeFor, s.slowRate })
		}
		go a.RunLeg(&shapedEnd{in: ba, out: ab}, false)
		go b.RunLeg(&shapedEnd{in: ab, out: ba}, true)
	}
	data := randBytes(n)
	errs := make(chan error, 1)
	start := time.Now()
	sendAll(t, a, data, errs)
	got, err := recvAll(b)
	d := time.Since(start)
	b.mu.Lock()
	lastAcks = b.acksSent
	b.mu.Unlock()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("got %d/%d bytes, %v", len(got), len(data), err)
	}
	return float64(n) / d.Seconds()
}

// Two routes of different speed and delay, as CDN relay + VK TURN: the bond
// should come close to the sum of the two.
func TestBondShapedSum(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	cases := []struct {
		name   string
		shapes []legShape
	}{
		{"equal", []legShape{{500 << 10, 40 * time.Millisecond, 0, 0, 0, 0}, {500 << 10, 40 * time.Millisecond, 0, 0, 0, 0}}},
		{"cdn+turn", []legShape{{450 << 10, 60 * time.Millisecond, 0, 0, 0, 0}, {550 << 10, 120 * time.Millisecond, 0, 0, 0, 0}}},
		{"fast+slowfar", []legShape{{800 << 10, 30 * time.Millisecond, 0, 0, 0, 0}, {250 << 10, 200 * time.Millisecond, 0, 0, 0, 0}}},
		// From far away (one-way ~120-200 ms) through deep buffers, as the
		// real legs are: TLS/h2 over TCP, TURN with its own queue.
		{"far", []legShape{{500 << 10, 120 * time.Millisecond, 0, 0, 0, 0}, {450 << 10, 200 * time.Millisecond, 0, 0, 0, 0}}},
		{"far+bufs", []legShape{{500 << 10, 120 * time.Millisecond, 2 << 20, 0, 0, 0}, {450 << 10, 200 * time.Millisecond, 2 << 20, 0, 0, 0}}},
		{"near+bufs", []legShape{{500 << 10, 40 * time.Millisecond, 2 << 20, 0, 0, 0}, {450 << 10, 60 * time.Millisecond, 2 << 20, 0, 0, 0}}},
		// One route stalls for 3 s twice and comes back: the other should
		// carry the flow meanwhile. The "sum" here is what the routes could
		// deliver over the time: 8 MiB / ideal.
		{"stall8s", []legShape{{500 << 10, 60 * time.Millisecond, 512 << 10, 0, 0, 0}, {500 << 10, 100 * time.Millisecond, 512 << 10, 2 * time.Second, 8 * time.Second, 0}}},
		{"sag", []legShape{{500 << 10, 60 * time.Millisecond, 512 << 10, 0, 0, 0}, {500 << 10, 100 * time.Millisecond, 512 << 10, 2 * time.Second, 6 * time.Second, 50 << 10}}},
		{"stall", []legShape{{500 << 10, 60 * time.Millisecond, 512 << 10, 0, 0, 0}, {500 << 10, 100 * time.Millisecond, 512 << 10, 2 * time.Second, 3 * time.Second, 0}}},
	}
	for _, c := range cases {
		sum := 0.0
		for _, s := range c.shapes {
			sum += s.rate
		}
		got := shapedThroughput(t, 8<<20, c.shapes)
		t.Logf("%-14s %.0f KiB/s of %.0f KiB/s = %.0f%%", c.name, got/1024, sum/1024, 100*got/sum)
	}
}

// An end without [leg] in its ACKs (the server before it) is still served,
// by the in-order point alone, with nothing lost.
func TestBondOldAcks(t *testing.T) {
	shapes := []legShape{{500 << 10, 20 * time.Millisecond, 0, 0, 0, 0}, {300 << 10, 40 * time.Millisecond, 0, 0, 0, 0}}
	got := shapedThroughputOld(t, 2<<20, shapes, true)
	if got < 400<<10 {
		t.Fatalf("%.0f KiB/s against an old end", got/1024)
	}
	t.Logf("old end: %.0f KiB/s", got/1024)
}

// A leg to spare (the CDN relay's narrow port) stays nearly idle while the
// flow fits the other leg, and adds its rate once the flow fills that one.
func TestBondSpareLeg(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	run := func(n int, pace float64) (bps float64, share float64) {
		a, b := NewBond(), NewBond()
		t.Cleanup(func() { a.Close(); b.Close() })
		shapes := []legShape{{450 << 10, 60 * time.Millisecond, 0, 0, 0, 0}, {550 << 10, 120 * time.Millisecond, 0, 0, 0, 0}}
		for i, s := range shapes {
			ab, ba := newShapedPipe(s.rate, s.delay), newShapedPipe(s.rate, s.delay)
			name := []string{"cdn", "vk"}[i]
			go a.RunLegSpare(&shapedEnd{in: ba, out: ab}, false, name, i == 0)
			go b.RunLegSpare(&shapedEnd{in: ab, out: ba}, true, name, i == 0)
		}
		data := randBytes(n)
		start := time.Now()
		go func() {
			for off := 0; off < n; off += 16 << 10 {
				a.Write(data[off:min(off+16<<10, n)])
				if pace > 0 {
					time.Sleep(time.Duration(float64(16<<10) / pace * float64(time.Second)))
				}
			}
			a.CloseWrite()
		}()
		got, err := recvAll(b)
		d := time.Since(start)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("got %d/%d bytes, %v", len(got), n, err)
		}
		var cdn, all uint64
		for _, l := range a.Stats().Legs {
			all += l.Sent
			if l.Name == "cdn" {
				cdn = l.Sent
			}
		}
		return float64(n) / d.Seconds(), float64(cdn) / float64(all)
	}
	bps, share := run(3<<20, 300<<10) // the flow asks for 300 KiB/s: the other leg alone has 550
	t.Logf("paced 300 KiB/s: %.0f KiB/s, the spared leg carried %.0f%%", bps/1024, 100*share)
	if share > 0.10 {
		t.Errorf("the spared leg carried %.0f%% of a flow the other leg could carry alone", 100*share)
	}
	bps, share = run(8<<20, 0)
	t.Logf("bulk: %.0f KiB/s of 1000, the spared leg carried %.0f%%", bps/1024, 100*share)
	if bps < 0.8*1000*1024 || share < 0.25 {
		t.Errorf("bulk through a spared leg: %.0f KiB/s, share %.0f%%", bps/1024, 100*share)
	}
}

// One route trickles and lags (a TURN path under loss: reliable, in order,
// seconds late) while the other is well: the bond should give about what the
// good route gives alone, each way.
func TestBondOneLegTricklesLate(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	for _, c := range []struct {
		name  string
		rate  float64
		delay time.Duration
	}{
		{"35 KiB/s, 2.5 s late", 35 << 10, 2500 * time.Millisecond},
		{"60 KiB/s, 1 s late", 60 << 10, time.Second},
		{"20 KiB/s, 5 s late", 20 << 10, 5 * time.Second},
	} {
		good := 300.0 * 1024
		bps := shapedThroughput(t, 5<<20, []legShape{{good, 150 * time.Millisecond, 256 << 10, 0, 0, 0}, {c.rate, c.delay, 512 << 10, 0, 0, 0}})
		t.Logf("%-22s %4.0f KiB/s, the good leg alone gives 300", c.name, bps/1024)
		if bps < 0.8*good {
			t.Errorf("%s: %.0f KiB/s, under 80%% of the good leg alone", c.name, bps/1024)
		}
	}
}

// One route crawls in fits and starts (a TURN path that loses packets: a
// second of data, then seconds of nothing) and never dies: the bond should
// still give about what the good route gives alone.
func TestBondOneLegCrawls(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	for _, c := range []struct {
		name          string
		queue         int
		freeze, every time.Duration
	}{
		{"fits 2.5 of 3 s", 512 << 10, 2500 * time.Millisecond, 3 * time.Second},
		{"fits 5 of 6 s, deep", 1 << 20, 5 * time.Second, 6 * time.Second},
		{"fits 1 of 2 s", 256 << 10, time.Second, 2 * time.Second},
	} {
		a, b := NewBond(), NewBond()
		good := 300 << 10
		mk := func(rate float64, delay time.Duration, queue int, crawl bool) {
			ab, ba := newShapedPipe(rate, delay), newShapedPipe(rate, delay)
			at := time.Now().Add(500 * time.Millisecond)
			for _, p := range []*shapedPipe{ab, ba} {
				p.set(func(p *shapedPipe) {
					p.queue = queue
					if crawl {
						p.freezeAt, p.freezeFor, p.every = at, c.freeze, c.every
					}
				})
			}
			go a.RunLeg(&shapedEnd{in: ba, out: ab}, false)
			go b.RunLeg(&shapedEnd{in: ab, out: ba}, true)
		}
		mk(float64(good), 150*time.Millisecond, 256<<10, false)
		mk(400<<10, 100*time.Millisecond, c.queue, true)
		n := 6 << 20
		data := randBytes(n)
		errs := make(chan error, 1)
		start := time.Now()
		sendAll(t, a, data, errs)
		got, err := recvAll(b)
		d := time.Since(start)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s: got %d/%d bytes, %v", c.name, len(got), n, err)
		}
		bps := float64(n) / d.Seconds()
		t.Logf("%-22s %4.0f KiB/s, the good leg alone gives %d", c.name, bps/1024, good>>10)
		if bps < 0.8*float64(good) {
			t.Errorf("%s: %.0f KiB/s, under 80%% of the good leg alone", c.name, bps/1024)
		}
		a.Close()
		b.Close()
	}
}

// KT-002 (04.12.2026): the receiver of a download answers with a few ACKs per
// MiB, not one per 20-30 KB, and the bond still comes close to the sum.
func TestBondAcksSparse(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	for _, c := range []struct {
		name   string
		shapes []legShape
	}{
		{"equal", []legShape{{500 << 10, 40 * time.Millisecond, 0, 0, 0, 0}, {500 << 10, 40 * time.Millisecond, 0, 0, 0, 0}}},
		{"fast", []legShape{{2500 << 10, 30 * time.Millisecond, 1 << 20, 0, 0, 0}, {1500 << 10, 60 * time.Millisecond, 1 << 20, 0, 0, 0}}},
		{"far+bufs", []legShape{{500 << 10, 120 * time.Millisecond, 2 << 20, 0, 0, 0}, {450 << 10, 200 * time.Millisecond, 2 << 20, 0, 0, 0}}},
	} {
		sum := 0.0
		for _, s := range c.shapes {
			sum += s.rate
		}
		n := 8 << 20
		got := shapedThroughput(t, n, c.shapes)
		perMiB := float64(lastAcks) / float64(n>>20)
		t.Logf("%-9s %.0f%% of the sum, %d ACKs = %.1f per MiB", c.name, 100*got/sum, lastAcks, perMiB)
		if perMiB > 30 { // 103 per MiB before (20 ms ticks, 32 KiB)
			t.Errorf("%s: %.1f ACKs per MiB", c.name, perMiB)
		}
		if got < 0.7*sum {
			t.Errorf("%s: %.0f%% of the sum", c.name, 100*got/sum)
		}
	}
}
