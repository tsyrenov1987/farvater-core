package kilvater

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A leg kept busy with no fresh delay to take must not grow its least delay
// without bound: the sum of them in the metrics went below zero on the nodes.
func TestBondMinRTTDoesNotOverflow(t *testing.T) {
	b := NewBond()
	defer b.Close()
	l := &bondLeg{counts: true, busy: true, cap: bondLegCapMin, minRTT: 50 * time.Millisecond, delay: 50 * time.Millisecond, sent: 1}
	b.mu.Lock()
	b.legs[l] = struct{}{}
	b.mu.Unlock()
	for i := 0; i < 6000; i++ { // 25 minutes of rate windows
		b.mu.Lock()
		b.lastRate = b.now().Add(-bondRateEvery)
		b.mu.Unlock()
		b.tick()
	}
	b.mu.Lock()
	got := l.minRTT
	delete(b.legs, l)
	b.mu.Unlock()
	if got <= 0 || got > bondMinRTTCap+bondMinRTTCap/64 {
		t.Fatalf("minRTT after a long busy spell = %v, want within (0, %v]", got, bondMinRTTCap)
	}
}

func TestDialFailWhy(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, "refused"},
		{&net.OpError{Op: "dial", Err: syscall.ENETUNREACH}, "unreachable"},
		{&net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}, "unreachable"},
		{&net.OpError{Op: "dial", Err: context.DeadlineExceeded}, "timeout"},
		{&net.OpError{Op: "dial", Err: syscall.ETIMEDOUT}, "timeout"},
		{&net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", IsNotFound: true}}, "dns"},
		{&net.OpError{Op: "dial", Err: context.Canceled}, "left"},
		{errors.New("something else"), "other"},
	} {
		if got := dialFailNames[dialFailWhy(c.err)]; got != c.want {
			t.Errorf("dialFailWhy(%v) = %s, want %s", c.err, got, c.want)
		}
	}
	m := NewMetrics(nil)
	m.Version = "abc1234-test"
	m.dialFailed(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED})
	m.dialFailed(errForbiddenTarget)
	var buf bytes.Buffer
	m.WritePrometheus(&buf)
	out := buf.String()
	for _, want := range []string{
		"kilvater_dial_fails_total 1\n",
		"kilvater_dial_forbidden_total 1\n",
		`kilvater_dial_fail_reasons_total{why="refused"} 1`,
		`kilvater_dial_fail_reasons_total{why="timeout"} 0`,
		`kilvater_build_info{version="abc1234-test"} 1`,
		`kilvater_bond_ticks_total{why="idle"}`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
}

// A frame can still come for a bond after it closed (its peer sent it before
// our CLOSE): the kick it gives must not put the closed bond back on the
// clock, where nothing would ever take it off (review, 14.12.2026).
func TestClosedBondLeavesTheClock(t *testing.T) {
	onClock := func(b *Bond) bool {
		theBondClock.mu.Lock()
		defer theBondClock.mu.Unlock()
		_, a := theBondClock.awake[b]
		_, p := theBondClock.parked[b]
		return a || p
	}
	b := NewBond()
	for end := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		b.mu.Lock()
		parked := b.parked
		b.mu.Unlock()
		if parked {
			break
		}
		if time.Now().After(end) {
			t.Fatal("an empty bond did not park")
		}
	}
	b.Close()
	// shut takes it off the clock on a goroutine of its own: the late frame
	// comes after that.
	for end := time.Now().Add(3 * time.Second); onClock(b); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("closing did not take the bond off the clock")
		}
	}
	b.mu.Lock()
	b.parked = true // as it was when it closed asleep
	b.kickLocked()
	b.mu.Unlock()
	// And the kick that was already on its way when the bond closed.
	theBondClock.add(b)
	time.Sleep(300 * time.Millisecond)
	if onClock(b) {
		t.Fatal("a closed bond is still on the clock")
	}
}
