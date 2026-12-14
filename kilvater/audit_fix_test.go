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
