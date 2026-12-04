package brain

import (
	"fmt"
	"strings"
	"testing"
)

// fanHour runs an hour of flows, one every 2 s, every path delivering alike,
// over a catalogue shaped like the live one: 24 direct paths on 12 addresses
// of one /24, 12 more on 6 addresses of another, and a few elsewhere. It
// returns how many addresses of each /24 carried a flow in the second hour.
func fanHour(t *testing.T) map[string]int {
	why := map[string]map[string]bool{}
	fresh := map[string]int{}
	var paths []PathInfo
	for i := range 24 {
		paths = append(paths, PathInfo{ID: fmt.Sprintf("a%d", i), SNI: fmt.Sprintf("a%d.x", i%3), IP: fmt.Sprintf("198.51.100.%d", 10+i/2), Rail: "kilvater"})
	}
	for i := range 12 {
		paths = append(paths, PathInfo{ID: fmt.Sprintf("b%d", i), SNI: fmt.Sprintf("b%d.y", i%3), IP: fmt.Sprintf("203.0.113.%d", 10+i/2), Rail: "kilvater"})
	}
	for i := range 6 {
		paths = append(paths, PathInfo{ID: fmt.Sprintf("r%d", i), SNI: fmt.Sprintf("r%d.z", i), IP: fmt.Sprintf("192.0.2.%d", 10+i), Rail: "reality"})
	}
	br := New(DefaultConfig(), "t", paths, 3)
	now := warm(br, paths, 1000)
	seen := map[string]map[string]bool{}
	for i := 0; i < 2*1800; i++ {
		now += 2000
		pre := map[string]int64{}
		for k, v := range br.addrAt {
			pre[k] = v
		}
		d := br.Pick(now, fmt.Sprintf("h%d", i%40), DstTLS443)
		if ip := br.info(d.Primary).IP; i >= 1800 && d.Reason == "explore_floor" && now-pre[ip] >= FanRecentMs {
			fresh[ip[:strings.LastIndexByte(ip, '.')]]++
		}
		r := ok(64 << 10)
		r.Path, r.AtMs, r.DurMs, r.AnswerMs = d.Primary, now, 300, 120
		br.Observe(r)
		if i < 1800 {
			continue
		}
		ip := br.info(d.Primary).IP
		net := ip[:strings.LastIndexByte(ip, '.')]
		if seen[net] == nil {
			seen[net] = map[string]bool{}
		}
		seen[net][ip] = true
		if why[d.Reason] == nil {
			why[d.Reason] = map[string]bool{}
		}
		why[d.Reason][ip] = true
	}
	for r, s := range why {
		t.Logf("  %-16s %d addresses", r, len(s))
	}
	for n, c := range fresh {
		if c > 5 {
			t.Fatalf("the floor opened %d addresses of %s.0/24 not in use in an hour", c, n)
		}
	}
	t.Logf("floor, new addresses per /24 in an hour: %v", fresh)
	out := map[string]int{}
	for n, s := range seen {
		out[n] = len(s)
	}
	return out
}

// KT-004: the floor opens at most about four addresses of a subnet an hour
// that no flow of its own reached lately.
func TestFloorOpensFewNewAddressesPerSubnet(t *testing.T) {
	fanHour(t)
}
