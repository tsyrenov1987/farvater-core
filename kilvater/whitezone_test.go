package kilvater_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// A metered entrance serves the mobile networks and refuses, once told to, an
// address outside them and one that reaches the server by itself; other
// entrances and an address it cannot tell are never refused.
func TestWhiteZone(t *testing.T) {
	mobile := map[netip.Prefix]bool{netip.MustParsePrefix("100.64.0.0/16"): true}
	open := map[netip.Addr]bool{netip.MustParseAddr("100.64.0.9"): true, netip.MustParseAddr("192.0.2.9"): true, netip.MustParseAddr("2001:db8::9"): true}
	count := kilvater.WhiteZone{Mobile: mobile}
	home := kilvater.WhiteZone{Mobile: mobile, RefuseHome: true}
	both := kilvater.WhiteZone{Mobile: mobile, RefuseHome: true, RefuseOpen: true}
	for _, tc := range []struct {
		zone    kilvater.WhiteZone
		host    string
		xff     string
		from    string
		refused bool
	}{
		{count, "st7.test", "192.0.2.1", "home", false},
		{count, "st7.test", "100.64.0.9", "open", false},
		{home, "st7.test", "192.0.2.1", "home", true},
		{home, "st7.test", "192.0.2.9", "home", true}, // home and open: home decides
		{home, "st7.test", "100.64.0.1", "mobile", false},
		{home, "st7.test", "100.64.0.9", "open", false},
		{both, "st7.test", "100.64.0.9", "open", true},
		{both, "st7.test", "100.64.0.1", "mobile", false},
		{both, "st7.test", "2001:db8::1", "unknown", false},
		{both, "st7.test", "2001:db8::9", "open", true},
		{both, "st7.test", "", "unknown", false},
		{both, "st7.test", "junk", "unknown", false},
		{both, "st7.test", "192.0.2.1, 100.64.0.1", "mobile", false}, // the edge's own word is the last
		{both, "k1.test", "192.0.2.1", "", false},                    // metered in bonds only
		{both, "relay.test", "192.0.2.1", "", false},
		{kilvater.WhiteZone{RefuseHome: true}, "st7.test", "192.0.2.1", "unknown", false},
	} {
		srv, m, id, k := v2Server(t, "sub-z")
		srv.SetWhiteHosts(kilvater.WhiteHosts{"st7.test": kilvater.WhiteAlways, "k1.test": kilvater.WhiteInBond})
		srv.SetWhiteZone(tc.zone)
		srv.SetWhiteOpen(kilvater.WhiteOpen{Addrs: open, Keys: map[string]bool{kilvater.Identity{V2: true, KeyID: id}.Label(): true}})
		if got := zoneRefuses(t, srv, id, k, tc.host, tc.xff); got != tc.refused {
			t.Errorf("%s from %q, home=%v open=%v: refused=%v", tc.host, tc.xff, tc.zone.RefuseHome, tc.zone.RefuseOpen, got)
		}
		text := promText(m)
		for _, n := range []string{"unknown", "mobile", "home", "open"} {
			want := 0
			if n == tc.from {
				want = 1
			}
			if !strings.Contains(text, fmt.Sprintf("kilvater_white_from_total{from=%q} %d\n", n, want)) {
				t.Errorf("%s from %q: count of %s is not %d", tc.host, tc.xff, n, want)
			}
		}
		if tc.refused != strings.Contains(text, "\nkilvater_white_out_of_zone_total 1\n") {
			t.Errorf("%s from %q: the refusal count is off", tc.host, tc.xff)
		}
	}
}

// An address in the open list is not enough: carriers share one among many, and
// only the key served by a free entrance too is out of the zone.
func TestWhiteZoneOpenNeedsKey(t *testing.T) {
	addr := netip.MustParseAddr("100.64.0.9")
	for _, o := range []kilvater.WhiteOpen{
		{Addrs: map[netip.Addr]bool{addr: true}, Keys: map[string]bool{"other": true}},
		{Addrs: map[netip.Addr]bool{addr: true}},
		{},
	} {
		srv, _, id, k := v2Server(t, "sub-z")
		srv.SetWhiteHosts(kilvater.WhiteHosts{"st7.test": kilvater.WhiteAlways})
		srv.SetWhiteZone(kilvater.WhiteZone{RefuseOpen: true})
		srv.SetWhiteOpen(o)
		if zoneRefuses(t, srv, id, k, "st7.test", addr.String()) {
			t.Errorf("refused with %v", o)
		}
	}
	srv, _, id, k := v2Server(t, "sub-z")
	srv.SetWhiteHosts(kilvater.WhiteHosts{"st7.test": kilvater.WhiteAlways})
	srv.SetWhiteZone(kilvater.WhiteZone{RefuseOpen: true})
	srv.SetWhiteOpen(kilvater.WhiteOpen{Keys: map[string]bool{kilvater.Identity{V2: true, KeyID: id}.Label(): true}})
	if zoneRefuses(t, srv, id, k, "st7.test", addr.String()) {
		t.Error("refused by the key alone")
	}
}

// zoneRefuses sends one echo flow through host and tells whether it was reset.
func zoneRefuses(t *testing.T, srv *kilvater.Server, id kilvater.KeyID, k kilvater.Key, host, xff string) (refused bool) {
	t.Helper()
	open, _ := kilvater.AppendAddr([]byte{kilvater.NetTCP}, tcpEcho(t))
	var body bytes.Buffer
	kilvater.WriteFrame(&body, kilvater.FrameOpen, open)
	kilvater.WriteFrame(&body, kilvater.FrameData, []byte("ping"))
	kilvater.WriteFrame(&body, kilvater.FrameClose, []byte{0})
	req := httptest.NewRequest("POST", "https://"+host+"/connect", &body)
	req.AddCookie(&http.Cookie{Name: kilvater.CookieName, Value: kilvater.NewTagV2(id, k, "/connect", time.Now())})
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	rec := httptest.NewRecorder()
	defer func() {
		if e := recover(); e != nil {
			if e != http.ErrAbortHandler {
				panic(e)
			}
			refused = true
			if rec.Body.Len() > 0 || rec.Flushed {
				t.Error("answered before the refusal")
			}
		}
	}()
	srv.ServeHTTP(rec, req)
	if !bytes.Contains(rec.Body.Bytes(), []byte("ping")) {
		t.Errorf("%s from %q: served without the echo", host, xff)
	}
	return false
}
