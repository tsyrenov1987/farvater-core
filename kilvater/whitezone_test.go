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
	count := kilvater.WhiteZone{Mobile: mobile}
	home := kilvater.WhiteZone{Mobile: mobile, RefuseHome: true}
	both := kilvater.WhiteZone{Mobile: mobile, RefuseHome: true, RefuseOpen: true, Ours: []netip.Prefix{netip.MustParsePrefix("203.0.113.5/32")}}
	mobile6 := map[netip.Prefix]bool{netip.MustParsePrefix("100.64.0.0/16"): true, netip.MustParsePrefix("2001:db8:1::/48"): true}
	count6 := kilvater.WhiteZone{Mobile: mobile6, RefuseHome: true, RefuseOpen: true}
	home6 := kilvater.WhiteZone{Mobile: mobile6, RefuseHome6: true, RefuseOpen: true}
	only6 := kilvater.WhiteZone{Mobile: map[netip.Prefix]bool{netip.MustParsePrefix("2001:db8:1::/48"): true}, RefuseHome: true}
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
		// Not the client's own address: this host, a private network, a relay.
		{both, "st7.test", "127.0.0.1", "unknown", false},
		{both, "st7.test", "::1", "unknown", false},
		{both, "st7.test", "10.0.0.5", "unknown", false},
		{both, "st7.test", "203.0.113.5", "unknown", false},
		{both, "st7.test", "192.0.2.1, 203.0.113.5", "unknown", false},
		{both, "st7.test", "192.0.2.1, 100.64.0.1", "mobile", false}, // the edge's own word is the last
		{both, "k1.test", "192.0.2.1", "", false},                    // metered in bonds only
		{both, "relay.test", "192.0.2.1", "", false},
		{kilvater.WhiteZone{RefuseHome: true}, "st7.test", "192.0.2.1", "unknown", false},
		// Told apart once the list names networks of the family; refused by a line of its own.
		{count6, "st7.test", "2001:db8::1", "home6", false},
		{count6, "st7.test", "2001:db8::9", "open", true}, // counting home6 takes nothing from "refuse open"
		{count6, "st7.test", "192.0.2.1", "home", true},
		{home6, "st7.test", "2001:db8::1", "home6", true},
		{home6, "st7.test", "2001:db8::9", "home6", true},
		{home6, "st7.test", "2001:db8:1::1", "mobile", false},
		{home6, "st7.test", "2001:db8:1::9", "open", true},
		{home6, "st7.test", "::ffff:100.64.0.1", "mobile", false},
		{home6, "st7.test", "192.0.2.1", "home", false},
		{home6, "k1.test", "2001:db8::1", "", false},
		{only6, "st7.test", "192.0.2.1", "unknown", false},
	} {
		srv, m, id, k := v2Server(t, "sub-z")
		srv.SetWhiteHosts(kilvater.WhiteHosts{"st7.test": kilvater.WhiteAlways, "k1.test": kilvater.WhiteInBond})
		srv.SetWhiteZone(tc.zone)
		open := map[kilvater.WhitePair]bool{}
		for _, a := range []string{"100.64.0.9", "192.0.2.9", "2001:db8::9", "2001:db8:1::9", "203.0.113.5"} {
			open[kilvater.WhitePair{Label: kilvater.Identity{V2: true, KeyID: id}.Label(), Addr: netip.MustParseAddr(a)}] = true
		}
		srv.SetWhiteOpen(open)
		if got := zoneRefuses(t, srv, id, k, tc.host, tc.xff); got != tc.refused {
			t.Errorf("%s from %q, home=%v open=%v: refused=%v", tc.host, tc.xff, tc.zone.RefuseHome, tc.zone.RefuseOpen, got)
		}
		text := promText(m)
		for _, n := range []string{"unknown", "mobile", "home", "open", "home6"} {
			if strings.Contains(text, fmt.Sprintf("kilvater_white_from_total{host=%q,from=%q} 1\n", tc.host, n)) != (n == tc.from) {
				t.Errorf("%s from %q: the count of %s is off", tc.host, tc.xff, n)
			}
		}
		if tc.from != "" && !strings.Contains(text, fmt.Sprintf("kilvater_white_from_keys{from=%q} 1\n", tc.from)) {
			t.Errorf("%s from %q: the key is not counted", tc.host, tc.xff)
		}
		// 192.0.2.9 has a free way in, 192.0.2.1 has none.
		if strings.Contains(text, "kilvater_white_home_net_keys{net=\"192.0.0.0/16\"} 1\n") != (tc.from == "home" && tc.xff == "192.0.2.1") ||
			strings.Contains(text, "kilvater_white_home_net_keys{net=\"2001:db8::/32\"} 1\n") != (tc.from == "home6" && tc.xff == "2001:db8::1") ||
			strings.Contains(text, tc.xff+"\"") && tc.xff != "" {
			t.Errorf("%s from %q: the networks of home are off", tc.host, tc.xff)
		}
		if tc.refused != strings.Contains(text, fmt.Sprintf("\nkilvater_white_out_of_zone_total{from=%q} 1\n", tc.from)) {
			t.Errorf("%s from %q: the refusal count is off", tc.host, tc.xff)
		}
	}
}

// Subscribers of a carrier share an address, and a key's devices may be in
// different places: a stranger at the client's address and the client's other
// device at another one, both open, together do not refuse it in the zone.
func TestWhiteZoneOpenIsAPair(t *testing.T) {
	addr, other := netip.MustParseAddr("100.64.0.9"), netip.MustParseAddr("100.64.0.10")
	srv, _, id, k := v2Server(t, "sub-z")
	label := kilvater.Identity{V2: true, KeyID: id}.Label()
	srv.SetWhiteHosts(kilvater.WhiteHosts{"st7.test": kilvater.WhiteAlways})
	srv.SetWhiteZone(kilvater.WhiteZone{RefuseOpen: true})
	srv.SetWhiteOpen(map[kilvater.WhitePair]bool{{Label: "stranger", Addr: addr}: true, {Label: label, Addr: other}: true})
	if zoneRefuses(t, srv, id, k, "st7.test", addr.String()) {
		t.Error("refused by an address and a key that are not one client")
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
	req.Header.Set("X-Real-IP", "198.51.100.7") // the front's word: the edge of the CDN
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
