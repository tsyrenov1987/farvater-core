package desktop

import (
	"net/netip"
	"runtime"
	"strings"
	"sync/atomic"
)

// programsKnown: only Windows tells whose a connection is (ownerOf); the
// engine's tests turn it on elsewhere.
var programsKnown = runtime.GOOS == "windows"

// «Через VPN только выбранное» (docs/specs/2026-12-16-desktop-only-mode.md):
// the reverse of the lists around the tunnel. While it is on and either list
// has something in it, a connection goes over the paths only when a listed
// program (Windows) opened it or it is for a listed site; every other one
// goes straight to the network from the core, as a program around the tunnel
// does, QUIC too. Name lookups stay in the tunnel as always. On, with both
// lists empty, changes nothing: the Android app's «only these apps» does the
// same with none chosen.
type onlyList struct {
	sites []string        // switchboard.DirectNames form: a name with its subdomains, an address only itself
	apps  map[string]bool // AppNames form
}

var only atomic.Pointer[onlyList]

// SetOnly turns the mode on with these sites (switchboard.DirectNames) and
// programs (AppNames), or off. A running engine takes it for the next
// connection; nothing reconnects and connections already open finish as
// they began.
func SetOnly(on bool, sites, programs []string) {
	if !programsKnown {
		programs = nil // a program list nobody can match must not send everything around
	}
	if !on || len(sites)+len(programs) == 0 {
		only.Store(nil)
		return
	}
	l := &onlyList{sites: append([]string(nil), sites...), apps: make(map[string]bool, len(programs))}
	for _, p := range programs {
		if p = appName(p); p != "" {
			l.apps[p] = true
		}
	}
	only.Store(l)
}

// OnlyOn reports whether the mode is deciding connections now.
func OnlyOn() bool { return only.Load() != nil }

// site reports whether host, a name or an address, is one of the listed sites.
func (l *onlyList) site(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.Unmap().String()
	}
	for _, s := range l.sites {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// outsideOnly decides a connection under the mode: ok is false when the mode
// is off (the lists around the tunnel decide then); otherwise direct reports
// whether the connection goes straight to the network, and exe names the
// program that opened it when the system was asked.
func outsideOnly(proto int, local netip.AddrPort, host string) (exe string, direct, ok bool) {
	l := only.Load()
	if l == nil {
		return "", false, false
	}
	if len(l.apps) > 0 {
		exe = ownerOf(proto, local)
		if exe == "" || l.apps[exe] {
			return exe, false, true // whose it is unknown: the paths, never a real address by mistake
		}
	}
	if l.site(host) {
		return exe, false, true
	}
	if _, err := netip.ParseAddr(host); err != nil && !networkResolves() {
		return exe, false, true // a name goes around only with the network's own DNS to look it up
	}
	return exe, true, true
}

// networkResolves reports whether the network's own DNS servers are known:
// without them a name dialed around the tunnel would be looked up through it.
func networkResolves() bool {
	p := networkDNS.Load()
	return p != nil && len(*p) > 0
}
