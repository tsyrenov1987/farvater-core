//go:build windows

package desktop

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// The IP helper picks the same default route as Get-NetRoute did.
func TestNativeDefaultRouteMatchesPowerShell(t *testing.T) {
	idx, hop, err := nativeDefaultRoute()
	if err != nil {
		t.Fatal(err)
	}
	out, err := run("powershell", "-NoProfile", "-Command", defaultRouteCmd)
	if err != nil {
		t.Skipf("powershell: %v %s", err, out)
	}
	pidx, phop, err := parseDefaultRoute(out)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("native %d %q, powershell %d %q", idx, hop, pidx, phop)
	if idx != pidx || (phop != "" && hop != phop) {
		t.Fatalf("native %d %q != powershell %d %q", idx, hop, pidx, phop)
	}
}

func TestNativeAdapterDNS(t *testing.T) {
	idx, _, err := nativeDefaultRoute()
	if err != nil {
		t.Fatal(err)
	}
	up := adapterDNS(idx)
	t.Logf("interface %d dns %v, suffixes %v", idx, up, registrySuffixes())
	if len(up) == 0 {
		t.Fatal("no DNS servers on the default interface")
	}
}

func TestRunTimeoutWindows(t *testing.T) {
	old := runTimeout
	runTimeout = 500 * time.Millisecond
	defer func() { runTimeout = old }()
	start := time.Now()
	_, err := run("powershell", "-NoProfile", "-Command", "Start-Sleep -Seconds 20")
	if err == nil || !strings.Contains(err.Error(), "no answer") {
		t.Fatalf("err = %v, want a timeout", err)
	}
	if d := time.Since(start); d > 8*time.Second {
		t.Fatalf("run took %s", d)
	}
}

// netRoute is the active route to a /32 as "<next hop> <interface index>", ""
// when there is none.
func netRoute(t *testing.T, a string) string {
	t.Helper()
	out, _ := run("powershell", "-NoProfile", "-Command",
		"Get-NetRoute -DestinationPrefix "+a+"/32 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | ForEach-Object { $_.NextHop + ' ' + $_.InterfaceIndex }")
	return strings.TrimSpace(out)
}

// A server gets a /32 on the physical interface through the IP helper, and
// Down's undo takes it away again (the cover against a filtering antivirus).
func TestNativeServerRoutes(t *testing.T) {
	idx, hop, err := nativeDefaultRoute()
	if err != nil {
		t.Fatal(err)
	}
	pinned.Store(int32(idx))
	defer pinned.Store(0)
	s := &System{logf: t.Logf, hop: hop}
	nodes := []netip.Addr{
		netip.MustParseAddr("203.0.113.77"), netip.MustParseAddr("203.0.113.78"),
		netip.MustParseAddr("192.168.5.5"), netip.MustParseAddr("2001:db8::1"),
		netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("100.64.0.9"),
	}
	s.routeServers(nodes)
	defer undoHosts(s.state)
	if len(s.state.Hosts) != 2 {
		t.Fatalf("routed %+v, want the two public IPv4 servers only", s.state.Hosts)
	}
	s.routeServers(nodes) // a fresh catalogue with the same servers adds nothing
	if len(s.state.Hosts) != 2 {
		t.Fatalf("routed twice: %+v", s.state.Hosts)
	}
	want := fmt.Sprintf("%s %d", hop, idx)
	if got := netRoute(t, "203.0.113.77"); got != want {
		t.Fatalf("route to 203.0.113.77 = %q, want %q", got, want)
	}
	undoHosts(s.state)
	if got := netRoute(t, "203.0.113.77"); got != "" {
		t.Fatalf("route left behind: %q", got)
	}
}
