package desktop

import (
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Server routes. The core pins its own sockets to the physical interface
// (IP_UNICAST_IF), but an antivirus that filters traffic (Dr.Web's SpIDer
// Gate and the like) takes the connection over and opens its own to the
// server, without the pin. That socket follows the routing table, which sends
// everything into the tunnel: the path's connection loops back into the core
// and dies. Seen 23.11.2026 on an office machine with Dr.Web: one flow before
// the tunnel came up, then every path failed at the handshake, until
// farvater-service.exe went into Dr.Web's exclusions. A /32 route per server
// on the physical interface keeps any socket to a server off the tunnel,
// whoever opens it.

var (
	iphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	procInitRoute   = iphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateRoute = iphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteRoute = iphlpapi.NewProc("DeleteIpForwardEntry2")
)

// hostRoute is one server's route, as state.json keeps it for Down and Off.
type hostRoute struct {
	Addr string `json:"a"`
	If   int    `json:"i"`
	Hop  string `json:"h"` // 0.0.0.0: on-link (PPPoE and the like)
}

func (r hostRoute) row() (*windows.MibIpForwardRow2, error) {
	a, err := netip.ParseAddr(r.Addr)
	if err != nil || !a.Is4() {
		return nil, fmt.Errorf("not an IPv4 address: %q", r.Addr)
	}
	h, err := netip.ParseAddr(r.Hop)
	if err != nil || !h.Is4() {
		return nil, fmt.Errorf("not an IPv4 next hop: %q", r.Hop)
	}
	if err := procInitRoute.Find(); err != nil {
		return nil, err
	}
	var row windows.MibIpForwardRow2
	_, _, _ = procInitRoute.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceIndex = uint32(r.If)
	row.DestinationPrefix.Prefix.Family = windows.AF_INET
	*(*[4]byte)(unsafe.Pointer(&row.DestinationPrefix.Prefix.Data[0])) = a.As4()
	row.DestinationPrefix.PrefixLength = 32
	row.NextHop.Family = windows.AF_INET
	*(*[4]byte)(unsafe.Pointer(&row.NextHop.Data[0])) = h.As4()
	row.Metric = 0
	row.Protocol = windows.MIB_IPPROTO_NETMGMT
	return &row, nil
}

func (r hostRoute) add() error {
	row, err := r.row()
	if err != nil {
		return err
	}
	switch rc, _, _ := procCreateRoute.Call(uintptr(unsafe.Pointer(row))); windows.Errno(rc) {
	case 0, windows.ERROR_OBJECT_ALREADY_EXISTS:
		return nil
	default:
		return fmt.Errorf("route %s via %s on interface %d: %w", r.Addr, r.Hop, r.If, windows.Errno(rc))
	}
}

func (r hostRoute) del() error {
	row, err := r.row()
	if err != nil {
		return err
	}
	switch rc, _, _ := procDeleteRoute.Call(uintptr(unsafe.Pointer(row))); windows.Errno(rc) {
	case 0, windows.ERROR_NOT_FOUND:
		return nil
	default:
		return windows.Errno(rc)
	}
}

// serverAddr says whether a server address gets a route of its own: public
// IPv4 only. The private ranges are on the physical interface already
// (lanRoutes); IPv6 goes into the tunnel only where the machine has none of
// its own, and a pinned socket covers it elsewhere.
func serverAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.Is4() && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() &&
		!a.IsMulticast() && !a.IsUnspecified() && !mapped.Contains(a) && !tunnelNet.Contains(a)
}

// tunnelNet holds the tunnel's own addresses (TunAddr, DNSAddr); mapped is
// the space it answers names with. Routes out of the tunnel there would break
// both.
var tunnelNet = netip.MustParsePrefix("198.18.0.0/15")

// routeServers routes the servers not routed yet past the tunnel, on the
// pinned interface. A failure costs only that server's cover against a
// filtering antivirus, so it does not stop the connection. The caller holds
// s.mu (or owns s, in Up).
func (s *System) routeServers(nodes []netip.Addr) {
	idx := int(pinned.Load())
	if idx == 0 || s.hop == "" {
		return
	}
	have := map[string]bool{}
	for _, r := range s.state.Hosts {
		have[r.Addr] = true
	}
	added, failed := 0, 0
	var first error
	for _, a := range nodes {
		a = a.Unmap()
		if !serverAddr(a) || have[a.String()] {
			continue
		}
		have[a.String()] = true
		r := hostRoute{Addr: a.String(), If: idx, Hop: s.hop}
		if err := r.add(); err != nil {
			failed++
			if first == nil {
				first = err
			}
			continue
		}
		added++
		s.state.Hosts = append(s.state.Hosts, r)
	}
	if failed > 0 {
		s.logf("server routes: %d past the tunnel on interface %d, %d failed (%v)", added, idx, failed, first)
	} else if added > 0 {
		s.logf("server routes: %d past the tunnel on interface %d", added, idx)
	}
}

func undoHosts(st saved) {
	for _, r := range st.Hosts {
		_ = r.del()
	}
}

// KeepNodes gives the servers of a fresh catalogue their routes too; the
// ones routed already stay until the tunnel goes down.
func (s *System) KeepNodes(nodes []netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.down {
		return
	}
	seen := map[netip.Addr]bool{}
	for _, a := range s.nodes {
		seen[a] = true
	}
	for _, a := range nodes {
		if a = a.Unmap(); !seen[a] {
			seen[a] = true
			s.nodes = append(s.nodes, a)
		}
	}
	n := len(s.state.Hosts)
	s.routeServers(s.nodes)
	if len(s.state.Hosts) != n {
		s.save()
	}
}
