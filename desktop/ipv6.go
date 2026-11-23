package desktop

import "net/netip"

// isGlobal6 is an internet IPv6 address (2000::/3): link-local and unique
// local addresses (fe80::/10, fc00::/7) reach no further than the network.
func isGlobal6(ip netip.Addr) bool {
	return ip.Is6() && !ip.Is4In6() && netip.MustParsePrefix("2000::/3").Contains(ip)
}
