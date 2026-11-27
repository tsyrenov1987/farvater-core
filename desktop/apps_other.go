//go:build !windows

package desktop

import "net/netip"

// ownerOf is never known here: the list of programs is a Windows feature.
var ownerOf = func(int, netip.AddrPort) string { return "" }
