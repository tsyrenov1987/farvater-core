package desktop

import (
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

// Programs around the tunnel ("Программы мимо VPN", Windows): every
// connection a listed program opens goes straight to the network from the
// core, as a listed site's does (switchboard Config.Direct), whatever site it
// is for: a game's own servers, a launcher, a torrent client. The tunnel
// still carries the packets to the core; the core asks the system which
// program owns the socket (apps_windows.go) and dials the destination itself
// over the physical interface (wire.SocketControl), so the site sees the
// machine's own address. Elsewhere the owner is never known and the list
// does nothing.

// AppNames reads the programs a person lists, one or many per line,
// separated by commas, semicolons or line breaks, as typed, pasted or
// picked: "C:\Games\Steam\steam.exe", "Steam.exe" and "steam" all become
// "steam.exe". A program is matched by its file name, so an update that
// moves it keeps it listed. Each name is kept once, in the order given.
// Never nil.
func AppNames(input string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(input, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t'
	}) {
		if n := appName(f); n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

func appName(s string) string {
	s = strings.Trim(strings.TrimSpace(s), `"'`)
	if i := strings.LastIndexAny(s, `\/`); i >= 0 {
		s = s[i+1:]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || strings.ContainsAny(s, `:*?"<>|`) {
		return ""
	}
	if filepath.Ext(s) == "" {
		s += ".exe"
	}
	return s
}

var (
	apps     atomic.Pointer[map[string]bool]
	appsSeen sync.Map // program name → logged once that it goes around
)

// SetApps replaces the list of programs around the tunnel (AppNames). A
// running engine takes it for the next connection; nothing reconnects and
// connections already open finish as they began.
func SetApps(names []string) {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		if n = appName(n); n != "" {
			m[n] = true
		}
	}
	apps.Store(&m)
}

const (
	protoTCP = 6
	protoUDP = 17
)

// bypassed reports the listed program that owns the app socket at local
// (the tunnel side of its flow), if any. The system is asked only while the
// list has something in it.
func bypassed(proto int, local netip.AddrPort) (string, bool) {
	m := apps.Load()
	if m == nil || len(*m) == 0 {
		return "", false
	}
	exe := ownerOf(proto, local)
	return exe, exe != "" && (*m)[exe]
}

// findPID reads a table as the system lays it out: a count, then the rows,
// each with the local address at byte off (a TCP row starts with the
// connection's state, a UDP row with the address), the port in network order
// right after it, and the owning process last.
func findPID(buf []byte, size, off int, local netip.AddrPort, wildcard bool) uint32 {
	want, port := local.Addr().As4(), local.Port()
	count := int(binary.LittleEndian.Uint32(buf))
	var fallback uint32
	for i := range count {
		at := 4 + i*size
		if at+size > len(buf) {
			break
		}
		row := buf[at : at+size]
		if binary.BigEndian.Uint16(row[off+4:off+6]) != port {
			continue
		}
		pid := binary.LittleEndian.Uint32(row[size-4:])
		switch [4]byte(row[off : off+4]) {
		case want:
			return pid
		case [4]byte{}:
			if wildcard {
				fallback = pid
			}
		}
	}
	return fallback
}
