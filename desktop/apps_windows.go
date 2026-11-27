package desktop

import (
	"net/netip"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The program behind a flow: the system's TCP and UDP tables name the
// process that owns each socket (GetExtendedTcpTable/GetExtendedUdpTable,
// the tables netstat -ano prints), and the process's image gives its file
// name. An app's socket into the tunnel has the tunnel's address as its own
// (TunAddr) and the port the flow came from; an unconnected UDP socket is
// bound to 0.0.0.0. The service runs as LocalSystem, so it can read any
// process's image name.

var (
	procTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procUDPTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	tcpTableOwnerPIDAll = 5 // TCP_TABLE_OWNER_PID_ALL
	udpTableOwnerPID    = 1 // UDP_TABLE_OWNER_PID
	errBufferTooSmall   = 122
)

// ownerOf is swapped out by the engine's tests.
var ownerOf = systemOwner

// systemOwner names the program (lower-case file name) that owns the socket at
// local, or "" when it cannot be told.
func systemOwner(proto int, local netip.AddrPort) string {
	if !local.Addr().Is4() {
		return ""
	}
	var pid uint32
	switch proto {
	case protoTCP:
		pid = tablePID(procTCPTable, tcpTableOwnerPIDAll, 24, 4, local, false)
	case protoUDP:
		pid = tablePID(procUDPTable, udpTableOwnerPID, 12, 0, local, true)
	}
	if pid == 0 {
		return ""
	}
	return pidName(pid)
}

// tablePID finds local in one IPv4 owner table: MIB_TCPROW_OWNER_PID (state,
// local address and port, remote address and port, process; 24 bytes) or
// MIB_UDPROW_OWNER_PID (local address and port, process; 12 bytes);
// wildcard lets a socket bound to 0.0.0.0 match.
func tablePID(proc *windows.LazyProc, class uintptr, size, off int, local netip.AddrPort, wildcard bool) uint32 {
	if proc.Find() != nil {
		return 0
	}
	n := uint32(64 << 10)
	for range 4 {
		buf := make([]byte, n)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, windows.AF_INET, class, 0)
		if r == errBufferTooSmall {
			n += 16 << 10 // the table grows between the two calls
			continue
		}
		if r != 0 || len(buf) < 4 {
			return 0
		}
		return findPID(buf, size, off, local, wildcard)
	}
	return 0
}

type pidEntry struct {
	name string
	at   time.Time
}

var (
	pidMu    sync.Mutex
	pidCache = map[uint32]pidEntry{}
)

// pidName is the process's file name, kept a few seconds: a game opens many
// flows at once, and a process id is not handed out again that soon.
func pidName(pid uint32) string {
	now := time.Now()
	pidMu.Lock()
	if e, ok := pidCache[pid]; ok && now.Sub(e.at) < 10*time.Second {
		pidMu.Unlock()
		return e.name
	}
	pidMu.Unlock()
	name := ""
	if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid); err == nil {
		buf := make([]uint16, windows.MAX_LONG_PATH)
		n := uint32(len(buf))
		if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
			p := windows.UTF16ToString(buf[:n])
			name = strings.ToLower(p[strings.LastIndexAny(p, `\/`)+1:])
		}
		windows.CloseHandle(h)
	}
	pidMu.Lock()
	if len(pidCache) > 512 {
		for k, e := range pidCache {
			if now.Sub(e.at) >= 10*time.Second {
				delete(pidCache, k)
			}
		}
	}
	pidCache[pid] = pidEntry{name, now}
	pidMu.Unlock()
	return name
}
