package desktop

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNativeAppOwner: the system's tables name this test's own process as
// the owner of a TCP connection and of a bound UDP socket.
func TestNativeAppOwner(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want := strings.ToLower(filepath.Base(exe))
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	local := c.LocalAddr().(*net.TCPAddr).AddrPort()
	if pid := tablePID(procTCPTable, tcpTableOwnerPIDAll, 24, 4, local, false); pid != uint32(os.Getpid()) {
		t.Fatalf("tcp table: pid %d for %v, want %d", pid, local, os.Getpid())
	}
	if got := systemOwner(protoTCP, local); got != want {
		t.Fatalf("tcp owner %q, want %q", got, want)
	}
	u, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	ap := u.LocalAddr().(*net.UDPAddr).AddrPort()
	if got := systemOwner(protoUDP, netipAddrPortTun(ap.Port())); got != want {
		t.Fatalf("udp owner (0.0.0.0:%d) %q, want %q", ap.Port(), got, want)
	}
}

func netipAddrPortTun(port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(TunAddr), port)
}
