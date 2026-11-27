package desktop

import (
	"bufio"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func TestAppNames(t *testing.T) {
	got := AppNames("C:\\Games\\Steam\\steam.exe\n\"D:\\x y\\Game.EXE\"; steam, discord\r\n  qbittorrent.exe , ,bad:name.exe\ntool.bin")
	want := []string{"steam.exe", "game.exe", "discord.exe", "qbittorrent.exe", "tool.bin"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if AppNames("") == nil {
		t.Fatal("nil for an empty list")
	}
}

// TestFindPID reads tables laid out as GetExtendedTcpTable/UdpTable lay them
// out: a count, then rows with the address and port in network order and the
// process id last.
func TestFindPID(t *testing.T) {
	row := func(size int, addr string, port uint16, pid uint32) []byte {
		b := make([]byte, size)
		off := 0
		if size == 24 { // MIB_TCPROW_OWNER_PID: the state comes first
			off = 4
			binary.LittleEndian.PutUint32(b, 5)            // ESTABLISHED
			binary.BigEndian.PutUint16(b[off+12:], port+1) // a remote port that must not match
		}
		a := netip.MustParseAddr(addr).As4()
		copy(b[off:], a[:])
		binary.BigEndian.PutUint16(b[off+4:], port)
		binary.LittleEndian.PutUint32(b[size-4:], pid)
		return b
	}
	table := func(size int, rows ...[]byte) []byte {
		b := binary.LittleEndian.AppendUint32(nil, uint32(len(rows)))
		for _, r := range rows {
			b = append(b, r...)
		}
		return b
	}
	tun := netip.AddrPortFrom(netip.MustParseAddr(TunAddr), 50123)
	tcp := table(24, row(24, "192.168.1.5", 50123, 11), row(24, TunAddr, 50124, 12), row(24, TunAddr, 50123, 13))
	if p := findPID(tcp, 24, 4, tun, false); p != 13 {
		t.Fatalf("tcp: pid %d", p)
	}
	udp := table(12, row(12, "0.0.0.0", 50123, 21), row(12, "192.168.1.5", 50123, 22))
	if p := findPID(udp, 12, 0, tun, true); p != 21 {
		t.Fatalf("udp wildcard: pid %d", p)
	}
	if p := findPID(udp, 12, 0, tun, false); p != 0 {
		t.Fatalf("wildcard matched without leave: pid %d", p)
	}
	if p := findPID(table(12, row(12, TunAddr, 50123, 31))[:10], 12, 0, tun, true); p != 0 {
		t.Fatalf("cut table: pid %d", p)
	}
}

// TestEngineAppsAroundTheTunnel: a listed program's TCP and UDP flows reach
// the destination from the core itself, the switchboard never asked; another
// program's flow goes to the switchboard as before; with no list the system is
// never asked who owns a socket.
func TestEngineAppsAroundTheTunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	owner := "game.exe"
	var asked atomic.Int32
	old := ownerOf
	ownerOf = func(int, netip.AddrPort) string { asked.Add(1); return owner }
	defer func() { ownerOf = old; SetApps(nil) }()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				c.Write([]byte("site " + line))
			}()
		}
	}()
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := uc.ReadFromUDP(b)
			if err != nil {
				return
			}
			uc.WriteToUDP(append([]byte("udp "), b[:n]...), from)
		}
	}()

	far := netip.MustParseAddr("192.0.2.7") // the destination the program asks for
	var dialed atomic.Value
	oldDial := dialAround
	dialAround = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed.Store(network + " " + address)
		var d net.Dialer
		if network == "udp" {
			return d.DialContext(ctx, network, uc.LocalAddr().String())
		}
		return d.DialContext(ctx, network, ln.Addr().String())
	}
	defer func() { dialAround = oldDial }()

	o := newOS(t, ctx)
	got := make(chan string, 8)
	if _, err := Start(ctx, o, fakeSwitchboard(t, got), "u", "p", t.Logf); err != nil {
		t.Fatal(err)
	}
	lo := tcpip.AddrFromSlice(far.AsSlice())
	tcpLine := func() string {
		c, err := gonet.DialContextTCP(ctx, o.st, tcpip.FullAddress{NIC: 1, Addr: lo, Port: 7000}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal("dial:", err)
		}
		defer c.Close()
		c.Write([]byte("hello\n"))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return line
	}

	// No list: the switchboard carries it and nobody asks the system.
	if l := tcpLine(); l[:5] == "site " {
		t.Fatalf("went around with no list: %q", l)
	}
	<-got
	if asked.Load() != 0 {
		t.Fatal("owner asked with no list")
	}

	SetApps(AppNames("C:\\Games\\Game.exe"))
	if l := tcpLine(); l != "site hello\n" {
		t.Fatalf("listed program: %q", l)
	}
	if d := dialed.Load(); d != "tcp 192.0.2.7:7000" {
		t.Fatalf("dialed %v", d)
	}
	d, err := gonet.DialUDP(o.st, nil, &tcpip.FullAddress{NIC: 1, Addr: lo, Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.SetDeadline(time.Now().Add(5 * time.Second))
	d.Write([]byte("ping"))
	b := make([]byte, 64)
	n, err := d.Read(b)
	if err != nil || string(b[:n]) != "udp ping" {
		t.Fatalf("udp: %q %v", b[:n], err)
	}
	if d := dialed.Load(); d != "udp 192.0.2.7:443" { // QUIC: carried for a listed program
		t.Fatalf("dialed %v", d)
	}
	select {
	case g := <-got:
		t.Fatalf("switchboard asked for %s", g)
	default:
	}

	owner = "browser.exe"
	if l := tcpLine(); l[:5] == "site " {
		t.Fatalf("unlisted program went around: %q", l)
	}
	<-got
}
