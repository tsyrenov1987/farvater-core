package desktop

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func TestOnlySites(t *testing.T) {
	l := &onlyList{sites: []string{"example.com", "192.0.2.7"}}
	for host, want := range map[string]bool{
		"example.com": true, "www.Example.com.": true, "notexample.com": false,
		"192.0.2.7": true, "192.0.2.8": false, "::ffff:192.0.2.7": true, "ya.ru": false,
	} {
		if l.site(host) != want {
			t.Errorf("site(%q) = %v", host, !want)
		}
	}
	SetOnly(true, nil, nil)
	if only.Load() != nil {
		t.Fatal("on with both lists empty must change nothing")
	}
	SetOnly(false, []string{"example.com"}, nil)
	if only.Load() != nil {
		t.Fatal("off kept a list")
	}

	// Where no one can say whose a connection is, programs alone turn nothing on.
	oldKnown := programsKnown
	defer func() { programsKnown = oldKnown; SetOnly(false, nil, nil) }()
	programsKnown = false
	SetOnly(true, nil, []string{"telegram.exe"})
	if only.Load() != nil {
		t.Fatal("programs nobody can match sent everything around")
	}

	// A name not on the list goes around only with the network's DNS known.
	oldDNS := networkDNS.Load()
	defer networkDNS.Store(oldDNS)
	SetOnly(true, []string{"example.com"}, nil)
	networkDNS.Store(&[]netip.Addr{})
	if _, direct, _ := outsideOnly(0, netip.AddrPort{}, "ya.ru"); direct {
		t.Fatal("a name went around with no DNS to look it up")
	}
	if _, direct, _ := outsideOnly(0, netip.AddrPort{}, "192.0.2.8"); !direct {
		t.Fatal("an address needs no DNS")
	}
	networkDNS.Store(&[]netip.Addr{netip.MustParseAddr("192.0.2.53")})
	if _, direct, _ := outsideOnly(0, netip.AddrPort{}, "ya.ru"); !direct {
		t.Fatal("with the network's DNS a name goes around")
	}
}

// Under «only the chosen» a listed site or program goes over the paths and
// everything else straight to the network, QUIC too; off, the lists around
// the tunnel decide again.
func TestEngineOnlyChosen(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	owner := "browser.exe"
	old := ownerOf
	ownerOf = func(int, netip.AddrPort) string { return owner }
	oldKnown := programsKnown
	programsKnown = true
	defer func() { ownerOf = old; programsKnown = oldKnown; SetOnly(false, nil, nil); SetApps(nil) }()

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
	line := func(ip string) string {
		a := netip.MustParseAddr(ip)
		c, err := gonet.DialContextTCP(ctx, o.st, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(a.AsSlice()), Port: 7000}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal("dial:", err)
		}
		defer c.Close()
		c.Write([]byte("hello\n"))
		l, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	paths := func(ip string) {
		t.Helper()
		if l := line(ip); l[:5] == "site " {
			t.Fatalf("%s went straight out: %q", ip, l)
		}
		<-got
	}
	straight := func(ip string) {
		t.Helper()
		if l := line(ip); l != "site hello\n" {
			t.Fatalf("%s: %q", ip, l)
		}
		if d := dialed.Load(); d != "tcp "+ip+":7000" {
			t.Fatalf("dialed %v", d)
		}
	}

	SetOnly(true, []string{"192.0.2.7"}, []string{"Telegram"})
	paths("192.0.2.7")    // a listed site
	straight("192.0.2.8") // anything else
	owner = "telegram.exe"
	paths("192.0.2.8") // a listed program, whatever site
	owner = ""
	paths("192.0.2.8") // whose it is unknown: kept on the paths
	owner = "browser.exe"

	// QUIC of an unlisted site goes straight out rather than being refused.
	d, err := gonet.DialUDP(o.st, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(netip.MustParseAddr("192.0.2.8").AsSlice()), Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.SetDeadline(time.Now().Add(5 * time.Second))
	d.Write([]byte("ping"))
	b := make([]byte, 64)
	if n, err := d.Read(b); err != nil || string(b[:n]) != "udp ping" {
		t.Fatalf("udp: %q %v", b[:n], err)
	}

	// The lists around the tunnel say nothing while the mode is on...
	SetApps(AppNames("browser.exe"))
	paths("192.0.2.7")
	// ...and decide again once it is off.
	SetOnly(false, nil, nil)
	straight("192.0.2.7")
	SetApps(nil)
	paths("192.0.2.8")
	select {
	case g := <-got:
		t.Fatalf("switchboard asked for %s", g)
	default:
	}
}
