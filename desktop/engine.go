// Package desktop runs Farvater on a computer: a system tunnel (utun on macOS,
// Wintun on Windows) whose packets a user-space TCP/IP stack (gVisor) turns
// into connections, handed to the switchboard in process. Nothing listens on a
// local proxy port another program could find or use; the core's own sockets
// are pinned to the physical interface (wire.SocketControl), every other
// packet of the machine — IPv4 and IPv6 — takes the tunnel.
package desktop

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/tsyrenov1987/farvater-core/wire"
)

// Addresses inside the tunnel. The system's DNS server is DNSAddr: queries never
// leave the machine, names resolve at the exit (or on the device's own network
// for a Russian site), as on the phones (hev's mapped DNS).
const (
	TunAddr  = "198.18.0.1"
	DNSAddr  = "198.18.0.2"
	TunAddr6 = "fdfa::1"
	MTU      = 1500
)

// Packets is the tunnel device: one IP packet per call.
type Packets interface {
	ReadPacket(b []byte) (int, error)
	WritePacket(b []byte) error
}

// Conns opens one SOCKS5 conversation with the switchboard
// (switchboard.ServeConn on the far end of a pipe).
type Conns func(ctx context.Context, c net.Conn)

// Engine is a running stack.
type Engine struct {
	ctx        context.Context
	serve      Conns
	user, pass string
	st         *stack.Stack
	ep         *channel.Endpoint
	dns        *mapDNS
	logf       func(string, ...any)
}

// Start brings the stack up on dev until ctx ends.
func Start(ctx context.Context, dev Packets, serve Conns, user, pass string, logf func(string, ...any)) (*Engine, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(1024, MTU, "")
	if err := st.CreateNIC(1, ep); err != nil {
		return nil, errors.New(err.String())
	}
	st.SetPromiscuousMode(1, true)
	st.SetSpoofing(1, true)
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	sack := tcpip.TCPSACKEnabled(true)
	st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	e := &Engine{ctx: ctx, serve: serve, user: user, pass: pass, st: st, ep: ep, dns: newMapDNS(), logf: logf}
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(st, 0, 4096, e.onTCP).HandlePacket)
	st.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(st, e.onUDP).HandlePacket)
	go e.inbound(dev)
	go e.outbound(dev)
	go func() {
		<-ctx.Done()
		ep.Close()
		st.Close()
	}()
	flushDNS() // the tunnel answers names now: forget the network's
	return e, nil
}

func (e *Engine) inbound(dev Packets) {
	buf := make([]byte, 65535)
	for e.ctx.Err() == nil {
		n, err := dev.ReadPacket(buf)
		if err != nil {
			if e.ctx.Err() == nil {
				e.logf("tun read: %v", err)
				time.Sleep(50 * time.Millisecond)
			}
			continue
		}
		if n < 1 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch buf[0] >> 4 {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), buf[:n]...))})
		e.ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
}

func (e *Engine) outbound(dev Packets) {
	for {
		pkt := e.ep.ReadContext(e.ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		_ = dev.WritePacket(v.AsSlice())
		v.Release()
		pkt.DecRef()
	}
}

func addrOf(a tcpip.Address) netip.Addr {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return ip.Unmap()
}

// target is what the switchboard is asked for: the name behind a mapped
// address, or the address. ok is false for a mapped address nobody holds any
// more (an app that kept an answer past its life): such a flow is refused.
func (e *Engine) target(ip netip.Addr) (host string, name, ok bool) {
	if n, found := e.dns.name(ip); found {
		return n, true, true
	}
	if mapped.Contains(ip) {
		return "", false, false
	}
	return ip.String(), false, true
}

// onTCP takes an app's TCP connection. IPv6 is refused at once (no AAAA is
// ever answered, so only an app with an address of its own tries it, and it
// falls back to IPv4): an exit's IPv6 can be placed in a different country.
func (e *Engine) onTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dst := addrOf(id.LocalAddress)
	host, _, ok := e.target(dst)
	if !dst.Is4() || !ok {
		r.Complete(true)
		return
	}
	if exe, yes := e.around(protoTCP, id, host); yes {
		go e.bypassTCP(r, exe, host, id.LocalPort)
		return
	}
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	c := gonet.NewTCPConn(&wq, ep)
	go e.serveTCP(c, host, id.LocalPort)
}

func (e *Engine) serveTCP(c net.Conn, host string, port uint16) {
	s, err := e.open(socksConnect, host, port)
	if err != nil {
		e.logf("tcp %s:%d: %v", host, port, err)
		c.Close()
		return
	}
	relay(c, s)
}

func (e *Engine) onUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dst := addrOf(id.LocalAddress)
	if !dst.Is4() {
		return true // dropped: see onTCP
	}
	isDNS := dst == dnsAddr && id.LocalPort == 53
	host, name, ok := "", false, true
	exe, around := "", false
	if !isDNS {
		if host, name, ok = e.target(dst); !ok {
			return true
		}
		// A listed program's datagrams go straight out, QUIC too: no path carries them.
		if exe, around = e.around(protoUDP, id, host); !around && id.LocalPort == 443 {
			return true // QUIC: refused, apps fall back to TCP (the switchboard would refuse it too)
		}
	}
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return true
	}
	c := gonet.NewUDPConn(&wq, ep)
	if around {
		go e.bypassUDP(c, exe, host, id.LocalPort)
	} else if isDNS {
		go e.serveDNS(c)
	} else {
		go e.serveUDP(c, host, name, id.LocalPort)
	}
	return true
}

// around reports whether the flow id, for host, goes straight to the
// network: it comes from a listed program (apps.go), or «only the chosen»
// is on and neither its program nor host is chosen (only.go).
// DNS stays in the tunnel: a program that asks a server of its own on port 53
// would meet the firewall rule that keeps names off the network
// (blockOtherDNS), and its names are answered inside the tunnel anyway.
func (e *Engine) around(proto int, id stack.TransportEndpointID, host string) (string, bool) {
	if id.LocalPort == 53 {
		return "", false
	}
	local := netip.AddrPortFrom(addrOf(id.RemoteAddress), id.RemotePort)
	if exe, direct, on := outsideOnly(proto, local, host); on {
		return exe, direct
	}
	exe, yes := bypassed(proto, local)
	if yes {
		if _, seen := appsSeen.LoadOrStore(exe, true); !seen {
			e.logf("app %s: around the tunnel", exe)
		}
	}
	return exe, yes
}

// aroundWho names in the log who went around: the program, or «only» for a
// connection the «only the chosen» mode sent out.
func aroundWho(exe string) string {
	if exe == "" {
		return "(only)"
	}
	return exe
}

// bypassTCP dials a listed program's destination over the physical interface
// and only then answers the program's handshake: a destination the network
// cannot reach is refused, as it would be without Farvater, and never goes
// over the paths (the person asked for this program to stay off them).
func (e *Engine) bypassTCP(r *tcp.ForwarderRequest, exe, host string, port uint16) {
	s, err := dialAround(e.ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		e.logf("app %s: %s:%d: %v", aroundWho(exe), host, port, err)
		r.Complete(true)
		return
	}
	var wq waiter.Queue
	ep, cerr := r.CreateEndpoint(&wq)
	if cerr != nil {
		s.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)
	relayHalf(gonet.NewTCPConn(&wq, ep), s)
}

// bypassUDP carries one program socket's datagrams to one destination over a
// socket of the core's own on the physical interface, until both sides have
// been quiet for udpIdle.
func (e *Engine) bypassUDP(c *gonet.UDPConn, exe, host string, port uint16) {
	defer c.Close()
	s, err := dialAround(e.ctx, "udp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		e.logf("app %s: udp %s:%d: %v", aroundWho(exe), host, port, err)
		return
	}
	defer s.Close()
	var seen atomic.Int64
	seen.Store(time.Now().UnixNano())
	go func() {
		defer c.Close()
		b := make([]byte, 65535)
		for {
			n, err := s.Read(b)
			if err != nil {
				return
			}
			seen.Store(time.Now().UnixNano())
			if _, err := c.Write(b[:n]); err != nil {
				return
			}
		}
	}()
	b := make([]byte, 65535)
	for {
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := c.Read(b)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, seen.Load())) < udpIdle {
				continue
			}
			return
		}
		seen.Store(time.Now().UnixNano())
		if _, err := s.Write(b[:n]); err != nil {
			return
		}
	}
}

const (
	bypassDial = 10 * time.Second
	udpIdle    = 2 * time.Minute
)

// dialAround opens the core's own socket to a listed program's destination,
// on the physical interface; the tests send it elsewhere.
var dialAround = func(ctx context.Context, network, address string) (net.Conn, error) {
	d := wire.NewDialer(bypassDial)
	return d.DialContext(ctx, network, address)
}

// relayHalf copies both ways like relay, but passes a finished upload on as
// a TCP half-close, so a request-then-answer exchange is not cut short.
func relayHalf(app net.Conn, site net.Conn) {
	defer app.Close()
	defer site.Close()
	go func() {
		_, _ = io.Copy(site, app)
		if tc, ok := site.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			site.Close()
		}
	}()
	_, _ = io.Copy(app, site)
}

func (e *Engine) serveDNS(c *gonet.UDPConn) {
	defer c.Close()
	b := make([]byte, 4096)
	for {
		_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
		n, err := c.Read(b)
		if err != nil {
			return
		}
		if out := e.dns.answer(b[:n]); out != nil {
			_, _ = c.Write(out)
		}
	}
}

// serveUDP carries one app socket's datagrams to one destination as a
// switchboard UDP association (the framing hev uses, udp.go in switchboard).
func (e *Engine) serveUDP(c *gonet.UDPConn, host string, name bool, port uint16) {
	defer c.Close()
	s, err := e.open(socksFwdUDP, "0.0.0.0", 0)
	if err != nil {
		return
	}
	defer s.Close()
	addr := socksAddr(host, port)
	var last sync.Mutex
	seen := time.Now()
	touch := func() { last.Lock(); seen = time.Now(); last.Unlock() }
	go func() { // down: frames from the switchboard to the app
		defer c.Close()
		var h [3]byte
		for {
			if _, err := io.ReadFull(s, h[:]); err != nil {
				return
			}
			hl, dl := int(h[2]), int(binary.BigEndian.Uint16(h[:2]))
			if hl < 3 {
				return
			}
			b := make([]byte, hl-3+dl)
			if _, err := io.ReadFull(s, b); err != nil {
				return
			}
			touch()
			if _, err := c.Write(b[hl-3:]); err != nil {
				return
			}
		}
	}()
	b := make([]byte, 65535)
	for {
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, err := c.Read(b)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				last.Lock()
				idle := time.Since(seen)
				last.Unlock()
				if idle < 2*time.Minute {
					continue
				}
			}
			return
		}
		touch()
		f := make([]byte, 3+len(addr)+n)
		binary.BigEndian.PutUint16(f, uint16(n))
		f[2] = byte(3 + len(addr))
		copy(f[3:], addr)
		copy(f[3+len(addr):], b[:n])
		if _, err := s.Write(f); err != nil {
			return
		}
	}
}

const (
	socksConnect = 1
	socksFwdUDP  = 5
)

var (
	dnsAddr = netip.MustParseAddr(DNSAddr)
	mapped  = netip.MustParsePrefix("100.64.0.0/10")
)

// open runs the client side of a SOCKS5 conversation with the switchboard over
// an in-memory pipe and returns the pipe once the switchboard has answered.
func (e *Engine) open(cmd byte, host string, port uint16) (net.Conn, error) {
	return socksOpen(e.ctx, e.serve, e.user, e.pass, cmd, host, port)
}

// Dial opens one connection to host:port through the switchboard.
func Dial(ctx context.Context, serve Conns, user, pass, host string, port uint16) (net.Conn, error) {
	return socksOpen(ctx, serve, user, pass, socksConnect, host, port)
}

func socksOpen(ctx context.Context, serve Conns, user, pass string, cmd byte, host string, port uint16) (net.Conn, error) {
	a, b := net.Pipe()
	go serve(ctx, b)
	_ = a.SetDeadline(time.Now().Add(20 * time.Second))
	fail := func(err error) (net.Conn, error) { a.Close(); return nil, err }
	if _, err := a.Write([]byte{5, 1, 2}); err != nil {
		return fail(err)
	}
	var r [2]byte
	if _, err := io.ReadFull(a, r[:]); err != nil || r[1] != 2 {
		return fail(errors.New("socks: no auth"))
	}
	auth := append([]byte{1, byte(len(user))}, user...)
	auth = append(append(auth, byte(len(pass))), pass...)
	if _, err := a.Write(auth); err != nil {
		return fail(err)
	}
	if _, err := io.ReadFull(a, r[:]); err != nil || r[1] != 0 {
		return fail(errors.New("socks: auth refused"))
	}
	if _, err := a.Write(append([]byte{5, cmd, 0}, socksAddr(host, port)...)); err != nil {
		return fail(err)
	}
	var rep [10]byte // the switchboard always replies with an IPv4 address
	if _, err := io.ReadFull(a, rep[:]); err != nil {
		return fail(err)
	}
	if rep[1] != 0 {
		return fail(errors.New("socks: refused"))
	}
	_ = a.SetDeadline(time.Time{})
	return a, nil
}

// socksAddr is a SOCKS5 address: type, address, port.
func socksAddr(host string, port uint16) []byte {
	var b []byte
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
		a := ip.As4()
		b = append([]byte{1}, a[:]...)
	} else if err == nil {
		a := ip.As16()
		b = append([]byte{4}, a[:]...)
	} else {
		b = append([]byte{3, byte(len(host))}, host...)
	}
	return binary.BigEndian.AppendUint16(b, port)
}

// relay copies both ways and closes both ends when either side is done.
func relay(x, y net.Conn) {
	var once sync.Once
	done := func() { once.Do(func() { x.Close(); y.Close() }) }
	go func() { _, _ = io.Copy(y, x); done() }()
	_, _ = io.Copy(x, y)
	done()
}
