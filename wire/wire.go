package wire

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"time"
)

// Target is the destination the app asked for.
type Target struct {
	Host string
	Port int
}

func (t Target) String() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// Meter receives the byte-level events a flow produces. The switchboard turns
// them into a receipt; wires never interpret them.
type Meter interface {
	// Up is called with every chunk about to be sent upstream (the prelude the
	// caller passed to Run is not reported again).
	Up(p []byte)
	// Down is called with every chunk that arrived downstream, before it is
	// written to the app. The meter must not keep or modify p.
	Down(p []byte)
}

// Outcome says how a flow ended.
type Outcome int

const (
	OutcomeRemoteFin Outcome = iota // the remote side finished first
	OutcomeClientFin                // the app finished first and the remote drained
	OutcomeError                    // the transport failed
	OutcomeCanceled                 // the caller canceled the context
)

func (o Outcome) String() string {
	switch o {
	case OutcomeRemoteFin:
		return "remote_fin"
	case OutcomeClientFin:
		return "client_fin"
	case OutcomeError:
		return "error"
	}
	return "canceled"
}

// ErrWireDead is returned by Run when the long-lived transport session behind a
// wire turned out to be dead (the caller should count it as a wire failure).
var ErrWireDead = errors.New("wire: transport session is dead")

// ErrFirstByteLate is the cause (context.Cause) the caller cancels Run's
// context with when no first byte came in time, to tell it from a flow the app
// or a sweep gave up.
var ErrFirstByteLate = errors.New("wire: no first byte in time")

// Session is one established outer transport, ready to carry exactly one flow.
type Session interface {
	// Run sends the proxy request for target, forwards prelude, then pumps
	// bytes between up/down and the remote until one side finishes. up is
	// closed by the caller when the app has nothing more to send.
	Run(ctx context.Context, target Target, prelude []byte, up <-chan []byte, down io.Writer, m Meter) (Outcome, error)
	Close() error
}

// Wire carries flows to one server over one transport. It holds no opinion
// about when it should be used.
type Wire interface {
	ID() string
	Spec() PathSpec
	// NeedsHandshake reports whether the next Dial performs a fresh TLS/QUIC
	// handshake (the caller paces those).
	NeedsHandshake() bool
	Dial(ctx context.Context) (Session, error)
	Close() error
}

// Refresher is a wire that rides its flows on one shared connection (gRPC,
// XHTTP, kilvater). Refresh stops new flows from riding the current one if it
// was made before t, as it may have died in silence since (a NAT that forgot
// it, a network the phone left): the next flow dials a fresh connection, and
// the flows already on the old one finish there if it is alive.
type Refresher interface {
	Refresh(t time.Time)
}

// NetChanger is a wire that keeps what it learnt of its network beyond its
// connections (a bond: which leg answers a UDP stream). NetChanged tells it
// the device is on another network, or back on its own after being cut off,
// since at: the time its paths are refreshed to (Refresher).
type NetChanger interface {
	NetChanged(at time.Time)
}

// ConnEnd says how a connection shared by a wire's flows ended.
type ConnEnd int

const (
	ConnEndOurs  ConnEnd = iota // let go by us: rotated, left idle, closed with the wire
	ConnEndFin                  // closed by the far side
	ConnEndReset                // broken: a reset, a transport error
	ConnEndDead                 // silent: a PING was never answered
)

// PacedWire is a wire whose handshakes take turns by server name (hsgate.go).
// HandshakeHeld reports that a dial needing a handshake would be refused
// with ErrHandshakePaced right now, so the caller need not queue for it.
type PacedWire interface {
	HandshakeHeld() bool
}

// ConnWatcher is a wire that rides its flows on shared connections and can
// tell how each of them ended: with how many bytes carried, both ways, and
// when it was made. WatchConns is called once, before the wire's first flow;
// f runs on the connection's own goroutines and must not block.
type ConnWatcher interface {
	WatchConns(f func(end ConnEnd, bytes int64, made time.Time))
}

// PacketSession carries the UDP datagrams of one app socket over a path.
type PacketSession interface {
	// WritePacket sends one datagram to target. One writer at a time.
	WritePacket(p []byte, target Target) error
	// ReadPacket returns the next datagram and the address it came from (a
	// zero Target when the path does not say). One reader at a time; it
	// fails once the session is closed or the path drops it.
	ReadPacket() ([]byte, Target, error)
	Close() error
}

// PacketWire is a wire that can also carry UDP.
type PacketWire interface {
	// DialPacket opens a UDP association over the path.
	DialPacket(ctx context.Context) (PacketSession, error)
}

// DatagramWire is a PacketWire that carries each datagram as a datagram of
// its own (QUIC), not as a record in a stream: one lost packet does not hold
// back the ones after it.
type DatagramWire interface {
	// DatagramsReady reports that an association opened now would ride a
	// connection that is up and delivered bytes a moment ago: no dial to wait
	// for, and the path is proven to pass.
	DatagramsReady() bool
}

// Build makes a wire for a parsed path.
func Build(spec PathSpec) (Wire, error) {
	switch spec.Kind {
	case KindVLESS:
		return newVLESS(spec)
	case KindTrojan:
		return newTrojan(spec)
	case KindVMess:
		return newVMess(spec)
	case KindHysteria2:
		return newHysteria(spec)
	case KindOlcRTC:
		return newHosted(spec), nil
	case KindKilvater:
		return newKilvater(spec)
	case KindBond:
		return newBond(spec)
	case KindShadowsocks:
		return newShadowsocks(spec)
	}
	return nil, errors.New("wire: unsupported kind " + string(spec.Kind))
}
