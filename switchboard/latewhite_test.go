package switchboard

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tsyrenov1987/farvater-core/catalogue"
	"github.com/tsyrenov1987/farvater-core/wire"
)

// failWire's dials fail at once (an allow list resets the handshake).
type failWire struct{ id string }

func (w *failWire) ID() string           { return w.id }
func (w *failWire) Spec() wire.PathSpec  { return wire.PathSpec{ID: w.id} }
func (w *failWire) NeedsHandshake() bool { return false }
func (w *failWire) Close() error         { return nil }
func (w *failWire) Dial(context.Context) (wire.Session, error) {
	return nil, errors.New("reset")
}

// lateBoard is a mobile network with paths a and b and an allow-listed w.
func lateBoard(t *testing.T) *Switchboard {
	t.Helper()
	cat, err := catalogue.Parse([]byte("vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1?security=tls&sni=a.example.com&type=tcp#a\n" +
		"vless://00000000-0000-0000-0000-000000000000@127.0.0.2:1?security=tls&sni=b.example.com&type=tcp#b\n" +
		"#white\nvless://00000000-0000-0000-0000-000000000000@127.0.0.3:1?security=tls&sni=w.example.com&type=tcp#w"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Ctx = "cell"
	s, err := New(cfg, cat)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Allow-lists come on under the leader: a flow's two dials hang, and the
// white path its decision did not name joins the race when a third dial
// comes due, not after the dials time out. The order handed back has it, for
// the flow's retries.
func TestAFlowWhoseDialsHangGetsTheWhitePathLate(t *testing.T) {
	s := lateBoard(t)
	s.wires["a"], s.wires["b"] = &hangWire{id: "a"}, &hangWire{id: "b"}
	s.wires["w"] = &streamWire{id: "w", n: 100}
	start := time.Now()
	f := &flow{s: s}
	sess, a, order, err := f.dialRace(context.Background(), []string{"a", "b"}, 50, false)
	if err != nil || a.path != "w" {
		t.Fatalf("dials a b hang: %v over %v, want the white path w", err, a)
	}
	sess.Close()
	if d := time.Since(start); d < 100*time.Millisecond || d > 2*time.Second {
		t.Fatalf("the white path came up after %v, want at the third stagger (100 ms)", d)
	}
	if len(order) != 3 || order[2] != "w" {
		t.Fatalf("order handed back %v, want a b w", order)
	}
}

// Both dials fail at once: the white path is dialed then, instead of the flow
// closing with no path connected.
func TestAFlowWhoseDialsFailGetsTheWhitePath(t *testing.T) {
	s := lateBoard(t)
	s.wires["a"], s.wires["b"] = &failWire{id: "a"}, &failWire{id: "b"}
	s.wires["w"] = &streamWire{id: "w", n: 100}
	f := &flow{s: s}
	sess, a, _, err := f.dialRace(context.Background(), []string{"a", "b"}, 5000, false)
	if err != nil || a.path != "w" {
		t.Fatalf("dials a b failed: %v over %v, want the white path w", err, a)
	}
	sess.Close()
}

// A sweep's probe goes over its path or not at all, and a race with a white
// path in it already gets no other.
func TestNoLateWhiteForAProbeOrARaceWithOne(t *testing.T) {
	s := lateBoard(t)
	s.wires["a"], s.wires["b"] = &failWire{id: "a"}, &failWire{id: "b"}
	s.wires["w"] = &streamWire{id: "w", n: 100}
	f := &flow{s: s, pin: "a"}
	if _, a, order, err := f.dialRace(context.Background(), []string{"a"}, 50, true); err == nil || len(order) != 1 {
		t.Fatalf("probe of a: %v over %v, order %v; want it to fail on a alone", err, a, order)
	}
	s.wires["w"] = &failWire{id: "w"}
	s.wires["c"] = &streamWire{id: "c", n: 100}
	f = &flow{s: s}
	if _, _, order, err := f.dialRace(context.Background(), []string{"a", "w"}, 50, false); err == nil || len(order) != 2 {
		t.Fatalf("race a w: %v, order %v; want no third dial", err, order)
	}
}
