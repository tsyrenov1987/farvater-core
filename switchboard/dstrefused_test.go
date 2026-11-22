package switchboard

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/tsyrenov1987/farvater-core/catalogue"
	"github.com/tsyrenov1987/farvater-core/wire"
)

// refuseWire's node answers every flow that it cannot reach the target.
type refuseWire struct {
	id    string
	dials int
}

func (w *refuseWire) ID() string           { return w.id }
func (w *refuseWire) Spec() wire.PathSpec  { return wire.PathSpec{ID: w.id} }
func (w *refuseWire) NeedsHandshake() bool { return false }
func (w *refuseWire) Close() error         { return nil }
func (w *refuseWire) Dial(context.Context) (wire.Session, error) {
	w.dials++
	return refuseSession{}, nil
}

type refuseSession struct{}

func (refuseSession) Run(context.Context, wire.Target, []byte, <-chan []byte, io.Writer, wire.Meter) (wire.Outcome, error) {
	return wire.OutcomeRemoteFin, wire.ErrTargetUnreachable
}
func (refuseSession) Close() error { return nil }

// 22.11: de4 has no IPv6, and its node answered every v6 target "unreachable".
// The flow ended there, though the other path reaches v6. A refusal before
// any byte now sends the flow on to the next path.
func TestAFlowTheNodeCannotReachGoesToTheNextPath(t *testing.T) {
	cat, err := catalogue.Parse([]byte(
		"vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1?security=tls&sni=a.example.com&type=tcp#a\n" +
			"vless://00000000-0000-0000-0000-000000000000@127.0.0.2:1?security=tls&sni=b.example.com&type=tcp#b"))
	if err != nil {
		t.Fatal(err)
	}
	for _, refusing := range []int{0, 1} {
		s, err := New(DefaultConfig(), cat)
		if err != nil {
			t.Fatal(err)
		}
		paths := s.Paths()
		rw := &refuseWire{id: paths[refusing]}
		s.wires[paths[refusing]] = rw
		s.wires[paths[1-refusing]] = &streamWire{id: paths[1-refusing], n: 100}
		served := 0
		for i := 0; i < 10; i++ {
			app, client := net.Pipe()
			f := &flow{s: s, client: client, target: wire.Target{Host: "2001:67c:4e8:f004::a", Port: 443}, up: make(chan []byte), done: make(chan struct{})}
			ctx, cancel := context.WithCancel(context.Background())
			go f.serve(ctx)
			app.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.ReadFull(app, make([]byte, 100)); err == nil {
				served++
			}
			cancel()
			app.Close()
			<-f.done
		}
		if served != 10 {
			t.Fatalf("%d of 10 flows carried with %s refusing the target and %s reaching it", served, paths[refusing], paths[1-refusing])
		}
	}
}
