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

// T-08 (аудит 21.11): kilvater lines through Russian doors share one server
// name, and the handshake gate counts by name. After a storm of resets to that
// name every line of it is held for up to a minute. A flow whose leader and
// runner-up are both held was closed at once (the client saw EOF in a few
// milliseconds) while a third path stood ready. It now goes to the brain's
// next escape whose handshake is not held.
func TestAFlowWhoseChosenPathsAreHeldGoesToAnUnheldOne(t *testing.T) {
	cat, err := catalogue.Parse([]byte(
		"vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1?security=tls&sni=a.example.com&type=tcp#a\n" +
			"vless://00000000-0000-0000-0000-000000000000@127.0.0.2:1?security=tls&sni=b.example.com&type=tcp#b\n" +
			"vless://00000000-0000-0000-0000-000000000000@127.0.0.3:1?security=tls&sni=c.example.com&type=tcp#c\n" +
			"vless://00000000-0000-0000-0000-000000000000@127.0.0.4:1?security=tls&sni=d.example.com&type=tcp#d"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(DefaultConfig(), cat)
	if err != nil {
		t.Fatal(err)
	}
	paths := s.Paths()
	open := paths[len(paths)-1]
	held := map[string]*heldWire{}
	for _, id := range paths {
		if id == open {
			s.wires[id] = &streamWire{id: id, n: 100}
			continue
		}
		held[id] = &heldWire{id: id}
		s.wires[id] = held[id]
	}
	served := 0
	for i := 0; i < 20; i++ {
		app, client := net.Pipe()
		f := &flow{s: s, client: client, target: wire.Target{Host: "example.com", Port: 443}, up: make(chan []byte), done: make(chan struct{})}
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
	if served != 20 {
		t.Fatalf("%d of 20 flows carried while %s stood ready behind three held paths", served, open)
	}
	for id, w := range held {
		if w.dials != 0 {
			t.Fatalf("the held wire %s was dialed %d times", id, w.dials)
		}
	}
}
