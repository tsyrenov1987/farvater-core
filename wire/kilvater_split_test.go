package wire

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// splitOnly lets through what a CDN with no POST and no streamed request
// bodies would: GET, HEAD and OPTIONS, nothing with a body. It counts the
// requests so a test can see the uplink went up in pieces.
type splitOnly struct {
	h     http.Handler
	allow string // the extra method the CDN passes ("" none)
	n     atomic.Int64
}

func (s *splitOnly) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.n.Add(1)
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != s.allow {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.h.ServeHTTP(w, r)
}

func splitDial(t *testing.T, h http.Handler) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		c, s := net.Pipe()
		t.Cleanup(func() { s.Close() })
		go (&http2.Server{}).ServeConn(s, &http2.ServeConnOpts{Handler: h})
		return c, nil
	}
}

func TestKilvaterSplitFlow(t *testing.T) {
	for _, mode := range []string{"split", "split-post"} {
		t.Run(mode, func(t *testing.T) {
			key, hexKey := kilTestKey(t)
			edge := &splitOnly{h: kilServerFor(key)}
			if mode == "split-post" {
				edge.allow = http.MethodPost
			}
			spec := kilTestSpec(hexKey)
			spec.Mode = mode
			w, err := newKilWire(spec, splitDial(t, edge))
			if err != nil {
				t.Fatal(err)
			}
			defer w.Close()
			// The flow ends as a plain kilvater flow does (canceled, ~2 s on this
			// test's clocks): finish fails the test if it does not end at all.
			flowEchoOver(t, w)()
			if edge.n.Load() < 3 {
				t.Fatalf("%d requests: the uplink did not go up as pieces", edge.n.Load())
			}
		})
	}
}

// A plain kilvater stream (a streamed POST) does not get through the same
// edge: this is the case split mode is for.
func TestKilvaterStreamBlockedBySplitEdge(t *testing.T) {
	key, hexKey := kilTestKey(t)
	w, err := newKilWire(kilTestSpec(hexKey), splitDial(t, &splitOnly{h: kilServerFor(key)}))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	s, err := w.Dial(context.Background())
	if err == nil {
		_, err = s.Run(context.Background(), Target{Host: "127.0.0.1", Port: 9}, nil, make(chan []byte), io.Discard, nopMeter{})
	}
	if err == nil {
		t.Fatal("a streamed POST went through an edge that refuses POST")
	}
}

func TestKilvaterSplitV2Flow(t *testing.T) {
	var master kilvater.Key
	rand.Read(master[:])
	id := kilvater.KeyIDFor(master, []byte("split"))
	k := kilvater.DeriveKey(master, id)
	spec := kilTestSpec(hex.EncodeToString(k[:]))
	spec.KeyID = id.String()
	spec.Mode = "split"
	srv := &kilvater.Server{
		Verifier: kilvater.NewVerifierConfig(kilvater.VerifierConfig{Master: &master}),
		Decoy:    http.HandlerFunc(kilDecoy), AllowPrivate: true}
	w, err := newKilWire(spec, splitDial(t, &splitOnly{h: srv}))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	flowEchoOver(t, w)
}

// The bytes of a split flow through a metered host are counted apart, both
// ways, without the seal and the edge's per-piece requests.
func TestKilvaterSplitWhiteMeter(t *testing.T) {
	for _, host := range []string{"kv.test", "other.test"} {
		var master kilvater.Key
		rand.Read(master[:])
		id := kilvater.KeyIDFor(master, []byte("split"))
		k := kilvater.DeriveKey(master, id)
		spec := kilTestSpec(hex.EncodeToString(k[:]))
		spec.KeyID = id.String()
		spec.Mode = "split"
		v := kilvater.NewVerifierConfig(kilvater.VerifierConfig{Master: &master})
		m := kilvater.NewMetrics(v)
		srv := &kilvater.Server{Verifier: v, Metrics: m, Decoy: http.HandlerFunc(kilDecoy), AllowPrivate: true}
		srv.SetWhiteHosts(kilvater.WhiteHosts{host: kilvater.WhiteAlways})
		w, err := newKilWire(spec, splitDial(t, &splitOnly{h: srv}))
		if err != nil {
			t.Fatal(err)
		}
		flowEchoOver(t, w)()
		w.Close()
		var b strings.Builder
		m.WritePrometheus(&b)
		for _, dir := range []string{"up", "down"} {
			zero := strings.Contains(b.String(), `kilvater_key_white_`+dir+`_bytes_total{key="`+id.String()+`"} 0`+"\n")
			if zero != (host != "kv.test") {
				t.Errorf("%s: white %s zero=%v", host, dir, zero)
			}
		}
	}
}

// A key kept off a metered host: its new flow there must end as a path that
// broke (the client then takes another one), not as a target that closed. One
// open before the block lives on, and with the block gone the host serves again.
func TestKilvaterWhiteBlocked(t *testing.T) {
	for _, mode := range []string{"", "split"} {
		var master kilvater.Key
		rand.Read(master[:])
		id := kilvater.KeyIDFor(master, []byte("block"))
		k := kilvater.DeriveKey(master, id)
		spec := kilTestSpec(hex.EncodeToString(k[:]))
		spec.KeyID = id.String()
		spec.Mode = mode
		v := kilvater.NewVerifierConfig(kilvater.VerifierConfig{Master: &master})
		srv := &kilvater.Server{Verifier: v, Metrics: kilvater.NewMetrics(v), Decoy: http.HandlerFunc(kilDecoy), AllowPrivate: true}
		srv.SetWhiteHosts(kilvater.WhiteHosts{"kv.test": kilvater.WhiteAlways})
		w, err := newKilWire(spec, splitDial(t, srv))
		if err != nil {
			t.Fatal(err)
		}
		refused := func() (Outcome, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			s, err := w.Dial(ctx)
			if err != nil {
				t.Fatal(err)
			}
			return s.Run(ctx, Target{Host: "127.0.0.1", Port: echoTCP(t)}, []byte("hello "), make(chan []byte), io.Discard, nopMeter{})
		}
		finish := flowEchoOver(t, w)
		srv.Metrics.SetWhiteBlocked(map[string]bool{id.String(): true})
		if o, err := refused(); o != OutcomeError {
			t.Errorf("mode %q: refused flow ended %v (%v), want an error", mode, o, err)
		}
		if o, _ := finish(); o == OutcomeError {
			t.Errorf("mode %q: the flow open before the block broke", mode)
		}
		srv.SetWhiteHosts(kilvater.WhiteHosts{"other.test": kilvater.WhiteAlways})
		flowEchoOver(t, w)() // blocked, but the host is not a metered one
		srv.SetWhiteHosts(kilvater.WhiteHosts{"kv.test": kilvater.WhiteAlways})
		srv.Metrics.SetWhiteBlocked(nil)
		flowEchoOver(t, w)()
		w.Close()
	}
}

// The flows of a key open before its block outlive a cut connection: a RESUME
// of a live session is served at the entrance that refuses the key's new flows.
func TestKilvaterWhiteBlockedResume(t *testing.T) {
	for _, mode := range []string{"", "split"} {
		lab, spec := newKilLab(t, 5*time.Second)
		spec.Mode = mode
		lab.srv.Metrics = kilvater.NewMetrics(lab.srv.Verifier)
		lab.srv.SetWhiteHosts(kilvater.WhiteHosts{"kv.test": kilvater.WhiteAlways})
		w, err := newKilWire(spec, lab.dial)
		if err != nil {
			t.Fatal(err)
		}
		f := startKilFlow(t, w)
		f.expect(t, "hello ")
		lab.srv.Metrics.SetWhiteBlocked(map[string]bool{spec.KeyID: true})
		lab.cut()
		f.up <- []byte("after the cut")
		f.expect(t, "after the cut")
		n := startKilFlow(t, w)
		if err := <-n.ended; err == nil || n.out != OutcomeError {
			t.Errorf("mode %q: a new flow ended %v (%v), want an error", mode, n.out, err)
		}
		close(f.up)
		go io.Copy(io.Discard, f.pr)
		<-f.ended
		w.Close()
	}
}

// UDP over a bond whose first leg is at an entrance refused to the key goes by
// the next leg: no 200, which a client takes for a yes, comes before the server
// knows what the stream is for.
func TestBondPacketWhiteBlocked(t *testing.T) {
	for i := range 4 {
		mode, liveLeg := []string{"", "split"}[i%2], i/2
		lab, spec := newKilLab(t, 5*time.Second)
		spec.Mode = mode
		relay := spec
		relay.Host, relay.SNI = "relay.test", "relay.test"
		lab.srv.Metrics = kilvater.NewMetrics(lab.srv.Verifier)
		lab.srv.SetWhiteHosts(kilvater.WhiteHosts{"kv.test": kilvater.WhiteAlways})
		var legs []*kilWire
		for _, sp := range []PathSpec{spec, relay} {
			kw, err := newKilWire(sp, lab.dial)
			if err != nil {
				t.Fatal(err)
			}
			legs = append(legs, kw)
		}
		// a flow of the key from before the block, on either leg, changes nothing
		live := startKilFlow(t, legs[liveLeg])
		live.expect(t, "hello ")
		lab.srv.Metrics.SetWhiteBlocked(map[string]bool{spec.KeyID: true})
		w := &bondWire{spec: PathSpec{ID: "bond", Kind: KindBond}, legs: legs, stats: make([]legCount, 2),
			restTill: make([]atomic.Int64, 2), restFor: make([]atomic.Int64, 2), udp: make([]atomic.Int64, 2)}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ps, err := w.DialPacket(ctx)
		if err != nil {
			t.Fatalf("mode %q live on %d: %v", mode, liveLeg, err)
		}
		echo := udpEcho(t)
		if err := ps.WritePacket([]byte("ping"), Target{Host: "127.0.0.1", Port: echo.Port}); err != nil {
			t.Fatal(err)
		}
		if p, _, err := ps.ReadPacket(); err != nil || !strings.HasSuffix(string(p), ":ping") {
			t.Errorf("mode %q live on %d: answer %q (%v)", mode, liveLeg, p, err)
		}
		// the refused leg is known for it, by the reset or by the silence before
		// it: the next association does not wait on it
		if w.resting(0) == 0 && w.legUDP(0) != legSilent || w.legUDP(1) == legSilent {
			t.Errorf("mode %q live on %d: legs %v %v, want only the refused one silent", mode, liveLeg, w.legUDP(0), w.legUDP(1))
		}
		ps.Close()
		cancel()
		w.Close()
	}
}

func TestKilvaterSplitModeParsed(t *testing.T) {
	_, hexKey := kilTestKey(t)
	s, err := ParseURI("kilvater://" + hexKey + "@kv.test:443/connect?mode=split#x")
	if err != nil || s.Mode != "split" {
		t.Fatalf("mode=split: %q %v", s.Mode, err)
	}
	if _, err := ParseURI("kilvater://" + hexKey + "@kv.test:443/connect?mode=packet-up#x"); err == nil ||
		!strings.Contains(err.Error(), "unknown mode") {
		t.Fatalf("an unknown mode passed: %v", err)
	}
}

// fileOnly is a CDN Timeweb edge (CDNvideo): it refuses a path whose last
// segment has no file extension (403, x-reason-code 7, measured 19.11).
type fileOnly struct{ h http.Handler }

func (f fileOnly) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	last := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
	if !strings.Contains(last, ".") {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	f.h.ServeHTTP(w, r)
}

// With ext=ts every split request ends in ".ts" and passes such an edge;
// without it the same edge refuses the downlink.
func TestKilvaterSplitExtThroughFileEdge(t *testing.T) {
	key, hexKey := kilTestKey(t)
	edge := &splitOnly{h: fileOnly{kilServerFor(key)}, allow: http.MethodPost}
	s, err := ParseURI("kilvater://" + hexKey + "@kv.test:443/content/media/live?mode=split-post&ext=ts#x")
	if err != nil || s.SplitExt != ".ts" {
		t.Fatalf("ext=ts: %q %v", s.SplitExt, err)
	}
	spec := kilTestSpec(hexKey)
	spec.Mode, spec.Path, spec.SplitExt = "split-post", s.Path, s.SplitExt
	w, err := newKilWire(spec, splitDial(t, edge))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	flowEchoOver(t, w)()

	spec.SplitExt = ""
	w2, err := newKilWire(spec, splitDial(t, &splitOnly{h: fileOnly{kilServerFor(key)}, allow: http.MethodPost}))
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()
	if st, err := w2.Dial(context.Background()); err == nil {
		if _, err = st.Run(context.Background(), Target{Host: "127.0.0.1", Port: 9}, nil, make(chan []byte), io.Discard, nopMeter{}); err == nil {
			t.Fatal("a split path without an extension went through a file-only edge")
		}
	}
}

func TestKilvaterSplitExtParsed(t *testing.T) {
	_, hexKey := kilTestKey(t)
	for _, bad := range []string{"TS", "t/s", "toolong", "t.s"} {
		if _, err := ParseURI("kilvater://" + hexKey + "@kv.test:443/connect?mode=split&ext=" + bad + "#x"); err == nil {
			t.Fatalf("ext=%s passed", bad)
		}
	}
}

// A burst of small writes goes up as a few requests, not one each: the first
// at once, the rest gathered while it is on its way.
func TestKilvaterSplitGathersSmallWrites(t *testing.T) {
	_, hexKey := kilTestKey(t)
	var ups atomic.Int64
	var got atomic.Int64
	edge := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/u/") {
			ups.Add(1)
			for k, v := range r.Header {
				if strings.HasPrefix(k, kilvater.SplitHeader) && k != kilvater.SplitFinHeader {
					got.Add(int64(len(v[0])))
				}
			}
			time.Sleep(30 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	spec := kilTestSpec(hexKey)
	spec.Mode = "split"
	w, err := newKilWire(spec, splitDial(t, edge))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	c, err := w.openSplit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const writes = 100
	start := time.Now()
	for i := 0; i < writes; i++ {
		if _, err := c.Write(make([]byte, 200)); err != nil {
			t.Fatal(err)
		}
	}
	for got.Load() < writes*200*4/3 && time.Since(start) < 5*time.Second {
		time.Sleep(5 * time.Millisecond)
	}
	if got.Load() < writes*200*4/3 {
		t.Fatalf("only %d base64 characters went up", got.Load())
	}
	if n := ups.Load(); n > 4 {
		t.Fatalf("%d requests for %d small writes: they did not gather", n, writes)
	}
	// A write on a quiet stream does not wait.
	time.Sleep(50 * time.Millisecond)
	before, at := ups.Load(), time.Now()
	c.Write(make([]byte, 200))
	for ups.Load() == before && time.Since(at) < time.Second {
		time.Sleep(time.Millisecond)
	}
	if d := time.Since(at); d > splitGather/2 {
		t.Fatalf("a write on a quiet stream went up after %v", d)
	}
}
