package wire

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// cutEdge is an edge whose client can vanish: after cut the downlink's
// request context is over and its writes fail, as net/http does for a stream
// that was reset, and no uplink piece arrives any more.
type cutEdge struct {
	h      http.Handler
	gone   atomic.Bool
	cancel atomic.Pointer[context.CancelFunc]
}

type cutWriter struct {
	http.ResponseWriter
	e *cutEdge
}

func (w *cutWriter) Write(p []byte) (int, error) {
	if w.e.gone.Load() {
		return 0, errors.New("stream closed")
	}
	return w.ResponseWriter.Write(p)
}
func (w *cutWriter) Flush() {
	if !w.e.gone.Load() {
		w.ResponseWriter.(http.Flusher).Flush()
	}
}

func (e *cutEdge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if e.gone.Load() {
		http.Error(w, "gone", http.StatusBadGateway)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/d") {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		e.cancel.Store(&cancel)
		e.h.ServeHTTP(&cutWriter{w, e}, r.WithContext(ctx))
		return
	}
	e.h.ServeHTTP(w, r)
}

func (e *cutEdge) cut() {
	e.gone.Store(true)
	if c := e.cancel.Load(); c != nil {
		(*c)()
	}
}

func streamsOpen(m *kilvater.Metrics) string {
	var b bytes.Buffer
	m.WritePrometheus(&b)
	for _, l := range strings.Split(b.String(), "\n") {
		if strings.HasPrefix(l, "kilvater_streams_open ") {
			return strings.TrimPrefix(l, "kilvater_streams_open ")
		}
	}
	return "?"
}

// KV-01: a split downlink that goes away without the uplink's fin must free
// the stream and its place in the key's limit, though the target lives on.
func TestKilvaterSplitDownlinkGoneFreesStream(t *testing.T) {
	var master kilvater.Key
	rand.Read(master[:])
	id := kilvater.KeyIDFor(master, []byte("split"))
	k := kilvater.DeriveKey(master, id)
	spec := kilTestSpec(hex.EncodeToString(k[:]))
	spec.KeyID = id.String()
	spec.Mode = "split"
	v := kilvater.NewVerifierConfig(kilvater.VerifierConfig{Master: &master})
	m := kilvater.NewMetrics(v)
	srv := &kilvater.Server{Verifier: v, Metrics: m, Decoy: http.HandlerFunc(kilDecoy),
		AllowPrivate: true, ResumeGrace: 30 * time.Second}
	edge := &cutEdge{h: srv}
	w, err := newKilWire(spec, splitDial(t, edge))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess, err := w.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	go func() {
		sess.Run(ctx, Target{Host: "127.0.0.1", Port: echoTCP(t)}, []byte("hello "), make(chan []byte), pw, nopMeter{})
		pw.Close()
	}()
	got := make([]byte, 6)
	if _, err := io.ReadFull(pr, got); err != nil {
		t.Fatal(err)
	}
	if n := streamsOpen(m); n != "1" {
		t.Fatalf("streams open %s, want 1", n)
	}
	edge.cut()
	cancel()
	go io.Copy(io.Discard, pr)
	deadline := time.Now().Add(3 * time.Second)
	for streamsOpen(m) != "0" {
		if time.Now().After(deadline) {
			t.Fatalf("streams open %s three seconds after the downlink went away", streamsOpen(m))
		}
		time.Sleep(20 * time.Millisecond)
	}
}
