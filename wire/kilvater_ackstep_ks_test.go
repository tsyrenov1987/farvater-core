package wire

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// KS-006: the client confirms a download every ResumeAckStepDown, which a
// server's window must hold four times over.
func TestResumeAckStepDownFitsServerWindow(t *testing.T) {
	if kilvater.ServerResumeWindow < 4*kilvater.ResumeAckStepDown {
		t.Fatalf("server window %d holds fewer than four client steps of %d", kilvater.ServerResumeWindow, kilvater.ResumeAckStepDown)
	}
	if kilvater.ResumeAckStepDown <= kilvater.ResumeAckStep {
		t.Fatalf("download step %d is not above the old %d", kilvater.ResumeAckStepDown, kilvater.ResumeAckStep)
	}
}

// A client on the larger step still runs a long transfer to a server that
// keeps the old 1 MiB window (a node not yet updated): two steps of room are
// enough not to stall, and every byte comes back.
func TestKilvaterResumeLargeStepOldWindow(t *testing.T) {
	lab, spec := newKilLab(t, 5*time.Second)
	lab.srv.ResumeWindow = kilvater.ResumeWindow // 1 MiB, as before KS-006
	w, err := newKilWire(spec, lab.dial)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	f := startKilFlow(t, w)
	f.expect(t, "hello ")

	const total = 6 << 20
	want := make([]byte, total)
	rand.Read(want)
	go func() {
		for off := 0; off < total; off += 16 << 10 {
			f.up <- want[off : off+16<<10]
		}
	}()
	got := make([]byte, total)
	start := time.Now()
	for n := 0; n < total; {
		m, err := f.pr.Read(got[n:])
		if err != nil {
			t.Fatalf("read failed at %d of %d: %v", n, total, err)
		}
		n += m
	}
	if !bytes.Equal(got, want) {
		t.Fatal("the bytes that came back are not the bytes sent")
	}
	if d := time.Since(start); d > 15*time.Second {
		t.Fatalf("6 MiB took %v against a 1 MiB window", d)
	}
}
