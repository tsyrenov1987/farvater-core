package switchboard

import (
	"fmt"
	"testing"

	"github.com/tsyrenov1987/farvater-core/brain"
	"github.com/tsyrenov1987/farvater-core/catalogue"
	"github.com/tsyrenov1987/farvater-core/kilvater"
	"github.com/tsyrenov1987/farvater-core/wire"
)

// A node that says it cannot reach the site is not a blocked path, whichever
// way the wire ends the flow; one that says it of every site puts the leader
// in doubt (AG-007).
func TestDstRefusedIsNotABlock(t *testing.T) {
	const key = "kilvater://000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f@"
	cat, err := catalogue.Parse([]byte(key + "1.1.1.1:443?sni=a.example.com#one\n" + key + "2.2.2.2:443?sni=b.example.com#two\n"))
	if err != nil {
		t.Fatal(err)
	}
	sb, err := New(DefaultConfig(), cat)
	if err != nil {
		t.Fatal(err)
	}
	sb.pick(nowMs(), "site.example", brain.DstTLS443)
	leader := sb.Status().Leader
	refuse := func(i int, out wire.Outcome, err error) {
		f := &flow{s: sb, target: wire.Target{Host: fmt.Sprintf("site-%d.example", i), Port: 443}, class: brain.DstTLS443}
		a := f.newAttempt(leader, false)
		a.readyMs = a.startMs
		r := a.runReceipt(f, 0, out, err, false)
		if !r.DstRefused {
			t.Fatalf("%v, %v: not taken for the site's refusal", out, err)
		}
		sb.observe(r)
	}
	doubts := func() (n int) {
		for _, e := range sb.b.J.Entries() {
			if e.Act == "lead_refused" {
				n++
			}
		}
		return n
	}
	refuse(0, wire.OutcomeError, wire.ErrTargetUnreachable) // a bond
	refuse(1, wire.OutcomeRemoteFin, wire.ErrTargetUnreachable)
	refuse(2, wire.OutcomeRemoteFin, kilvater.ErrTargetReset)
	refuse(2, wire.OutcomeRemoteFin, kilvater.ErrTargetReset) // the same site again counts once
	if st := sb.Status(); st.Drops.Dst != 4 || st.Blocked != 0 {
		t.Fatalf("Drops.Dst %d, Blocked %d; want 4, 0", st.Drops.Dst, st.Blocked)
	}
	if n := doubts(); n != 0 {
		t.Fatalf("%d doubts after three sites", n)
	}
	refuse(3, wire.OutcomeError, wire.ErrTargetUnreachable)
	if n := doubts(); n != 1 {
		t.Fatalf("%d doubts after four sites, want 1", n)
	}
}

// The state services portal goes direct by address and by any HTTP method too
// (AG-009).
func TestGosuslugiDirectByAddressAndMethod(t *testing.T) {
	for host, want := range map[string]bool{
		"109.207.2.15": true, "109.207.15.255": true, "213.59.253.7": true,
		"109.207.16.1": false, "213.59.253.8": false, "8.8.8.8": false,
	} {
		if got := isDirectOnly(host); got != want {
			t.Errorf("isDirectOnly(%s) = %v, want %v", host, got, want)
		}
	}
	for _, m := range []string{"GET", "PROPFIND", "TRACE", "MKCOL"} {
		b := []byte(m + " / HTTP/1.1\r\nHost: gosuslugi.ru\r\n\r\n")
		if name, _ := firstName(b); name != "gosuslugi.ru" || !namesSite(b) {
			t.Errorf("%s: name %q, namesSite %v", m, name, namesSite(b))
		}
	}
	if namesSite([]byte("SSH-2.0-OpenSSH_9.6\r\n")) {
		t.Error("an SSH banner is taken for a site's name")
	}
}
