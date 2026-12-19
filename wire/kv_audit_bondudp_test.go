package wire

import (
	"context"
	"testing"
	"time"
)

// KV-11: UDP over a bond does not ride the spared first leg while another
// leg is there, and a leg that does not open hands over to the next.
func TestBondDialPacketPicksAndFallsBack(t *testing.T) {
	defer func(d time.Duration) { bondPacketTry = d }(bondPacketTry)
	bondPacketTry = 300 * time.Millisecond

	w, dials := bondHung(t, 3, map[int]bool{1: true})
	w.legs[0].spec.Spare = true // as the bonds handed out are: leg 0 spared
	if got := w.packetOrder(); got[0] != 1 || got[1] != 2 || got[2] != 0 {
		t.Fatalf("order %v, want [1 2 0]", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ps, err := w.DialPacket(ctx)
	if err != nil {
		t.Fatalf("UDP failed though two legs answer: %v", err)
	}
	ps.Close()
	if a, b, c := dials[0].Load(), dials[1].Load(), dials[2].Load(); a != 0 || b == 0 || c == 0 {
		t.Fatalf("dials %d %d %d: want the hung leg 1 tried, leg 2 used, the spared leg 0 left alone", a, b, c)
	}

	// A resting leg goes last, behind the spared one.
	w.rested(2, false)
	if got := w.packetOrder(); got[0] != 1 || got[1] != 0 || got[2] != 2 {
		t.Fatalf("order with leg 2 resting %v, want [1 0 2]", got)
	}
}

// KV-12: the path of a kilvater link is read from path= too, where the links
// handed out put it.
func TestKilvaterPathFromQuery(t *testing.T) {
	key := "abababababababababababababababababababababababababababababababab"
	for link, want := range map[string]string{
		"kilvater://" + key + "@h.example:443?sni=h.example#n":                  "/connect",
		"kilvater://" + key + "@h.example:443?sni=h.example&path=%2Fapi#n":      "/api",
		"kilvater://" + key + "@h.example:443/own?sni=h.example&path=%2Fapi#n":  "/own",
		"kilvater://" + key + "@h.example:443?sni=h.example&path=nope#n":        "/connect",
		"kilvater://" + key + "@h.example:443/?sni=h.example&path=%2Fconnect#n": "/connect",
	} {
		spec, err := ParseURI(link)
		if err != nil {
			t.Fatalf("%s: %v", link, err)
		}
		if spec.Path != want {
			t.Errorf("%s: path %q, want %q", link, spec.Path, want)
		}
	}
}
