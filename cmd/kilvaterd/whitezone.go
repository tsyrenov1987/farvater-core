package main

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// readWhiteZone reads the mobile networks, one IPv4 prefix a line, and the
// lines "refuse home" and "refuse open". A file that does not exist tells no
// address apart. Refusing home with no networks is an error: it would refuse
// everyone.
func readWhiteZone(path string) (z kilvater.WhiteZone, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return z, nil
	}
	if err != nil {
		return z, err
	}
	z.Mobile = map[netip.Prefix]bool{}
	for i, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		switch line = strings.Join(strings.Fields(line), " "); line {
		case "":
		case "refuse home":
			z.RefuseHome = true
		case "refuse open":
			z.RefuseOpen = true
		default:
			p, err := netip.ParsePrefix(line)
			if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p != p.Masked() {
				return kilvater.WhiteZone{}, fmt.Errorf("line %d: want an IPv4 prefix, \"refuse home\" or \"refuse open\"", i+1)
			}
			z.Mobile[p] = true
		}
	}
	if z.RefuseHome && len(z.Mobile) == 0 {
		return kilvater.WhiteZone{}, errors.New("\"refuse home\" with no networks")
	}
	return z, nil
}

// installWhiteZone loads the file now and on each SIGHUP. A read that fails
// keeps what is in force.
func installWhiteZone(path string, srv *kilvater.Server) {
	onHUP(func() {
		z, err := readWhiteZone(path)
		if err != nil {
			log.Printf("-white-nets-file: %v (keeping the current one)", err)
			return
		}
		srv.SetWhiteZone(z)
		log.Printf("white-nets-file: %d network(s), refuse home=%v open=%v", len(z.Mobile), z.RefuseHome, z.RefuseOpen)
	})
}

// whiteOpenStale is how long the open list holds without a new write: its job
// gone, no one is refused by it.
const whiteOpenStale = time.Minute

// readWhiteOpen reads the addresses that reach the host by themselves. A
// missing, stale or unreadable file names no one; a line that is not an
// address is skipped.
func readWhiteOpen(path string, now time.Time) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	st, err := os.Stat(path)
	if err != nil || now.Sub(st.ModTime()) > whiteOpenStale {
		return out
	}
	data, _ := os.ReadFile(path)
	for line := range strings.Lines(string(data)) {
		if a, err := netip.ParseAddr(strings.TrimSpace(line)); err == nil {
			out[a.Unmap()] = true
		}
	}
	return out
}
