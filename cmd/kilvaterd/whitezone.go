package main

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// readWhiteZone reads the mobile networks, one prefix a line, IPv4 or IPv6,
// and the lines "ours <prefix or address>" (WhiteZone.Ours), "refuse home",
// "refuse home6" and "refuse open". A file that does not exist tells no
// address apart. Refusing with no networks is an error: home would refuse
// everyone, and open no one.
func readWhiteZone(path string) (z kilvater.WhiteZone, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return z, nil
	}
	if err != nil {
		return z, err
	}
	z.Mobile = map[netip.Prefix]bool{}
	n4, n6 := 0, 0
	for i, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		switch line = strings.Join(strings.Fields(line), " "); line {
		case "":
		case "refuse home":
			z.RefuseHome = true
		case "refuse home6":
			z.RefuseHome6 = true
		case "refuse open":
			z.RefuseOpen = true
		default:
			if v, ok := strings.CutPrefix(line, "ours "); ok {
				p, err := netip.ParsePrefix(v)
				if a, aerr := netip.ParseAddr(v); aerr == nil {
					p, err = netip.PrefixFrom(a, a.BitLen()), nil
				}
				if err != nil || p.Bits() < 8 || p != p.Masked() {
					return kilvater.WhiteZone{}, fmt.Errorf("line %d: want an address or a prefix after \"ours\"", i+1)
				}
				z.Ours = append(z.Ours, p)
				continue
			}
			p, err := netip.ParsePrefix(line)
			if err != nil || p != p.Masked() || p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && (p.Bits() < 16 || p.Bits() > 64) {
				return kilvater.WhiteZone{}, fmt.Errorf("line %d: want a prefix, \"ours …\", \"refuse home\", \"refuse home6\" or \"refuse open\"", i+1)
			}
			z.Mobile[p] = true
			if p.Addr().Is4() {
				n4++
			} else {
				n6++
			}
		}
	}
	if z.RefuseHome && n4 == 0 || z.RefuseHome6 && n6 == 0 || z.RefuseOpen && n4+n6 == 0 {
		return kilvater.WhiteZone{}, errors.New("\"refuse\" with no networks: \"home\" needs IPv4 ones, \"home6\" IPv6 ones, \"open\" any")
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
		log.Printf("white-nets-file: %d network(s), %d of ours, refuse home=%v home6=%v open=%v", len(z.Mobile), len(z.Ours), z.RefuseHome, z.RefuseHome6, z.RefuseOpen)
	})
}

// whiteOpenStale is how long a process's file holds without a new write.
const whiteOpenStale = 20 * time.Second

// shareWhiteOpen keeps dir/<name> with whom the free entrances of this process
// serve now, and the server with what every process of the host has written
// there: one entrance's streams and another's may be served by two processes.
func shareWhiteOpen(dir, name string, srv *kilvater.Server) {
	failed := false
	for ; ; time.Sleep(2 * time.Second) {
		now := time.Now()
		err := writeWhiteOpen(dir, name, srv, now)
		open, rerr := readWhiteOpen(dir, now)
		srv.SetWhiteOpen(open)
		if err = errors.Join(err, rerr); err != nil && !failed {
			log.Printf("-white-open-dir: %v", err)
		}
		failed = err != nil
	}
}

func writeWhiteOpen(dir, name string, srv *kilvater.Server, now time.Time) error {
	pairs, doors := srv.WhiteSeen(now)
	var b strings.Builder
	for _, p := range pairs {
		fmt.Fprintf(&b, "pair %s %s\n", p.Label, p.Addr)
	}
	for _, l := range doors {
		fmt.Fprintf(&b, "door %s\n", l)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+name)
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}

// readWhiteOpen reads the pairs of every fresh file in dir. A file that cannot
// be read, and a line that is no pair, name no one.
func readWhiteOpen(dir string, now time.Time) (map[kilvater.WhitePair]bool, error) {
	out := map[kilvater.WhitePair]bool{}
	files, err := os.ReadDir(dir)
	for _, f := range files {
		st, serr := f.Info()
		if strings.HasPrefix(f.Name(), ".") || serr != nil || now.Sub(st.ModTime()) > whiteOpenStale {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(dir, f.Name()))
		err = errors.Join(err, rerr)
		for line := range strings.Lines(string(data)) {
			w := strings.Fields(line)
			if len(w) != 3 || w[0] != "pair" {
				continue
			}
			if a, perr := netip.ParseAddr(w[2]); perr == nil {
				out[kilvater.WhitePair{Label: w[1], Addr: a}] = true
			}
		}
	}
	return out, err
}
