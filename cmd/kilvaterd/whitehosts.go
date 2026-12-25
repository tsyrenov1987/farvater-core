package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// readWhiteHosts reads the metered entrances: one host a line, "host bond" for
// one that counts only as a leg of a bond, '#' comments allowed. A port after
// the host is dropped; a name that no request could carry is an error, since
// it would count nothing and say nothing. A file that does not exist means
// none and no error.
func readWhiteHosts(path string) (kilvater.WhiteHosts, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return kilvater.WhiteHosts{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := kilvater.WhiteHosts{}
	for i, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(strings.ToLower(line))
		if len(f) > 0 {
			if h, _, err := net.SplitHostPort(f[0]); err == nil {
				f[0] = h
			}
			if strings.Trim(f[0], "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" || !strings.Contains(f[0], ".") {
				return nil, fmt.Errorf("line %d: %q is not a host name", i+1, f[0])
			}
		}
		switch {
		case len(f) == 0:
		case len(f) == 1:
			out[f[0]] = kilvater.WhiteAlways
		case len(f) == 2 && f[1] == "bond":
			out[f[0]] = kilvater.WhiteInBond
		default:
			return nil, fmt.Errorf("line %d: want \"host\" or \"host bond\"", i+1)
		}
	}
	return out, nil
}

// installWhiteHosts loads the file now and on each SIGHUP. A read that fails
// keeps the hosts in place; at start there are none to keep, and the gauge
// kilvater_white_hosts stays at 0.
func installWhiteHosts(path string, srv *kilvater.Server) {
	load := func() {
		hosts, err := readWhiteHosts(path)
		if err != nil {
			log.Printf("-white-hosts-file: %v (still metering %d host(s))", err, srv.WhiteHostCount())
			return
		}
		srv.SetWhiteHosts(hosts)
		log.Printf("white-hosts-file: %d host(s) metered", len(hosts))
	}
	onHUP(load)
}

// readWhiteBlocked reads the key ids kept off the metered entrances, one a
// line, '#' comments allowed. A file that does not exist means none.
func readWhiteBlocked(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for i, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		id, err := kilvater.ParseKeyID(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		out[id.String()] = true
	}
	return out, nil
}

// installWhiteBlocked loads the file now and on each SIGHUP. A read that fails
// keeps the list in place.
func installWhiteBlocked(path string, m *kilvater.Metrics) {
	onHUP(func() {
		keys, err := readWhiteBlocked(path)
		if err != nil {
			log.Printf("-white-block-file: %v (keeping the current list)", err)
			return
		}
		m.SetWhiteBlocked(keys)
		log.Printf("white-block-file: %d key(s) kept off the metered hosts", len(keys))
	})
}

// onHUP runs load now and on each SIGHUP.
func onHUP(load func()) {
	load()
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		for range ch {
			load()
		}
	}()
}
