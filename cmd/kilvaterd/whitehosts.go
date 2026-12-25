package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// readWhiteHosts reads the metered entrances: one host a line, "host bond" for
// one that counts only as a leg of a bond, '#' comments allowed. A file that
// does not exist means none and no error.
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
// keeps the hosts in place.
func installWhiteHosts(path string, srv *kilvater.Server) {
	load := func() {
		hosts, err := readWhiteHosts(path)
		if err != nil {
			log.Printf("-white-hosts-file: %v (keeping the current hosts)", err)
			return
		}
		srv.SetWhiteHosts(hosts)
		log.Printf("white-hosts-file: %d host(s) metered", len(hosts))
	}
	load()
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		for range ch {
			load()
		}
	}()
}
