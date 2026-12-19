package main

import (
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// readKeyRates reads per-key speed limits: one "kid rate" line each, the rate
// in bits per second with an optional kbit/mbit/gbit suffix (as tc writes it),
// '#' comments allowed. It returns bytes per second by key label. A file that
// does not exist means no limits and no error.
func readKeyRates(path string) (map[string]int64, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]int64{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, fmt.Errorf("line %d: want \"kid rate\"", i+1)
		}
		id, err := kilvater.ParseKeyID(f[0])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		bps, err := parseBitRate(f[1])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		out[id.String()] = bps / 8
	}
	return out, nil
}

// parseBitRate reads "5mbit", "800kbit", "1gbit" or plain bits per second.
func parseBitRate(s string) (int64, error) {
	t := strings.ToLower(s)
	mul := int64(1)
	for _, u := range []struct {
		suf string
		m   int64
	}{{"gbit", 1e9}, {"mbit", 1e6}, {"kbit", 1e3}, {"bit", 1}} {
		if strings.HasSuffix(t, u.suf) {
			t, mul = strings.TrimSuffix(t, u.suf), u.m
			break
		}
	}
	v, err := strconv.ParseFloat(t, 64)
	// NaN passes every comparison below, and a rate past int64 wraps: both
	// used to leave the key with no limit at all, silently.
	if err != nil || math.IsNaN(v) || v <= 0 || v*float64(mul) < 64e3 || v*float64(mul) > 1e12 {
		return 0, fmt.Errorf("rate %q: want 64kbit or more", s)
	}
	return int64(v * float64(mul)), nil
}

// installKeyRates loads the rate file now and on each SIGHUP. A read that
// fails keeps the limits in place.
func installKeyRates(path string, m *kilvater.Metrics) {
	load := func() {
		rates, err := readKeyRates(path)
		if err != nil {
			log.Printf("-key-rate-file: %v (keeping the current limits)", err)
			return
		}
		m.SetKeyRates(rates)
		log.Printf("key-rate-file: %d key(s) limited", len(rates))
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
