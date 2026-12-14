//go:build unix

package kilvater

// Аудит 13.12.2026: сколько процессора стоят бонды, которые не спят
// (в полёте есть неподтверждённые данные: получатель не читает).
// AUDIT_BONDS=200 go test ./kilvater -run TestAuditTickCost -v

import (
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func cpuNow() time.Duration {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func TestAuditTickCost(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("AUDIT_BONDS"))
	if n == 0 {
		t.Skip("AUDIT_BONDS не задан")
	}
	gapMs, _ := strconv.Atoi(os.Getenv("AUDIT_GAP_MS"))
	gap := time.Duration(max(gapMs, 1)) * time.Millisecond
	var all []*Bond
	for i := 0; i < n; i++ {
		a, b, _ := bondPair(t, 2, nil)
		all = append(all, a, b)
		// редкий обмен, как у мессенджера: AUDIT_GAP_MS между записями по 200 байт
		go func() {
			msg := randBytes(200)
			for {
				if _, err := a.Write(msg); err != nil {
					return
				}
				time.Sleep(gap)
			}
		}()
		go func() {
			buf := make([]byte, 4096)
			for {
				if _, err := b.Read(buf); err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(2 * time.Second)
	c0, t0 := cpuNow(), time.Now()
	awake, samples := 0, 0
	for i := 0; i < 50; i++ {
		time.Sleep(100 * time.Millisecond)
		for _, b := range all {
			samples++
			if !bondParked(b) {
				awake++
			}
		}
	}
	awake = awake * len(all) / samples
	cpu, wall := cpuNow()-c0, time.Since(t0)
	t.Logf("бондов %d, в среднем не спят %d; CPU %.1f%% ядра; на один неспящий бонд %.3f%% ядра",
		len(all), awake, 100*cpu.Seconds()/wall.Seconds(), 100*cpu.Seconds()/wall.Seconds()/float64(max(awake, 1)))
}
