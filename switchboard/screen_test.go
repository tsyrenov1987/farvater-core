package switchboard

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/tsyrenov1987/farvater-core/brain"
	"github.com/tsyrenov1987/farvater-core/catalogue"
)

// screenBoard has n paths, the first of them exiting in Sweden, and the
// first active of them with a session behind them: answers, first bytes, a
// reset or two.
func screenBoard(tb testing.TB, n, active int) *Switchboard {
	tb.Helper()
	links := []string{"#exit=SE"}
	for i := range n {
		links = append(links, fmt.Sprintf("vless://00000000-0000-0000-0000-000000000000@127.0.0.%d:%d?security=tls&sni=p%d.example.com&type=tcp#p%d", 1+i/250, 1000+i, i, i))
	}
	cat, err := catalogue.Parse([]byte(strings.Join(links, "\n")))
	if err != nil {
		tb.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Ctx = "wifi"
	s, err := New(cfg, cat)
	if err != nil {
		tb.Fatal(err)
	}
	s.count = func(context.Context, []string) int { return 1 }
	s.probe = func(context.Context, []string) bool { return false }
	now := nowMs()
	for i := range active {
		id := fmt.Sprintf("p%d", i)
		for k := range 8 {
			end, fb := brain.EndRemoteFin, int64(80+10*k+i%7)
			if k%4 == 3 {
				end, fb = brain.EndWireReset, -1
			}
			s.observe(brain.Receipt{Path: id, AtMs: now - int64(k)*1000, WireReadyMs: 20, FirstByteMs: fb, AnswerMs: fb, Down: 64 * brain.KB, DownAtFail: -1, End: end, Dst: "h"})
		}
	}
	return s
}

func rows(tb testing.TB, v any) (top map[string]any, paths []map[string]any) {
	tb.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		tb.Fatal(err)
	}
	if err := json.Unmarshal(raw, &top); err != nil {
		tb.Fatal(err)
	}
	for _, p := range top["paths"].([]any) {
		paths = append(paths, p.(map[string]any))
	}
	return top, paths
}

// The screen's snapshot says what Status says for everything the apps draw,
// under the same names, and leaves out what only the journal reads.
func TestScreenSaysWhatStatusSays(t *testing.T) {
	s := screenBoard(t, 12, 8)
	stTop, stPaths := rows(t, s.Status())
	scTop, scPaths := rows(t, s.Screen())

	for _, k := range []string{"leader", "flows", "recent_receipts"} {
		if fmt.Sprint(stTop[k]) != fmt.Sprint(scTop[k]) {
			t.Fatalf("%s: screen %v, status %v", k, scTop[k], stTop[k])
		}
	}
	for k := range scTop {
		if k != "leader" && k != "flows" && k != "paths" && k != "recent_receipts" {
			t.Fatalf("screen says %q at the top, which no screen reads", k)
		}
	}
	if len(scPaths) != len(stPaths) || len(scPaths) != 12 {
		t.Fatalf("screen has %d paths, status %d, want 12", len(scPaths), len(stPaths))
	}
	journalOnly := []string{"fb_mean", "recent_15m", "cut16", "parked", "goodput_bps", "answer_ms", "answer_n", "vol", "bond"}
	for i, sc := range scPaths {
		st := stPaths[i]
		for k, v := range sc {
			if fmt.Sprint(v) != fmt.Sprint(st[k]) {
				t.Fatalf("path %v %s: screen %v, status %v", sc["id"], k, v, st[k])
			}
		}
		for _, k := range []string{"id", "rail", "server", "leader", "deliv_mean", "p90_first_byte_ms"} {
			if _, ok := sc[k]; !ok {
				t.Fatalf("path %v: screen lacks %s", sc["id"], k)
			}
		}
		// A count the screen leaves out is one Status has as 0.
		for _, k := range []string{"receipts", "served", "blocked", "up_bytes", "down_bytes", "tripped_left_ms"} {
			if _, ok := sc[k]; !ok && st[k] != nil && st[k] != 0.0 {
				t.Fatalf("path %v: screen leaves out %s, status says %v", sc["id"], k, st[k])
			}
		}
		for _, k := range journalOnly {
			if _, ok := sc[k]; ok {
				t.Fatalf("path %v: screen carries %s, which only the journal reads", sc["id"], k)
			}
		}
		if want := map[bool]any{true: "SE", false: nil}[i == 0]; sc["exit"] != want {
			t.Fatalf("path %v: exit %v, want %v", sc["id"], sc["exit"], want)
		}
		if active := i < 8; active != (sc["receipts"] != nil) {
			t.Fatalf("path %v: receipts %v on a path active=%v", sc["id"], sc["receipts"], active)
		}
	}
	if len(scTop["recent_receipts"].([]any)) == 0 {
		t.Fatal("screen has no recent receipts")
	}
}

// What the screen costs at the size of the live catalogue (453 paths on
// 21.11.2026, a few dozen of them used in a session): the snapshot and its
// JSON, as the apps ask every two seconds.
func BenchmarkStatusJSON453(b *testing.B) {
	s := screenBoard(b, 453, 40)
	b.ReportAllocs()
	for b.Loop() {
		raw, _ := json.Marshal(s.Status())
		b.ReportMetric(float64(len(raw)), "bytes/json")
	}
}

func BenchmarkScreenJSON453(b *testing.B) {
	s := screenBoard(b, 453, 40)
	b.ReportAllocs()
	for b.Loop() {
		raw, _ := json.Marshal(s.Screen())
		b.ReportMetric(float64(len(raw)), "bytes/json")
	}
}
