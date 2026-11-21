package switchboard

import (
	"testing"

	"github.com/tsyrenov1987/farvater-core/brain"
)

// T-05 (аудит 21.11): поток, который путь держит как целое ниже HeldBps,
// закрывается, когда обход уже ушёл с этого пути; быстрый поток, замедлившийся
// лишь под конец, — нет.
func TestHeldBack(t *testing.T) {
	cases := []struct {
		name     string
		ms, down int64
		want     bool
	}{
		{"shaped to 16 KB/s for 3 s", 3000, 48 * brain.KB, true},
		{"too short to tell", brain.HeldMs - 1, 1 * brain.KB, false},
		{"held at the bar", 2000, 64 * brain.KB, false},
		{"fast, slowed only lately", 4000, 4 << 20, false},
	}
	for _, c := range cases {
		if got := (snapshot{heldMs: c.ms, heldDown: c.down}).heldBack(); got != c.want {
			t.Errorf("%s: heldBack = %v, want %v", c.name, got, c.want)
		}
	}
}
