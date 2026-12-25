package kilvater_test

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

func whiteBytes(t *testing.T, m *kilvater.Metrics, id kilvater.KeyID, dir string) int64 {
	t.Helper()
	re := regexp.MustCompile(fmt.Sprintf(`kilvater_key_white_%s_bytes_total\{key="%s"\} (\d+)`, dir, id))
	g := re.FindStringSubmatch(promText(m))
	if g == nil {
		t.Fatalf("no white %s counter for the key", dir)
	}
	n, _ := strconv.ParseInt(g[1], 10, 64)
	return n
}

// Only a stream that came through a metered host counts, and a host metered
// for bonds alone does not count a stream of its own.
func TestWhiteMeterByHost(t *testing.T) {
	const size = 5000
	for _, tc := range []struct {
		name  string
		hosts kilvater.WhiteHosts
		want  bool
	}{
		{"none set", nil, false},
		{"another host", kilvater.WhiteHosts{"cdn.test": kilvater.WhiteAlways}, false},
		{"bond only", kilvater.WhiteHosts{"kv.test": kilvater.WhiteInBond}, false},
		{"metered", kilvater.WhiteHosts{"kv.test": kilvater.WhiteAlways}, true},
	} {
		srv, m, id, k := v2Server(t, "sub-w")
		if tc.hosts != nil {
			srv.SetWhiteHosts(tc.hosts)
		}
		path := "/connect"
		echoFlow(t, srv, kilvater.NewTagV2(id, k, path, time.Now()), path, tcpEcho(t), bytes.Repeat([]byte("z"), size))
		for _, dir := range []string{"up", "down"} {
			got := whiteBytes(t, m, id, dir)
			// Framing and padding are counted too: at least the payload, not much more.
			if tc.want && (got < size || got > size+20000) || !tc.want && got != 0 {
				t.Errorf("%s: white %s = %d", tc.name, dir, got)
			}
		}
	}
}
