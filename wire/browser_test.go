package wire

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestChromeUACHIsChromes: the Sec-CH-UA string for a major version is the
// one that Chrome version sends, brand order included.
func TestChromeUACHIsChromes(t *testing.T) {
	for v, want := range map[int]string{
		120: `"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"`,
		124: `"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"`,
		131: `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`,
		133: `"Not(A:Brand";v="99", "Google Chrome";v="133", "Chromium";v="133"`,
	} {
		if got := chromeUACHFor(v); got != want {
			t.Errorf("Chrome %d:\n got %s\nwant %s", v, got, want)
		}
	}
	if chromeUACH() != chromeUACH() {
		t.Error("Sec-CH-UA changes between requests")
	}
}

func TestChromeMajorFollowsTheCalendar(t *testing.T) {
	day := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 12, 0, 0, 0, time.UTC) }
	for _, c := range []struct {
		at   time.Time
		want int
	}{
		{day(2025, 1, 1), 157},   // a clock behind the anchor
		{day(2026, 11, 3), 157},  // Chrome 157 stable
		{day(2026, 11, 16), 157}, // 13 days on
		{day(2026, 11, 17), 158}, // two weeks on
		{day(2027, 1, 12), 162},
		{day(2035, 1, 1), 183}, // a clock far ahead is held to a year past the anchor
	} {
		if got := chromeMajorAt(c.at); got != c.want {
			t.Errorf("%s: Chrome %d, want %d", c.at.Format(time.DateOnly), got, c.want)
		}
	}
}

// KV-10: with Edge's TLS the headers name Edge, as Edge 131 really does; with
// Chrome's they name Chrome.
func TestBrowserHeadersNameTheBrowserOfTheTLS(t *testing.T) {
	if got, want := uaCHFor("Microsoft Edge", 131), `"Microsoft Edge";v="131", "Chromium";v="131", "Not_A Brand";v="24"`; got != want {
		t.Fatalf("Edge 131 Sec-CH-UA %q, want %q", got, want)
	}
	for _, variant := range []string{"navigate", "fetch", "style"} {
		e, c := http.Header{}, http.Header{}
		browserHeadersAs(e, variant, "edge")
		browserHeadersAs(c, variant, "chrome")
		if ua := e.Get("User-Agent"); !strings.Contains(ua, " Chrome/") || !strings.Contains(ua, " Safari/537.36 Edg/") {
			t.Errorf("%s: Edge User-Agent %q", variant, ua)
		}
		if ch := e.Get("Sec-CH-UA"); !strings.Contains(ch, `"Microsoft Edge"`) || strings.Contains(ch, "Google Chrome") {
			t.Errorf("%s: Edge Sec-CH-UA %q", variant, ch)
		}
		if strings.Contains(c.Get("User-Agent"), "Edg/") || !strings.Contains(c.Get("Sec-CH-UA"), `"Google Chrome"`) {
			t.Errorf("%s: Chrome headers %q %q", variant, c.Get("User-Agent"), c.Get("Sec-CH-UA"))
		}
		if len(e) != len(c) {
			t.Errorf("%s: Edge sends %d headers, Chrome %d", variant, len(e), len(c))
		}
	}
}
