package wire

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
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

// A subscription that says a later Chrome still sends this build's hello
// lifts the ceiling; one about another build's hello, or a wild number, does
// not.
func TestVerifiedThroughLiftsTheCeiling(t *testing.T) {
	defer verifiedThrough.Store(0)
	far := time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, v := range []string{"", "166", "158-166", "159-159", "159-900", "159-x", strconv.Itoa(tlsVerifiedMajor+1) + "-166"} {
		VerifiedThrough(v)
		if got := chromeMajorAt(far); got != tlsVerifiedMajor+chromeAhead {
			t.Fatalf("cvok=%q moved the ceiling to %d", v, got)
		}
	}
	VerifiedThrough(strconv.Itoa(tlsVerifiedMajor) + "-166")
	if got := chromeMajorAt(far); got != 166+chromeAhead {
		t.Fatalf("ceiling %d, want %d", got, 166+chromeAhead)
	}
	// the last word stands: a subscription takes a mistaken one back
	VerifiedThrough(strconv.Itoa(tlsVerifiedMajor) + "-162")
	if got := chromeMajorAt(far); got != 162+chromeAhead {
		t.Fatalf("ceiling %d after a lower cvok, want %d", got, 162+chromeAhead)
	}
	VerifiedThrough("")
	VerifiedThrough(strconv.Itoa(tlsVerifiedMajor) + "-" + strconv.Itoa(tlsVerifiedMajor))
	if got := chromeMajorAt(far); got != tlsVerifiedMajor+chromeAhead {
		t.Fatalf("ceiling %d after cvok took it all back, want %d", got, tlsVerifiedMajor+chromeAhead)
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
		{day(2026, 12, 7), 158},  // 159 took three weeks
		{day(2026, 12, 19), 159}, // 160 is out to under 1% (early stable)
		{day(2027, 1, 5), 160},
		{day(2027, 2, 2), 162},
		{day(2027, 2, 15), 162},
		{day(2027, 2, 16), 163},                           // past the days known: every two weeks
		{day(2027, 3, 2), tlsVerifiedMajor + chromeAhead}, // no further than the handshake was checked (KV-10)
		{day(2035, 1, 1), tlsVerifiedMajor + chromeAhead},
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

// Reading a link leaves the ceiling alone; the path made from it applies cvok.
func TestCvokAppliesWhenThePathIsMade(t *testing.T) {
	defer verifiedThrough.Store(0)
	far := time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
	spec, err := ParseURI("kilvater://" + strings.Repeat("ab", 32) + "@192.0.2.1:8080?sni=a.example&path=%2Fconnect&cvok=" + strconv.Itoa(tlsVerifiedMajor) + "-166")
	if err != nil {
		t.Fatal(err)
	}
	if got := chromeMajorAt(far); got != tlsVerifiedMajor+chromeAhead {
		t.Fatalf("reading the link moved the ceiling to %d", got)
	}
	if _, err := newKilvater(spec); err != nil {
		t.Fatal(err)
	}
	if got := chromeMajorAt(far); got != 166+chromeAhead {
		t.Fatalf("ceiling %d after the path was made, want %d", got, 166+chromeAhead)
	}
}

// The lag is the install's: the same key gives the same one at every start.
func TestUpdateLagIsTheKeysOwn(t *testing.T) {
	was := updateLag.Load()
	defer func() { updateLag.Store(was); updateLagOnce = sync.Once{} }()
	var seen [2]int64
	for i := range seen {
		updateLagOnce = sync.Once{}
		updateLag.Store(-1)
		lagFromKey(strings.Repeat("ab", 32))
		lagFromKey(strings.Repeat("cd", 32)) // the first key stands
		seen[i] = updateLag.Load()
	}
	if seen[0] != seen[1] || seen[0] < 0 || seen[0] >= int64(72*time.Hour) {
		t.Fatalf("lags %v", seen)
	}
}
