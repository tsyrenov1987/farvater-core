package wire

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// This file gives our HTTP transports (WebSocket, gRPC, XHTTP) the request
// headers a Chrome request carries, so a tunnel request reads like an
// ordinary browser one. The values track Chrome; keep them current, or the
// set drifts from real Chrome and stands out.

// chromeMajor is the major version of Chrome stable by the host's clock, less
// this process's updateLag.
func chromeMajor() int { return chromeMajorAt(time.Now().Add(-time.Duration(updateLag.Load()))) }

// updateLag is how long after a release this process goes on naming the one
// before: up to three days. Chrome reaches its users over days and each takes
// it at a restart; every client of ours naming the new one from the same
// second of the release day would be a mark of its own. The lag is the
// install's own, made from its key (lagFromKey): one drawn anew at each start
// would have the same person name 160, then 159 after a restart, and Chrome
// does not go back. Until a kilvater path is made it is a drawn one.
var (
	updateLag     atomic.Int64
	updateLagOnce sync.Once
)

func init() { updateLag.Store(rand.Int64N(int64(72 * time.Hour))) }

// lagFromKey fixes the lag by the first key a path is made with.
func lagFromKey(key string) {
	updateLagOnce.Do(func() {
		sum := sha256.Sum256([]byte("chrome-update-lag\x00" + key))
		updateLag.Store(int64(binary.BigEndian.Uint64(sum[:8]) % uint64(72*time.Hour)))
	})
}

// tlsVerifiedMajor is the newest Chrome whose own ClientHello was laid next
// to the one this core sends and found the same: 159.0.8154.108 on macOS,
// 2026-12-19 — the JA4, the trust_anchors body byte for byte, the ML-DSA lead
// of signature_algorithms. Move it when a newer Chrome is checked (ja4_test.go
// says how), and only then.
const tlsVerifiedMajor = 159

// chromeAhead is how many majors past the verified one the headers may name.
// The ClientHello did not change from Chrome 154 to 159, so a few releases on
// it is most likely still Chrome's; a year on (the old ceiling, Chrome 183)
// the headers would name a browser whose TLS nobody has seen (KV-10). A build
// that old then names a Chrome behind its hello's, which is a browser that
// exists.
const chromeAhead = 4

// verifiedThrough is tlsVerifiedMajor raised by a subscription (cvok= of a
// kilvater link, VerifiedThrough): a later Chrome found to send the hello this
// build sends lifts the ceiling for builds already out, with no new build.
var verifiedThrough atomic.Int32

// VerifiedThrough takes "159-166": the hello checked against Chrome 159 is
// Chrome's through 166. A build checked against another Chrome ignores it —
// its hello is another one — and so does any build for a number that is not
// a step of up to half a year. Whatever link says it, it holds for the whole
// process: the hello is one. The last word stands, so a subscription takes a
// mistaken one back by naming a lower number, "159-159" for none at all; a
// link without cvok says nothing. The calendar still bounds the name, so a
// wrong cvok can at worst leave a build as it was before the ceiling.
func VerifiedThrough(v string) {
	a, b, ok := strings.Cut(v, "-")
	from, err1 := strconv.Atoi(a)
	to, err2 := strconv.Atoi(b)
	if !ok || err1 != nil || err2 != nil || from != tlsVerifiedMajor || to < tlsVerifiedMajor || to > tlsVerifiedMajor+12 {
		return
	}
	verifiedThrough.Store(int32(to))
}

// chromeStable is the day each Chrome went to everyone (chromiumdash's
// stable_date; "early stable", a week before, reaches under 1% of users).
// The fortnight has holes — 159 came three weeks after 158 and 160 four after
// 159 — so the days known are written down, and past the last of them a major
// is taken to come every two weeks.
var chromeStable = [...]time.Time{
	time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC),  // 157
	time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC), // 158
	time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC),  // 159
	time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC),   // 160
	time.Date(2027, 1, 19, 0, 0, 0, 0, time.UTC),  // 161
	time.Date(2027, 2, 2, 0, 0, 0, 0, time.UTC),   // 162
}

// chromeMajorAt is the Chrome stable on a day: 157 for a clock behind its
// release, and for one ahead no more than chromeAhead releases past the
// Chrome the TLS and HTTP/2 of this build were checked against, so the
// headers cannot run away from the handshake under them, nor a wrong clock
// name a Chrome that does not exist.
func chromeMajorAt(now time.Time) int {
	const base = 157
	v := base
	for i, day := range chromeStable {
		if !now.Before(day) {
			v = base + i
		}
	}
	if last := chromeStable[len(chromeStable)-1]; !now.Before(last) {
		v += int(now.Sub(last) / (14 * 24 * time.Hour))
	}
	return min(v, max(tlsVerifiedMajor, int(verifiedThrough.Load()))+chromeAhead)
}

func chromeUA() string { return chromeUAFor(chromeMajor()) }

// chromeUAFor is the User-Agent of Chrome of major v.
func chromeUAFor(major int) string {
	v := strconv.Itoa(major)
	return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + v + ".0.0.0 Safari/537.36"
}

func chromeUACH() string { return chromeUACHFor(chromeMajor()) }

// chromeUACHFor is Sec-CH-UA as Chrome of major v sends it. Chromium makes
// the GREASE brand and the order of the three brands from the major version
// (user_agent_utils.cc, seed = major), so one version always sends the same
// string: Chrome 133 sends "Not(A:Brand";v="99", "Google Chrome";v="133",
// "Chromium";v="133". A random order per request is no Chrome's.
func chromeUACHFor(v int) string { return uaCHFor("Google Chrome", v) }

// uaCHFor is chromeUACHFor for any Chromium browser: Edge makes its list the
// same way with its own brand, and Edge 131 sends "Microsoft Edge";v="131",
// "Chromium";v="131", "Not_A Brand";v="24".
func uaCHFor(brand string, v int) string {
	chars := [...]string{" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"}
	greaseVersions := [...]string{"8", "99", "24"}
	orders := [6][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}
	vs := strconv.Itoa(v)
	in := [3]string{
		`"Not` + chars[v%len(chars)] + "A" + chars[(v+1)%len(chars)] + `Brand";v="` + greaseVersions[v%len(greaseVersions)] + `"`,
		`"Chromium";v="` + vs + `"`,
		`"` + brand + `";v="` + vs + `"`,
	}
	var out [3]string
	for i, at := range orders[v%len(orders)] {
		out[at] = in[i]
	}
	return out[0] + ", " + out[1] + ", " + out[2]
}

// browserHeadersAs is browserHeaders for the browser whose TLS the path
// wears. An edge that ends the TLS (a CDN's) sees the ClientHello and the
// headers together, and Edge's hello with Chrome's name in them is neither
// browser (KV-10). Edge differs from Chrome in the two headers that name it.
func browserHeadersAs(h http.Header, variant, fp string) {
	if strings.EqualFold(fp, "edge") {
		v := chromeMajor() // read once: the two versions in the name are one (KV-R6)
		setIfAbsent(h, "User-Agent", chromeUAFor(v)+" Edg/"+strconv.Itoa(v)+".0.0.0")
		setIfAbsent(h, "Sec-CH-UA", uaCHFor("Microsoft Edge", v))
	}
	browserHeaders(h, variant)
}

// PageHeaders adds the headers Chrome opens a page with.
func PageHeaders(h http.Header) { browserHeaders(h, "navigate") }

// browserHeaders adds the headers Chrome sends, for the request variant
// "ws" (a WebSocket upgrade), "fetch" (an XHTTP/gRPC request), "navigate"
// (opening a page) or an asset the page loads: "style", "script", "image",
// "favicon". Only headers not already set are added.
func browserHeaders(h http.Header, variant string) {
	setIfAbsent(h, "User-Agent", chromeUA())
	setIfAbsent(h, "Sec-CH-UA", chromeUACH())
	setIfAbsent(h, "Sec-CH-UA-Mobile", "?0")
	setIfAbsent(h, "Sec-CH-UA-Platform", `"Windows"`)
	setIfAbsent(h, "Accept-Language", "en-US,en;q=0.9")
	switch variant {
	case "ws":
		setIfAbsent(h, "Sec-Fetch-Mode", "websocket")
		setIfAbsent(h, "Sec-Fetch-Dest", "empty")
		setIfAbsent(h, "Sec-Fetch-Site", "same-origin")
		setIfAbsent(h, "Cache-Control", "no-cache")
		setIfAbsent(h, "Pragma", "no-cache")
		setIfAbsent(h, "Accept", "*/*")
	case "fetch":
		setIfAbsent(h, "Sec-Fetch-Mode", "cors")
		setIfAbsent(h, "Sec-Fetch-Dest", "empty")
		setIfAbsent(h, "Sec-Fetch-Site", "same-origin")
		setIfAbsent(h, "Priority", "u=1, i")
		setIfAbsent(h, "Cache-Control", "no-cache")
		setIfAbsent(h, "Pragma", "no-cache")
		setIfAbsent(h, "Accept", "*/*")
	case "navigate":
		setIfAbsent(h, "Upgrade-Insecure-Requests", "1")
		setIfAbsent(h, "Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")
		setIfAbsent(h, "Sec-Fetch-Site", "none")
		setIfAbsent(h, "Sec-Fetch-Mode", "navigate")
		setIfAbsent(h, "Sec-Fetch-User", "?1")
		setIfAbsent(h, "Sec-Fetch-Dest", "document")
		setIfAbsent(h, "Accept-Encoding", chromeAcceptEncoding)
		setIfAbsent(h, "Priority", "u=0, i")
	case "style", "script", "image", "favicon":
		const img = "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8"
		a := map[string][3]string{
			"style":   {"text/css,*/*;q=0.1", "u=0", "style"},
			"script":  {"*/*", "u=1", "script"},
			"image":   {img, "u=2, i", "image"},
			"favicon": {img, "u=1, i", "image"},
		}[variant]
		setIfAbsent(h, "Accept", a[0])
		setIfAbsent(h, "Sec-Fetch-Site", "same-origin")
		setIfAbsent(h, "Sec-Fetch-Mode", "no-cors")
		setIfAbsent(h, "Sec-Fetch-Dest", a[2])
		setIfAbsent(h, "Accept-Encoding", chromeAcceptEncoding)
		setIfAbsent(h, "Priority", a[1])
	}
}

// chromeAcceptEncoding is what Chrome asks for. Setting it turns off the
// http2 Transport's own gzip handling, so only requests whose body we do not
// read as a stream of our own (a page, an asset) or whose server never
// compresses (kilvater's tunnel) carry it.
const chromeAcceptEncoding = "gzip, deflate, br, zstd"

func setIfAbsent(h http.Header, k, v string) {
	if h.Get(k) == "" {
		h.Set(k, v)
	}
}

// mrandN is a non-cryptographic int in [0, n); used for padding lengths,
// where only variety matters.
func mrandN(n int) int { return rand.IntN(n) }

// PageClient asks through tr as a browser opens a page: it keeps the cookies a
// site sets on the way (one that sets a cookie and redirects would otherwise
// go round for ever), and a redirect of an address typed by hand carries no
// Referer. The cookies live as long as the client: one check, one client.
func PageClient(tr http.RoundTripper) *http.Client {
	jar, _ := cookiejar.New(nil) // no options, no error
	return &http.Client{Transport: tr, Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		req.Header.Del("Referer")
		return nil
	}}
}
