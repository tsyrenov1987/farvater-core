// Package catalogue loads the list of paths: either the open JSON catalogue
// (see docs/CATALOGUE-SPEC.md) or a plain base64 subscription of share links.
package catalogue

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/tsyrenov1987/farvater-core/wire"
)

// Labels are the optional per-path hints of the JSON catalogue.
type Labels struct {
	Rail        string `json:"rail,omitempty"`
	Net         string `json:"net,omitempty"`
	White       bool   `json:"white,omitempty"`
	Exit        string `json:"exit,omitempty"`  // ISO country of the path's exit, for the app to show
	Group       string `json:"group,omitempty"` // paths that come out at one address share a group
	BudgetBytes int64  `json:"budget_bytes,omitempty"`
	UDP         bool   `json:"udp,omitempty"`
	// Door names the entry the path goes in at ("cdnv": CDNvideo), from a
	// "#door=<name>" line: brain/gate.go lets plain vkturn paths in only while
	// a CDNvideo path answers.
	Door string `json:"door,omitempty"`
}

// Entry is one path of the catalogue.
type Entry struct {
	ID     string        `json:"id"`
	URI    string        `json:"uri"`
	Labels Labels        `json:"labels"`
	Spec   wire.PathSpec `json:"-"`
}

// Prior is a weak Beta prior for one path in one context.
type Prior struct {
	A float64 `json:"a"`
	B float64 `json:"b"`
}

// Catalogue is the parsed document.
type Catalogue struct {
	V           int                         `json:"v"`
	Title       string                      `json:"title"`
	Fingerprint string                      `json:"fingerprint"`
	Paths       []Entry                     `json:"paths"`
	ProbeURLs   []string                    `json:"probe_urls"`
	Priors      map[string]map[string]Prior `json:"priors"`
	FeedbackURL string                      `json:"feedback_url"`
	RefreshSec  int                         `json:"refresh_sec"`
	// ControlProbes replace the client's neutral foreign sites dialled to
	// tell a whitelist zone from the open internet (switchboard.Config): a
	// "#control=host,host" line of a plain list.
	ControlProbes []string `json:"control_probes,omitempty"`
	// RuPaths and RuDirect correct the client's Russian sites
	// (switchboard.Config RuPaths, RuNames): names, each with its subdomains,
	// sent over the paths after all, and names sent direct; "#rupaths=" and
	// "#rudirect=" lines of a plain list, comma-separated. No line moves the
	// switchboard's directOnly names onto the paths.
	RuPaths  []string `json:"ru_paths,omitempty"`
	RuDirect []string `json:"ru_direct,omitempty"`
	// Lag replaces the brain's answer-time rule (brain.Config LagMs,
	// LagFactor, LagGapMs): a "#lag=<ms>,<factor>,<gap ms>" line of a plain
	// list, so the provider can tune how eagerly a quicker path takes the
	// lead without a new build. nil: the client's own values.
	Lag    *Lag   `json:"lag,omitempty"`
	Source string `json:"-"`
}

// Lag is the answer-time rule: a leader whose median answer is over Ms gives
// the lead to a path answering Factor times and GapMs sooner.
type Lag struct {
	Ms     int64   `json:"ms"`
	Factor float64 `json:"factor"`
	GapMs  int64   `json:"gap_ms"`
}

// The bounds a "#lag=" line must keep, or it is ignored: below them the lead
// would follow the noise of a few answers (journals, 26.11: at 100 ms / x1.3 /
// 40 ms a third of the switches were not borne out by the next summary).
const (
	lagMinMs, lagMaxMs     = 50, 5000
	lagMinFactor, lagMaxFa = 1.1, 10.0
	lagMinGapMs, lagMaxGap = 20, 5000
)

// names reads a "#rupaths="/"#rudirect=" value: comma-separated names,
// lower-cased and without dots at the ends; a blank or a bare zone is dropped.
func names(v string) []string {
	var out []string
	for _, h := range strings.Split(v, ",") {
		h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), ".")
		if strings.Contains(h, ".") && !strings.ContainsAny(h, " /*") {
			out = append(out, h)
		}
	}
	return out
}

// ParseLag reads "<ms>,<factor>,<gap ms>"; ok is false when it is malformed
// or out of bounds.
func ParseLag(v string) (*Lag, bool) {
	f := strings.Split(v, ",")
	if len(f) != 3 {
		return nil, false
	}
	ms, err1 := strconv.ParseInt(strings.TrimSpace(f[0]), 10, 64)
	fa, err2 := strconv.ParseFloat(strings.TrimSpace(f[1]), 64)
	gap, err3 := strconv.ParseInt(strings.TrimSpace(f[2]), 10, 64)
	if err1 != nil || err2 != nil || err3 != nil ||
		ms < lagMinMs || ms > lagMaxMs || !(fa >= lagMinFactor && fa <= lagMaxFa) || gap < lagMinGapMs || gap > lagMaxGap {
		return nil, false
	}
	return &Lag{Ms: ms, Factor: fa, GapMs: gap}, true
}

// Load reads a catalogue from a URL or a local file path.
func Load(src string) (*Catalogue, error) {
	var body []byte
	var err error
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		body, err = Fetch(src)
	} else {
		body, err = os.ReadFile(src)
	}
	if err != nil {
		return nil, err
	}
	c, err := Parse(body)
	if err != nil {
		return nil, err
	}
	c.Source = src
	return c, nil
}

// Fetch downloads a catalogue or subscription body without parsing it, so a
// client can keep the last good copy for when the source is unreachable.
func Fetch(u string) ([]byte, error) {
	body, _, err := FetchWithProvider(u)
	return body, err
}

// UserAgent names the OS the core runs on ("farvater-core/0.1 (ios)"): one core
// serves the iPhone and the Android app, and a provider could not otherwise tell
// which app a subscriber uses. Same "name/version (os)" shape panels already parse.
//
// The trailing "ycdn-zone" tells the provider this core keeps "#door=ycdn"
// paths to a whitelist zone (brain/gate.go): the worker hands the Yandex CDN
// line only to such cores. "xquery" says the core speaks the xquery=1 shape of
// XHTTP (wire/xhttp.go: file path without a trailing slash, session and padding
// in the query): an older core would send such a line with a "/" a CDN refuses,
// so the worker hands CDN lines of that shape only to cores that name it.
// "kilext" says kilvater links may carry "ext=ts" (split paths end in a file
// extension, for CDN Timeweb); an older core refuses the link outright.
// "xprof" says the core reads the xquery request profile (xsp, xqp, xpp, xph,
// xpm, xum, xdp, xdk, xdc, xh: wire/spec.go) and "#door=<name>@zone" /
// "@paid" lines (brain/gate.go): a new CDN's line with them goes only to such
// cores, since an older one would drop the profile and send the old shape.
// "kilroll" says a kilvater split flow outlives the CDN cutting its
// connections (it moves to a new stream before the cut, and waits out the
// handshake pacing after one): field journals tell such cores apart.
var UserAgent = "farvater-core/0.1 (" + runtime.GOOS + ") ycdn-zone xquery kilext xprof kilroll"

// Device is what the subscription fetch says about the device, in the headers
// Remnawave and Marzban panels read from any client: x-hwid, x-device-os,
// x-ver-os, x-device-model. A panel with a device limit answers 404 to a fetch
// without x-hwid. The app sets it once; HWID is an id the app made for this
// install, not a hardware serial. Empty fields are not sent.
var Device struct{ HWID, OS, OSVersion, Model string }

// FetchWithProvider is Fetch that also reads what the provider says in the
// response headers (see Provider); the provider is nil when it said nothing.
func FetchWithProvider(u string) ([]byte, *Provider, error) {
	return FetchVia(u, nil, 20*time.Second)
}

// Transport carries the catalogue fetch. Its connections read like Chrome's
// (wire.BrowserTransport): Go's own ClientHello, every 30 minutes to the same
// doors, would mark both the client and the doors' addresses (F-125). Tests
// swap it.
var Transport = func(dial func(ctx context.Context, network, addr string) (net.Conn, error)) http.RoundTripper {
	return &wire.BrowserTransport{Dial: dial}
}

// FetchVia is FetchWithProvider whose connections dial through dial (nil:
// directly), bounded by timeout: the apps fetch through their running tunnel
// first this way.
func FetchVia(u string, dial func(ctx context.Context, network, addr string) (net.Conn, error), timeout time.Duration) ([]byte, *Provider, error) {
	cl := &http.Client{Timeout: timeout, Transport: Transport(dial), CheckRedirect: noDowngrade}
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/farvater-catalogue+json, text/plain;q=0.9, */*;q=0.5")
	for k, v := range map[string]string{"x-hwid": Device.HWID, "x-device-os": Device.OS, "x-ver-os": Device.OSVersion, "x-device-model": Device.Model} {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		if w := refusalWord(resp.Body); w != "" {
			return nil, nil, fmt.Errorf("catalogue: HTTP %d: %s", resp.StatusCode, w)
		}
		return nil, nil, fmt.Errorf("catalogue: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, nil, err
	}
	return body, ProviderFrom(resp.Header), nil
}

// noDowngrade follows redirects as Go does, except from https to anything
// else: a subscription asked over https must not end up read over plain http,
// where anyone on the path can swap the servers in it (Mythos M-004).
func noDowngrade(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("catalogue: stopped after 10 redirects")
	}
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("catalogue: redirect from https to %s refused", req.URL.Scheme)
	}
	return nil
}

// refusalWord is the one word a refusal's body is, when it is only that:
// Orden's server answers a code it will not serve with "expired", "revoked",
// "monthly_limit" or "daily_limit" (fvlog 14–21.11: the apps, seeing only
// "HTTP 403", took the saved catalogue, whose servers refuse the same key, and
// retried it all week). A firewall's or another provider's page is not one
// word, so the error stays "HTTP 403" for it and the apps keep the saved copy.
func refusalWord(body io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(body, 33))
	w := strings.TrimSpace(string(b))
	if len(w) < 3 || len(w) > 24 {
		return ""
	}
	for _, c := range w {
		if (c < 'a' || c > 'z') && c != '_' {
			return ""
		}
	}
	return w
}

// ErrNoPaths says the body parsed but held no path a client can use. A
// provider's placeholder line (security=none, 127.0.0.1) ends up here.
var ErrNoPaths = errors.New("catalogue: no supported paths")

// Parse accepts the JSON catalogue, a base64 subscription, plain share links,
// or another client's subscription (see foreign).
func Parse(body []byte) (*Catalogue, error) {
	t := strings.TrimSpace(strings.TrimPrefix(string(body), "\ufeff"))
	if links, ok := foreign(t); ok {
		t = links // another client's format, now share links
	} else if strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		if !strings.Contains(t, `"paths"`) {
			return nil, errors.New("catalogue: JSON of an unknown format")
		}
		var c Catalogue
		if err := json.Unmarshal([]byte(t), &c); err != nil {
			return nil, fmt.Errorf("catalogue json: %w", err)
		}
		for i := range c.Paths {
			s, err := wire.ParseURI(c.Paths[i].URI)
			if err != nil {
				return nil, fmt.Errorf("path %s: %w", c.Paths[i].ID, err)
			}
			if c.Paths[i].ID != "" {
				s.ID = c.Paths[i].ID
			} else {
				c.Paths[i].ID = s.ID
			}
			c.Paths[i].Spec = s
			if c.Paths[i].Labels.Rail == "" {
				c.Paths[i].Labels.Rail = s.Rail()
			}
		}
		return &c, nil
	}
	if t != "" && !strings.Contains(t, "://") {
		dec, err := decodeB64(t)
		if err != nil {
			return nil, errors.New("catalogue: neither JSON, nor share links, nor base64")
		}
		t = string(dec)
		if links, ok := foreign(strings.TrimSpace(t)); ok {
			t = links
		}
	}
	c := &Catalogue{V: 1} // a plain list carries no title
	sc := bufio.NewScanner(strings.NewReader(t))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	seen := map[string]int{}
	net := ""      // a "#net=<any|cell|wifi>" line labels the link after it
	white := false // so does a "#white" line: an entry allow-listed networks let through
	exit := ""     // and a "#exit=<country>" line: where the path comes out, for the app to show
	group := ""    // and a "#group=<name>" line: the paths that come out at one address
	door := ""     // and a "#door=<name>" line: the entry the path goes in at
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if v, ok := strings.CutPrefix(line, "#net="); ok {
			net = strings.TrimSpace(v)
			continue
		}
		if v, ok := strings.CutPrefix(line, "#exit="); ok {
			exit = strings.ToUpper(strings.TrimSpace(v))
			continue
		}
		if v, ok := strings.CutPrefix(line, "#group="); ok {
			group = strings.TrimSpace(v)
			continue
		}
		if v, ok := strings.CutPrefix(line, "#door="); ok {
			door = strings.TrimSpace(v)
			continue
		}
		if v, ok := strings.CutPrefix(line, "#control="); ok {
			c.ControlProbes = nil
			for _, h := range strings.Split(v, ",") {
				if h = strings.TrimSpace(h); h != "" {
					c.ControlProbes = append(c.ControlProbes, h)
				}
			}
			continue
		}
		if v, ok := strings.CutPrefix(line, "#rupaths="); ok {
			c.RuPaths = names(v)
			continue
		}
		if v, ok := strings.CutPrefix(line, "#rudirect="); ok {
			c.RuDirect = names(v)
			continue
		}
		if v, ok := strings.CutPrefix(line, "#lag="); ok {
			if l, ok := ParseLag(v); ok {
				c.Lag = l
			}
			continue
		}
		if line == "#white" {
			white = true
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lineNet, lineWhite, lineExit, lineGroup, lineDoor := net, white, exit, group, door
		net, white, exit, group, door = "", false, "", "", ""
		s, err := wire.ParseURI(line)
		if err != nil {
			continue // unsupported scheme or malformed: skip, never fail the whole list
		}
		seen[s.ID]++
		if seen[s.ID] > 1 {
			s.ID = fmt.Sprintf("%s#%d", s.ID, seen[s.ID])
		}
		c.Paths = append(c.Paths, Entry{ID: s.ID, URI: line, Labels: Labels{Rail: s.Rail(), Net: lineNet, White: lineWhite, Exit: lineExit, Group: lineGroup, Door: lineDoor, UDP: s.Kind == wire.KindHysteria2}, Spec: s})
	}
	if len(c.Paths) == 0 {
		return nil, ErrNoPaths
	}
	return c, nil
}

// Merge joins several catalogues into one, for a client that holds more than
// one: the switchboard then picks among all their paths by delivery. Paths keep
// their order, first catalogue first; a path already in (same URI) is left out,
// and an id already taken gets a suffix, its priors following it. Probe URLs are
// pooled; the title, fingerprint and refresh period are the first catalogue's.
// The feedback URL is kept only for a single catalogue: one provider's receipts
// never go to another.
func Merge(cs []*Catalogue) *Catalogue {
	if len(cs) == 1 {
		return cs[0]
	}
	out := &Catalogue{V: 1}
	uris, ids, probes := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, c := range cs {
		if i == 0 {
			out.Title, out.Fingerprint, out.RefreshSec, out.ControlProbes, out.Lag = c.Title, c.Fingerprint, c.RefreshSec, c.ControlProbes, c.Lag
			out.RuPaths, out.RuDirect = c.RuPaths, c.RuDirect
		}
		kept := map[string]string{} // id in c → id in out
		for _, e := range c.Paths {
			if uris[e.URI] {
				continue
			}
			uris[e.URI] = true
			id := e.ID
			for n := 2; ids[id]; n++ {
				id = fmt.Sprintf("%s#%d", e.ID, n)
			}
			ids[id] = true
			kept[e.ID] = id
			e.ID, e.Spec.ID = id, id
			out.Paths = append(out.Paths, e)
		}
		for ctx, ps := range c.Priors {
			for id, p := range ps {
				nid, ok := kept[id]
				if !ok {
					continue
				}
				if out.Priors == nil {
					out.Priors = map[string]map[string]Prior{}
				}
				if out.Priors[ctx] == nil {
					out.Priors[ctx] = map[string]Prior{}
				}
				out.Priors[ctx][nid] = p
			}
		}
		for _, u := range c.ProbeURLs {
			if !probes[u] {
				probes[u] = true
				out.ProbeURLs = append(out.ProbeURLs, u)
			}
		}
	}
	return out
}

func decodeB64(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' {
			return -1
		}
		return r
	}, s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("base64")
}
