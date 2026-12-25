// Package mobile is the gomobile-bindable surface of farvater-core used by the
// Android and iOS apps. Everything crosses the language boundary as strings,
// ints, bools and JSON; the app never sees Go types.
//
// The app owns the tunnel device and the socket-protection policy; this
// package only runs the switchboard on a loopback SOCKS5 port, closed by
// per-session credentials, and reports what it measured.
package mobile

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tsyrenov1987/farvater-core/catalogue"
	"github.com/tsyrenov1987/farvater-core/kilvater"
	"github.com/tsyrenov1987/farvater-core/switchboard"
	"github.com/tsyrenov1987/farvater-core/wire"
	"golang.org/x/net/idna"
)

// DefaultProbeURL is fetched by ProveDelivery when neither the caller nor the
// catalogue names a probe. 256 KiB: enough to cross a 16 KiB cut.
const DefaultProbeURL = "https://speed.cloudflare.com/__down?bytes=262144"

var (
	mu         sync.Mutex
	sb         *switchboard.Switchboard
	cancel     context.CancelFunc
	listen     string
	user, pass string
	probe      string
	memoryFile string
	hosted     []wire.Kind
	direct     []string
	ruDirect   = true

	running   *catalogue.Catalogue     // the catalogue sb runs (Reload compares against it)
	life      context.Context          // sb's serving context
	blockedOn bool                     // SetBlocked(true) holds
	endpoints map[string]wire.Endpoint // hosted doors the app handed over, for a reloaded sb
	draining  []context.CancelFunc     // switchboards a Reload replaced, finishing their flows
)

// Version is the core version string.
func Version() string { return switchboard.Version }

// SetMemoryLimit caps the Go runtime's memory at bytes (a soft limit: the
// collector runs harder as it nears the cap). An iOS packet tunnel gets about
// 50 MiB for the whole process and is killed past it, so the iOS app sets this
// before Start. Zero or less leaves the limit as it is.
func SetMemoryLimit(bytes int64) {
	if bytes > 0 {
		debug.SetMemoryLimit(bytes)
	}
}

// MemoryJSON reports the Go runtime's share of the process, so the iOS tunnel
// can tell the core's memory from the rest of its budget:
// {"total": bytes the runtime holds from the OS, "heap": live heap objects,
// "stacks": goroutine stacks, "goroutines": n, "valve": times the valve opened,
// "shed": new flows turned away under memory pressure}.
func MemoryJSON() string {
	s := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"},
		{Name: "/sched/goroutines:goroutines"},
	}
	metrics.Read(s)
	// The breath timer calls this four times a second, Start and Stop hold mu
	// for long: never wait on it. -1: not known now.
	active := int64(-1)
	if mu.TryLock() {
		active = 0
		if sb != nil {
			active = sb.ActiveFlows()
		}
		mu.Unlock()
	}
	return toJSON(map[string]int64{
		"total":      int64(s[0].Value.Uint64() - s[1].Value.Uint64()),
		"heap":       int64(s[2].Value.Uint64()),
		"stacks":     int64(s[3].Value.Uint64()),
		"goroutines": int64(s[4].Value.Uint64()),
		"valve":      int64(valveFired.Load()),
		"shed":       shedCount.Load(),
		"active":     active,
		"held":       kilvater.Held(),
	})
}

// SetMemoryFile names the file where the core keeps what it learned about each
// network between sessions; the apps call it before Start. Empty: nothing is
// kept on disk.
func SetMemoryFile(path string) {
	mu.Lock()
	defer mu.Unlock()
	memoryFile = path
}

// SetCrashFile names the file where the Go runtime also writes what it prints
// when the core dies of a panic or a fatal error (runtime/debug.SetCrashOutput):
// a released core has no symbols, so the system's own crash record shows only
// an offset in it. The file is emptied here; the app reads what an earlier run
// left before calling this. Empty: no such file.
func SetCrashFile(path string) error {
	if path == "" {
		return debug.SetCrashOutput(nil, debug.CrashOptions{})
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close() // SetCrashOutput keeps its own copy of the descriptor
	return debug.SetCrashOutput(f, debug.CrashOptions{})
}

// contextName maps the apps' network names onto the core's network keys
// (DESIGN §9): "wifi" or "wifi:<gateway hash>", "cell", "wired".
func contextName(network string) string {
	n := strings.ToLower(strings.TrimSpace(network))
	switch n {
	case "cellular", "mobile":
		return "cell"
	case "ethernet":
		return "wired"
	}
	return n
}

// SetDevice names the device to subscription providers (see
// catalogue.Device): hwid is an id the app made once for this install and
// keeps; os is "Android" or "iOS". Call it before the first fetch.
func SetDevice(hwid, os, osVersion, model string) {
	catalogue.Device.HWID, catalogue.Device.OS, catalogue.Device.OSVersion, catalogue.Device.Model = hwid, os, osVersion, model
}

// SetNetwork tells the running core the device moved to another network
// (names as for Start), so it resumes what it knows of that network without
// restarting the tunnel. A no-op when not running.
func SetNetwork(networkCtx string) {
	if s := current(); s != nil {
		s.SetNetwork(contextName(networkCtx))
	}
}

// SetBlocked tells the running core the system blocked the app's network, or
// gave it back (Android cuts a cached app off until a push wakes it): what
// fails meanwhile does not count against the paths, and once the network is
// back the next flow over each path dials a fresh connection instead of
// waiting on one that went quiet. A no-op when not running.
func SetBlocked(blocked bool) {
	mu.Lock()
	s := sb
	if s != nil {
		blockedOn = blocked
	}
	mu.Unlock()
	if s != nil {
		s.SetBlocked(blocked)
	}
}

// Start loads the catalogue and starts the switchboard on 127.0.0.1:socksPort.
// catalogueSrc is either an http(s) URL of a catalogue/subscription, or the
// catalogue text itself (JSON, base64 subscription, or share links).
// networkCtx names the network the receipts are filed under: "wifi" or
// "wifi:<gateway hash>", "cell" (or "cellular"), "wired" (or "ethernet").
// It returns once the SOCKS5 port is listening; the port accepts only the
// credentials SocksUser and SocksPass report, fresh for each Start.
func Start(catalogueSrc string, socksPort int, networkCtx string) error {
	mu.Lock()
	defer mu.Unlock()
	if sb != nil {
		return errors.New("already running")
	}
	cat, err := loadCatalogue(catalogueSrc)
	if err != nil {
		return err
	}
	cfg := config(cat, net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort)), rand.Text(), rand.Text(), contextName(networkCtx))
	s, err := switchboard.New(cfg, cat)
	if err != nil {
		return err
	}
	ctx, c := context.WithCancel(context.Background())
	if err := s.Start(ctx); err != nil {
		c()
		return err
	}
	sb, cancel, life, running = s, c, ctx, cat
	listen, user, pass = cfg.Listen, cfg.User, cfg.Pass
	probe = cfg.ProbeURL
	blockedOn, endpoints = false, map[string]wire.Endpoint{}
	return nil
}

// config is the switchboard's config for cat; mu held.
func config(cat *catalogue.Catalogue, listenOn, u, p, network string) switchboard.Config {
	cfg := switchboard.DefaultConfig()
	cfg.Listen = listenOn
	cfg.User, cfg.Pass = u, p
	if network != "" {
		cfg.Ctx = network
	}
	cfg.MemoryFile = memoryFile
	cfg.Hosted = hosted
	cfg.Direct = withoutProbes(direct, append([]string{DefaultProbeURL, FallbackProbeURL}, cat.ProbeURLs...))
	cfg.RuDirect = ruDirect
	// The leader's flows shared, in turn, with up to two proven paths of its
	// group (brain/spread.go). Only paths the catalogue labels #group= take
	// part, so the server decides: no labels, no spread.
	cfg.Brain.Spread = 3
	cfg.Pressed = pressed
	cfg.Tight = tight
	cfg.ProbeURL = DefaultProbeURL
	if len(cat.ProbeURLs) > 0 {
		cfg.ProbeURL = cat.ProbeURLs[0]
	}
	return cfg
}

func loadCatalogue(src string) (*catalogue.Catalogue, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return nil, errors.New("empty catalogue")
	}
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		return catalogue.Load(src)
	}
	return catalogue.Parse([]byte(src))
}

// Stop writes what the core learned to the memory file and shuts the
// switchboard down. It is safe to call when not running.
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	if sb != nil {
		_ = sb.SaveMemory()
	}
	if cancel != nil {
		cancel()
	}
	for _, c := range draining {
		c()
	}
	sb, cancel, life, running, draining = nil, nil, nil, nil, nil
}

// SetDirect names the sites that go straight to the network, around every
// path (banks that refuse foreign addresses, say), as DirectNames reads them;
// the apps call it before Start. Empty: none.
func SetDirect(names string) {
	mu.Lock()
	defer mu.Unlock()
	direct = switchboard.DirectNames(names)
}

// SetRuDirect turns off (or back on) sending Russian sites straight to the
// network (switchboard Config.RuDirect, on by default). The Android app turns
// it off when the person put only chosen apps in the tunnel: Android already
// keeps every other app, banks included, off it, and the person chose those
// apps to reach their sites, Yandex's too, through the paths. The state services
// portal goes direct all the same (switchboard directOnly). The apps call it
// before Start; a Reload takes the value then current.
func SetRuDirect(on bool) {
	mu.Lock()
	defer mu.Unlock()
	ruDirect = on
}

// withoutProbes leaves out the direct names that cover a delivery probe's
// host: a probe that went around the paths would prove a delivery no path made.
func withoutProbes(names, probeURLs []string) []string {
	var out []string
	for _, n := range names {
		covers := false
		for _, p := range probeURLs {
			if u, err := url.Parse(p); err == nil {
				h := strings.ToLower(u.Hostname())
				covers = covers || h == n || strings.HasSuffix(h, "."+n)
			}
		}
		if !covers {
			out = append(out, n)
		}
	}
	return out
}

// DirectNames returns, as a JSON array, the names SetDirect keeps from input,
// so the apps show exactly what the core will match; names in their own
// script ("сбербанк.рф", not "xn--80abap1arsf.xn--p1ai"), which SetDirect
// takes back as they are.
func DirectNames(input string) string {
	names := switchboard.DirectNames(input)
	for i, n := range names {
		if u, err := idna.Lookup.ToUnicode(n); err == nil {
			names[i] = u
		}
	}
	return toJSON(names)
}

// SetHostedKinds names the kinds of path the app runs beside the core,
// comma-separated ("olcrtc"); the apps call it before Start. Paths of a kind
// the app does not run are skipped.
func SetHostedKinds(kinds string) {
	mu.Lock()
	defer mu.Unlock()
	hosted = nil
	for _, k := range strings.Split(kinds, ",") {
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			hosted = append(hosted, wire.Kind(k))
		}
	}
}

// runnable counts the catalogue's paths this app runs: Start skips a hosted
// kind the app does not run, so the counts the apps show skip it too.
func runnable(c *catalogue.Catalogue) int {
	mu.Lock()
	kinds := hosted
	mu.Unlock()
	n := 0
	for _, e := range c.Paths {
		if !wire.IsHosted(e.Spec.Kind) || slices.Contains(kinds, e.Spec.Kind) {
			n++
		}
	}
	return n
}

// HostedJSON lists the running switchboard's hosted paths as
// [{"id","kind","provider","transport","options","room","key","want","up"}].
// The app keeps the transports of those with "want" up, hands each one's door
// to SetHostedEndpoint, and takes the others down. "[]" when not running.
func HostedJSON() string {
	s := current()
	if s == nil {
		return "[]"
	}
	h := s.Hosted()
	if h == nil {
		h = []switchboard.HostedPath{}
	}
	return toJSON(h)
}

// SetHostedEndpoint tells the running core that the hosted path id is up
// behind 127.0.0.1:port with these SOCKS5 credentials, or down (port 0).
func SetHostedEndpoint(id string, port int, user, pass string) {
	ep := wire.Endpoint{}
	if port > 0 {
		ep = wire.Endpoint{Addr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), User: user, Pass: pass}
	}
	mu.Lock()
	s := sb
	if s != nil {
		if ep.Addr == "" {
			delete(endpoints, id)
		} else {
			endpoints[id] = ep
		}
	}
	mu.Unlock()
	if s != nil {
		_ = s.SetEndpoint(id, ep)
	}
}

// SocksUser and SocksPass are the credentials of the running switchboard's
// SOCKS5 port; the tunnel presents them (RFC 1929). Other apps on the device
// can reach a loopback port but not these.
func SocksUser() string {
	mu.Lock()
	defer mu.Unlock()
	return user
}

// SocksPass: see SocksUser.
func SocksPass() string {
	mu.Lock()
	defer mu.Unlock()
	return pass
}

// Running reports whether the switchboard is up.
func Running() bool {
	mu.Lock()
	defer mu.Unlock()
	return sb != nil
}

// EnsureListening makes sure the SOCKS port takes connections, listening
// again on the same port when the system took the socket while the app slept.
// The apps call it when they come to the foreground, before their clients
// reconnect. Blocks up to two seconds; false if the port did not come back.
func EnsureListening() bool {
	s := current()
	if s == nil {
		return false
	}
	return s.EnsureListening(2 * time.Second)
}

func current() *switchboard.Switchboard {
	mu.Lock()
	defer mu.Unlock()
	return sb
}

func toJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// StatusJSON returns the switchboard status (paths, leader, breaker state).
func StatusJSON() string {
	s := current()
	if s == nil {
		return "{}"
	}
	return toJSON(s.Status())
}

// ScreenStatusJSON is StatusJSON for an app's screen, which asks every two
// seconds while it is in sight: the leader, the flow count, each path's row
// and the latest receipts, without what only the journal reads. Under the same
// names, so a reader of StatusJSON reads it as is; the journal keeps asking
// StatusJSON.
func ScreenStatusJSON() string {
	s := current()
	if s == nil {
		return "{}"
	}
	return toJSON(s.Screen())
}

// ReceiptsJSON returns the receipt history, oldest first.
func ReceiptsJSON() string {
	s := current()
	if s == nil {
		return "[]"
	}
	return toJSON(s.Receipts())
}

// JournalJSON returns the brain's decision journal.
func JournalJSON() string {
	s := current()
	if s == nil {
		return "[]"
	}
	return toJSON(s.Journal())
}

// JournalSinceJSON returns the decisions made at or after sinceMs (unix ms):
// what the app's journal reads on a change, without the hours before it.
func JournalSinceJSON(sinceMs int64) string {
	s := current()
	if s == nil {
		return "[]"
	}
	return toJSON(s.JournalSince(sinceMs))
}

// FetchCatalogue downloads a catalogue URL and returns JSON
// {"ok":true,"text":"...","paths":n,"title":"...","provider":{...}} or
// {"ok":false,"error":"..."}; provider (see catalogue.Provider) only when the
// response headers carried it. The app stores text as the last good copy and
// starts from it when the URL is unreachable.
func FetchCatalogue(catalogueURL string) string {
	body, prov, err := fetchCatalogue(strings.TrimSpace(catalogueURL))
	if err != nil {
		return toJSON(map[string]any{"ok": false, "error": err.Error()})
	}
	cat, err := catalogue.Parse(body)
	if err != nil {
		return toJSON(map[string]any{"ok": false, "error": err.Error()})
	}
	return toJSON(withProvider(map[string]any{"ok": true, "text": string(body), "paths": runnable(cat), "title": cat.Title}, prov))
}

// tunnelFetchTimeout bounds a catalogue fetch through the running tunnel;
// past it FetchCatalogue tries directly.
var tunnelFetchTimeout = 12 * time.Second

// fetchCatalogue gets a catalogue through the running tunnel first, by its
// SOCKS door as ProveDelivery does, so the request is not seen on the network
// beside the tunnel; directly when no tunnel runs here or it did not bring the
// catalogue (F-125). Either way the connection is Chrome's (catalogue.Transport).
func fetchCatalogue(u string) ([]byte, *catalogue.Provider, error) {
	s := current()
	mu.Lock()
	addr, su, sp := listen, user, pass
	mu.Unlock()
	if s != nil && addr != "" {
		body, prov, err := catalogue.FetchVia(u, func(ctx context.Context, _, hostport string) (net.Conn, error) {
			return socksConnect(ctx, addr, su, sp, hostport)
		}, tunnelFetchTimeout)
		if err == nil {
			return body, prov, nil
		}
	}
	return catalogue.FetchWithProvider(u)
}

func withProvider(m map[string]any, p *catalogue.Provider) map[string]any {
	if p != nil {
		m["provider"] = p
	}
	return m
}

// ImportCatalogue checks what a person pasted where a catalogue goes: a
// subscription link (as it is, without its scheme, inside another client's
// import link or inside a message), share links, a base64 subscription or a
// JSON catalogue. Returns JSON {"ok":true,"source":"...","text":"...","paths":n,
// "title":"...","provider":{...}}, source being what the app keeps and refreshes from (the link,
// or the text itself) and text the catalogue to start from; or
// {"ok":false,"error":"..."}.
func ImportCatalogue(input string) string {
	src := catalogue.Resolve(input)
	text := src
	var prov *catalogue.Provider
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		body, p, err := fetchCatalogue(src)
		if err != nil {
			return toJSON(map[string]any{"ok": false, "error": err.Error()})
		}
		text, prov = string(body), p
	}
	cat, err := catalogue.Parse([]byte(text))
	if err != nil {
		return toJSON(map[string]any{"ok": false, "error": err.Error()})
	}
	return toJSON(withProvider(map[string]any{"ok": true, "source": src, "text": text, "paths": runnable(cat), "title": cat.Title}, prov))
}

// MergeCatalogues joins catalogue texts into one for Start: the apps' "several
// catalogues at once". textsJSON is a JSON array of strings, each a catalogue
// JSON, a base64 subscription or share links (fetched already: no URLs). A text
// that doesn't parse is left out. Returns JSON {"ok":true,"text":"...","paths":n,
// "skipped":k}, or {"ok":false,"error":"..."} when none parses.
func MergeCatalogues(textsJSON string) string {
	var texts []string
	if err := json.Unmarshal([]byte(textsJSON), &texts); err != nil {
		return toJSON(map[string]any{"ok": false, "error": err.Error()})
	}
	var cs []*catalogue.Catalogue
	err := errors.New("no catalogues")
	for _, t := range texts {
		c, e := catalogue.Parse([]byte(t))
		if e != nil {
			err = e
			continue
		}
		cs = append(cs, c)
	}
	if len(cs) == 0 {
		return toJSON(map[string]any{"ok": false, "error": err.Error()})
	}
	m := catalogue.Merge(cs)
	text, e := json.Marshal(m)
	if e != nil {
		return toJSON(map[string]any{"ok": false, "error": e.Error()})
	}
	return toJSON(map[string]any{"ok": true, "text": string(text), "paths": runnable(m), "skipped": len(texts) - len(cs)})
}

// ValidateCatalogue parses a catalogue without starting anything and returns
// JSON {"ok":true,"paths":n,"title":"..."} or {"ok":false,"error":"..."} for
// the import screen.
func ValidateCatalogue(catalogueSrc string) string {
	cat, err := loadCatalogue(catalogueSrc)
	if err != nil {
		return toJSON(map[string]any{"ok": false, "error": err.Error()})
	}
	return toJSON(map[string]any{"ok": true, "paths": runnable(cat), "title": cat.Title})
}

// The probe in flight, for the apps' live counter: bytes read so far and the
// length the server announced (-1 when it sent none).
var probeRead, probeSize atomic.Int64

// ProofProgress returns JSON {"bytes":n,"total":m} for the latest
// ProveDelivery: while it runs, how much of the probe has arrived.
func ProofProgress() string {
	return toJSON(map[string]int64{"bytes": probeRead.Load(), "total": probeSize.Load()})
}

// countingDiscard drops the probe body, counting it into probeRead.
type countingDiscard struct{}

func (countingDiscard) Write(p []byte) (int, error) {
	probeRead.Add(int64(len(p)))
	return len(p), nil
}

// proof is the result of ProveDelivery.
type proof struct {
	OK          bool   `json:"ok"`
	Bytes       int64  `json:"bytes"`
	Ms          int64  `json:"ms"`
	FirstByteMs int64  `json:"first_byte_ms"`
	Path        string `json:"path,omitempty"`
	Rail        string `json:"rail,omitempty"`
	Error       string `json:"error,omitempty"`
	// Tried: what each flow of the probe did, see switchboard.ProbeTries.
	Tried []string `json:"tried,omitempty"`
}

// ProveDelivery fetches probeURL (https; empty means the catalogue's probe, or
// DefaultProbeURL) through the running switchboard — the same SOCKS5 door
// every app uses — and returns JSON describing what was actually delivered:
// bytes, total and first-byte time, and the path that carried it. The app
// shows "connected" only after this succeeds.
func ProveDelivery(probeURL string, timeoutMs int) string {
	s := current()
	mu.Lock()
	addr, su, sp := listen, user, pass
	asked := probeURL != ""
	if !asked {
		probeURL = probe
	}
	mu.Unlock()
	if s == nil {
		return toJSON(proof{Error: "not running"})
	}
	ctx, c := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer c()
	p := proveOnce(ctx, s, addr, su, sp, probeURL, asked)
	// The catalogue's probe got no answer at all: the probe's own site may be
	// what failed (a single target is a single point of failure), so the
	// second one is asked before the tunnel is called broken. Only a probe
	// the caller left to the core, and only with time left for it.
	if !asked && !p.OK && p.Bytes == 0 && probeURL != FallbackProbeURL {
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) >= fallbackProbeMin {
			if q := proveOnce(ctx, s, addr, su, sp, FallbackProbeURL, false); q.OK {
				q.Tried = switchboard.JoinProbeTries(p.Tried, q.Tried)
				return toJSON(q)
			}
		}
	}
	return toJSON(p)
}

// FallbackProbeURL is asked when the catalogue's probe gets no answer.
const FallbackProbeURL = "https://www.gstatic.com/generate_204"

// fallbackProbeMin: the fallback probe is tried only with this much time left.
const fallbackProbeMin = 3 * time.Second

// proveOnce fetches probeURL through the switchboard s and says what arrived.
// asPage asks as Chrome opens a page: some sites refuse anything that names
// itself a program, and the check would call such a site closed to this address.
func proveOnce(ctx context.Context, s *switchboard.Switchboard, addr, su, sp, probeURL string, asPage bool) proof {
	probeRead.Store(0)
	probeSize.Store(0)
	u, err := url.Parse(probeURL)
	if err != nil || u.Scheme != "https" {
		return proof{Error: "probe url must be https"}
	}
	// Chrome's TLS inside the tunnel too, not Go's (F-133); the connection
	// closes with the body, which ends the flow so its receipt is written.
	tr := &wire.BrowserTransport{
		Dial: func(ctx context.Context, _, hostport string) (net.Conn, error) {
			return socksConnect(ctx, addr, su, sp, hostport)
		},
	}
	start := time.Now()
	var first time.Duration
	trace := &httptrace.ClientTrace{GotFirstResponseByte: func() { first = time.Since(start) }}
	req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", probeURL, nil)
	client := &http.Client{Transport: tr}
	if asPage {
		client = wire.PageClient(tr)
		wire.PageHeaders(req.Header)
	} else {
		req.Header.Set("User-Agent", "farvater-probe/"+switchboard.Version)
	}
	resp, err := client.Do(req)
	if err != nil {
		p := proof{Ms: time.Since(start).Milliseconds(), Error: err.Error()}
		// What the paths it waited on did: their receipts are written as the
		// flows close, a moment after the request gives up.
		// (not into the time the second probe needs)
		wait := 300 * time.Millisecond
		if dl, ok := ctx.Deadline(); ok {
			if left := time.Until(dl) - fallbackProbeMin; left > 0 && left < wait {
				wait = left
			}
		}
		p.Tried = switchboard.FailedProbeTries(s.Receipts, u.Hostname(), start.UnixMilli(), time.Since(start), wait)
		return p
	}
	probeSize.Store(resp.ContentLength)
	n, rerr := io.Copy(countingDiscard{}, resp.Body)
	resp.Body.Close()
	p := proof{Bytes: n, Ms: time.Since(start).Milliseconds(), FirstByteMs: first.Milliseconds()}
	if rerr != nil {
		p.Error = rerr.Error()
	} else if resp.StatusCode/100 != 2 {
		p.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
	} else {
		p.OK = true
	}
	// Name the path that carried it: this probe's receipt. The receipt is
	// written when the flow closes, which can trail the body by up to the
	// remote-drain window, so wait for it briefly.
	host := u.Hostname()
	since := start.UnixMilli()
	for deadline := time.Now().Add(3 * time.Second); p.Path == "" && time.Now().Before(deadline); {
		rs := s.Receipts()
		for i := len(rs) - 1; i >= 0; i-- {
			if rs[i].Dst == host && rs[i].At >= since && rs[i].FbMs >= 0 {
				p.Path = rs[i].Path
				break
			}
		}
		if p.Path == "" {
			time.Sleep(50 * time.Millisecond)
		}
	}
	p.Tried = switchboard.ProbeTries(s.Receipts(), host, since)
	if p.Path != "" {
		for _, ps := range s.Status().Paths {
			if ps.ID == p.Path {
				p.Rail = ps.Rail
			}
		}
	}
	return p
}

// socksConnect opens a SOCKS5 CONNECT through the local switchboard,
// authenticating as user/pass.
func socksConnect(ctx context.Context, socksAddr, user, pass, hostport string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || len(host) > 255 {
		return nil, errors.New("bad target")
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	fail := func(e error) (net.Conn, error) { c.Close(); return nil, e }
	if _, err := c.Write([]byte{5, 1, 2}); err != nil {
		return fail(err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(c, greet[:]); err != nil || greet[0] != 5 || greet[1] != 2 {
		return fail(errors.New("socks: greeting refused"))
	}
	creds := append([]byte{1, byte(len(user))}, user...)
	creds = append(append(creds, byte(len(pass))), pass...)
	if _, err := c.Write(creds); err != nil {
		return fail(err)
	}
	if _, err := io.ReadFull(c, greet[:]); err != nil || greet[1] != 0 {
		return fail(errors.New("socks: credentials refused"))
	}
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return fail(err)
	}
	if rep[1] != 0 {
		return fail(fmt.Errorf("socks: connect status %d", rep[1]))
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}
