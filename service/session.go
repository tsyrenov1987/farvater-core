// Package service is what stays running on Windows between the person's
// clicks: it holds the tunnel with the machine's rights, so the window asks
// for nothing and starts like any program. The window talks to it in lines of
// JSON (Handle); the connecting itself follows the phones' FarvaterVpnService:
// fetch the catalogue, start the switchboard, prove a delivery, and only then
// route the machine into the tunnel.
package service

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tsyrenov1987/farvater-core/brain"
	"github.com/tsyrenov1987/farvater-core/catalogue"
	"github.com/tsyrenov1987/farvater-core/desktop"
	"github.com/tsyrenov1987/farvater-core/switchboard"
	"github.com/tsyrenov1987/farvater-core/wire"
)

// Version is the build's own, set with -ldflags -X.
var Version = switchboard.Version

// What a failed connection tells the window (TunnelState.Reason).
const (
	reasonNoCatalogue = "NO_CATALOGUE"
	reasonCatalogue   = "CATALOGUE"
	reasonEstablish   = "ESTABLISH"
	reasonTunnel      = "TUNNEL"
)

const (
	proofTimeout = 15 * time.Second
	defaultProbe = "https://speed.cloudflare.com/__down?bytes=262144" // 256 KiB, what the phones prove with

	// Catalogue refresh, as CatalogueRefresh on the phones.
	refreshDefault = time.Hour
	refreshMin     = 30 * time.Minute
	refreshMax     = 12 * time.Hour
	refreshRetry   = 5 * time.Minute
	refreshSettle  = 10 * time.Second
	refreshNetGap  = 5 * time.Minute
)

// retryDelays is the pause after each failed proof.
var retryDelays = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second, 30 * time.Second}

// A replaced switchboard finishes its open flows for at most drainMax.
var (
	drainMax  = 10 * time.Minute
	drainTick = 5 * time.Second
)

// Proof is what a delivery test measured.
type Proof struct {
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

// State is what the window shows.
type State struct {
	State   string `json:"state"` // off, loading, proving, on, failed
	Attempt int    `json:"attempt,omitempty"`
	Error   string `json:"error,omitempty"`
	// Tried: while proving, what the flows of the attempt before did (Proof.Tried).
	Tried     []string `json:"tried,omitempty"`
	Proof     *Proof   `json:"proof,omitempty"`
	SinceMs   int64    `json:"since_ms,omitempty"`
	FromSaved bool     `json:"from_saved,omitempty"`
	Reason    string   `json:"reason,omitempty"`
	Detail    string   `json:"detail,omitempty"`
	// Unpaid and UpdatedMs are what the service keeps of the subscription, in
	// every state: the window says why the term it shows is old, and reads the
	// subscription again when a fresh one has come.
	Unpaid    bool  `json:"unpaid,omitempty"`
	UpdatedMs int64 `json:"updated_ms,omitempty"`
}

// Prefs is what the service remembers, in the folder only the machine and
// administrators can read (it holds the access code).
type Prefs struct {
	Source    string              `json:"source,omitempty"`
	Text      string              `json:"text,omitempty"`
	Title     string              `json:"title,omitempty"`
	Paths     int                 `json:"paths,omitempty"`
	UpdatedMs int64               `json:"updatedMs,omitempty"`
	Provider  *catalogue.Provider `json:"provider,omitempty"`
	// Unpaid: the last answer about the code was 402, this computer's add-on
	// is not paid; Provider is then what was known before it.
	Unpaid    bool `json:"unpaid,omitempty"`
	Autostart bool `json:"autostart,omitempty"`
	// Wanted is a connection the person left on: a service restarted after a
	// crash brings it back, as the phones' sticky service does.
	Wanted bool `json:"wanted,omitempty"`
	// Direct is the person's own list of sites that go around the tunnel
	// (Steam's downloads, say), as typed: switchboard.DirectNames reads it.
	Direct string `json:"direct,omitempty"`
	// Apps is the person's list of programs that go around the tunnel
	// (Windows), as typed: desktop.AppNames reads it.
	Apps string `json:"apps,omitempty"`
	// Only, OnlySites and OnlyApps are «only the chosen over the VPN»
	// (desktop.SetOnly): while on, only those sites (switchboard.DirectNames)
	// and programs (desktop.AppNames, Windows) use the tunnel, as typed.
	Only      bool   `json:"only,omitempty"`
	OnlySites string `json:"onlySites,omitempty"`
	OnlyApps  string `json:"onlyApps,omitempty"`
}

// System is the machine routed into the tunnel (*desktop.System).
type System interface {
	desktop.Packets
	Down()
}

// nodeKeeper is a System that routes the catalogue's servers past itself
// (Windows: a filtering antivirus opens the paths' connections without the
// core's pin); it hears of the servers a fresh catalogue brings.
type nodeKeeper interface {
	KeepNodes(nodes []netip.Addr)
}

// follower is a System that reports the machine moving to another network.
type follower interface {
	Follow(ctx context.Context, changed func(network string))
}

// Hooks are the parts that touch the machine and the network.
type Hooks struct {
	Fetch func(url string) ([]byte, *catalogue.Provider, error)
	Up    func(nodes []netip.Addr, logf func(string, ...any)) (System, error)
	Serve func(ctx context.Context, sys System, serve desktop.Conns, user, pass string, logf func(string, ...any)) error
	// Prove is nil for the real delivery test.
	Prove func(ctx context.Context, sb *switchboard.Switchboard, user, pass, probeURL string) Proof
	Sleep func(ctx context.Context, d time.Duration) bool
	// After, when set, replaces the timer between catalogue refreshes.
	After func(d time.Duration) <-chan time.Time
	// Doors, when set, gives the origins of Orden's signed list of doors
	// (SignedDoors); it is asked only when every built-in mirror failed.
	Doors func() []string
}

// RealHooks routes the actual machine.
func RealHooks() Hooks {
	return Hooks{
		Fetch: catalogue.FetchWithProvider,
		Up: func(nodes []netip.Addr, logf func(string, ...any)) (System, error) {
			s, err := desktop.Up(desktop.Options{Nodes: nodes, Logf: logf})
			if err != nil {
				return nil, err
			}
			return s, nil
		},
		Serve: func(ctx context.Context, sys System, serve desktop.Conns, user, pass string, logf func(string, ...any)) error {
			_, err := desktop.Start(ctx, sys, serve, user, pass, logf)
			return err
		},
		Doors: SignedDoors,
	}
}

// fetched is a catalogue that loaded and parsed.
type fetched struct {
	source   string
	text     string
	cat      *catalogue.Catalogue
	paths    int
	provider *catalogue.Provider
}

// Session is the one connection of this machine.
type Session struct {
	hooks Hooks
	dir   string
	logf  func(string, ...any)

	mu       sync.Mutex
	state    State
	prefs    Prefs
	imported *fetched // what the last import brought; save takes only this
	cancel   context.CancelFunc
	done     chan struct{}
	live     *live
	closed   bool

	proofRead, proofSize atomic.Int64
	netKick              chan struct{}
}

// New reads what was saved in dir.
func New(dir string, hooks Hooks, logf func(string, ...any)) *Session {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if hooks.Sleep == nil {
		hooks.Sleep = sleep
	}
	if hooks.After == nil {
		hooks.After = time.After
	}
	s := &Session{hooks: hooks, dir: dir, logf: logf, state: State{State: "off"}, netKick: make(chan struct{}, 1)}
	if b, err := os.ReadFile(s.prefsFile()); err == nil {
		if err := json.Unmarshal(b, &s.prefs); err != nil {
			logf("prefs: %v", err)
		}
		desktop.SetApps(desktop.AppNames(s.prefs.Apps))
		desktop.SetOnly(s.prefs.Only, switchboard.DirectNames(s.prefs.OnlySites), desktop.AppNames(s.prefs.OnlyApps))
	}
	return s
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (s *Session) prefsFile() string { return filepath.Join(s.dir, "prefs.json") }

// writePrefs is called with mu held.
func (s *Session) writePrefs() {
	b, _ := json.Marshal(s.prefs)
	_ = os.MkdirAll(s.dir, 0o700)
	tmp := s.prefsFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		err = os.Rename(tmp, s.prefsFile())
		if err != nil {
			s.logf("prefs: %v", err)
		}
	} else {
		s.logf("prefs: %v", err)
	}
}

// Resume connects when the service starts, if the person asked for that or
// left a connection on before a crash.
func (s *Session) Resume() {
	s.mu.Lock()
	p := s.prefs
	s.mu.Unlock()
	if p.Source != "" && (p.Autostart || p.Wanted) {
		s.Connect()
	}
}

// Connect starts a connection, replacing the one there is.
func (s *Session) Connect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	prev := s.done
	if s.cancel != nil {
		s.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.cancel, s.done = cancel, done
	s.state = State{State: "loading"}
	s.prefs.Wanted = true
	s.writePrefs()
	go func() {
		defer close(done)
		defer cancel()
		if prev != nil {
			<-prev
		}
		if ctx.Err() == nil {
			s.run(ctx)
		}
	}()
}

// Disconnect ends the connection; the window sees it off at once, the
// machine is put back in the background.
func (s *Session) Disconnect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	s.state = State{State: "off"}
	s.prefs.Wanted = false
	s.writePrefs()
}

// Close ends everything and waits. machineOff is the computer shutting down:
// the next boot connects only if the person asked for that.
func (s *Session) Close(machineOff bool) {
	s.mu.Lock()
	s.closed = true
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	if machineOff && s.prefs.Wanted {
		s.prefs.Wanted = false
		s.writePrefs()
	}
	done := s.done
	s.mu.Unlock()
	if done != nil {
		<-done
	}
}

// publish shows a state, unless this run has been told to stop: whoever
// stopped it has set the state already.
func (s *Session) publish(ctx context.Context, st State) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() == nil {
		s.state = st
	}
}

func (s *Session) fail(ctx context.Context, reason, detail string) {
	s.logf("failed: %s %s", reason, detail)
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	s.state = State{State: "failed", Reason: reason, Detail: detail}
	s.prefs.Wanted = false
	s.writePrefs()
}

// CurrentState is what the window polls.
func (s *Session) CurrentState() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state
	st.Unpaid, st.UpdatedMs = s.prefs.Unpaid, s.prefs.UpdatedMs
	return st
}

func explained(err error) string {
	if e := desktop.Explain(err); e != nil {
		return e.Error()
	}
	return err.Error()
}

func runnable(c *catalogue.Catalogue) int {
	n := 0
	for _, e := range c.Paths {
		if !wire.IsHosted(e.Spec.Kind) {
			n++
		}
	}
	return n
}

func (s *Session) fetchOne(url string) (*fetched, error) {
	body, prov, err := s.hooks.Fetch(url)
	if err != nil {
		return nil, err
	}
	cat, err := catalogue.Parse(body)
	if err != nil {
		return nil, err
	}
	return &fetched{source: url, text: string(body), cat: cat, paths: runnable(cat), provider: prov}, nil
}

// fetch tries the source's mirrors; a person's disconnect does not wait for
// a mirror's timeout.
func (s *Session) fetch(ctx context.Context, source string) (*fetched, error) {
	type result struct {
		f   *fetched
		err error
	}
	ch := make(chan result, 1)
	go func() {
		var r result
		// walk tells whether it got the catalogue or the server's answer
		// about the code (or was stopped).
		walk := func(urls []string, door func(string) bool) bool {
			for _, u := range urls {
				if ctx.Err() != nil {
					return true
				}
				r.f, r.err = s.fetchOne(u)
				// A door's refusal is not final: it is a path on a relay's
				// site, and a 404 there may be the site's, not the server's
				// answer about the code.
				if r.err == nil || unpaid(r.err) || settled(r.err) && !door(u) {
					return true
				}
			}
			return false
		}
		tried := mirrors(source)
		if !walk(tried, isDoor) && s.hooks.Doors != nil {
			// Every built-in name failed: the doors Orden signed since may
			// stand where these were cut. Their refusals are doors' too, and
			// when none of them answers, the built-in names' failure is told.
			built := r
			if more := signedMirrors(source, s.hooks.Doors, tried); len(more) > 0 && !walk(more, func(string) bool { return true }) {
				r = built
			}
		}
		ch <- r
	}()
	select {
	case r := <-ch:
		return r.f, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Session) remember(f *fetched) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prefs.Text, s.prefs.Paths, s.prefs.Provider = f.text, f.paths, f.provider
	s.prefs.Unpaid = false
	s.prefs.UpdatedMs = time.Now().UnixMilli()
	s.writePrefs()
}

// refused keeps that the server asked for this computer's add-on. The tunnel
// goes on with the saved copy: the server gives notice before it closes one.
// An answer that the whole subscription is over takes its place. Any other
// failure says nothing about the payment and changes nothing, and neither does
// an answer older than the copy saved now (had: its time when it was asked).
func (s *Session) refused(source string, had int64, err error) {
	no := unpaid(err)
	if !no && !over(err) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.prefs.Source == source && s.prefs.UpdatedMs == had && s.prefs.Unpaid != no { // not another code, saved meanwhile
		s.prefs.Unpaid = no
		s.writePrefs()
	}
}

func (s *Session) config(cat *catalogue.Catalogue, user, pass, network string) switchboard.Config {
	cfg := switchboard.DefaultConfig()
	cfg.User, cfg.Pass = user, pass
	if network != "" {
		cfg.Ctx = network
	}
	cfg.RuDirect, cfg.DirectName = true, desktop.DirectName
	cfg.RuDialTimeout, cfg.RuRetryAfter = desktop.RuDialTimeout, desktop.RuRetryAfter
	desktop.Quick(&cfg.Brain)
	cfg.Log = directFailures(s.logf)
	cfg.ProbeURL = defaultProbe
	if len(cat.ProbeURLs) > 0 {
		cfg.ProbeURL = cat.ProbeURLs[0]
	}
	s.mu.Lock()
	direct := s.prefs.Direct
	s.mu.Unlock()
	cfg.Direct = withoutProbes(switchboard.DirectNames(direct), append([]string{defaultProbe, fallbackProbe}, cat.ProbeURLs...))
	cfg.MemoryFile = filepath.Join(s.dir, "memory.json")
	return cfg
}

// live is the running switchboard; a fresh catalogue replaces it under the
// open tunnel.
type live struct {
	user, pass string
	run        context.Context // the session's run: a swapped-in switchboard lives under it

	swap sync.Mutex // one switchboard change at a time (catalogue refresh, direct list)

	mu     sync.Mutex
	sb     *switchboard.Switchboard
	cat    *catalogue.Catalogue
	life   context.Context
	cancel context.CancelFunc
	keep   nodeKeeper // the tunnel, once up, when it routes the servers
}

func (l *live) current() *switchboard.Switchboard {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sb
}

func (s *Session) setLive(l *live) {
	s.mu.Lock()
	s.live = l
	s.mu.Unlock()
}

func (s *Session) run(ctx context.Context) {
	s.mu.Lock()
	p := s.prefs
	s.mu.Unlock()
	if p.Source == "" {
		s.fail(ctx, reasonNoCatalogue, "")
		return
	}

	f, err := s.fetch(ctx, p.Source)
	if ctx.Err() != nil {
		return
	}
	s.refused(p.Source, p.UpdatedMs, err)
	fromSaved := false
	var cat *catalogue.Catalogue
	provider := p.Provider
	switch {
	case err == nil:
		s.remember(f)
		cat, provider = f.cat, f.provider
	case p.Text != "":
		s.logf("catalogue: %v; using the saved copy", err)
		fromSaved = true
		if cat, err = catalogue.Parse([]byte(p.Text)); err != nil {
			s.fail(ctx, reasonCatalogue, err.Error())
			return
		}
	default:
		s.fail(ctx, reasonCatalogue, explained(err))
		return
	}

	l := &live{user: rand.Text(), pass: rand.Text(), cat: cat, run: ctx}
	sb, err := switchboard.New(s.config(cat, l.user, l.pass, ""), cat)
	if err != nil {
		s.fail(ctx, reasonCatalogue, err.Error())
		return
	}
	l.sb = sb
	l.life, l.cancel = context.WithCancel(ctx)
	defer l.cancel()
	sb.Attach(l.life)
	s.setLive(l)
	defer func() {
		_ = l.current().SaveMemory()
		s.setLive(nil)
	}()
	s.logf("%d paths, saved copy: %v", len(sb.Paths()), fromSaved)

	// Nothing of the machine has changed yet: without a network this just
	// waits, and the person's internet stays as it was.
	probe := defaultProbe
	if len(cat.ProbeURLs) > 0 {
		probe = cat.ProbeURLs[0]
	}
	prove := s.hooks.Prove
	if prove == nil {
		prove = s.prove
	}
	var proof Proof
	var tried []string
	for attempt, last := 1, ""; ; attempt++ {
		s.publish(ctx, State{State: "proving", Attempt: attempt, Error: last, Tried: tried})
		proof = prove(ctx, sb, l.user, l.pass, probe)
		if ctx.Err() != nil {
			return
		}
		if proof.OK {
			break
		}
		last, tried = proof.Error, proof.Tried
		s.logf("proof %d: %s", attempt, last)
		if !s.hooks.Sleep(ctx, retryDelays[min(attempt, len(retryDelays))-1]) {
			return
		}
	}

	sys, err := s.hooks.Up(desktop.NodeAddrs(cat), s.logf)
	if err != nil {
		s.fail(ctx, reasonEstablish, err.Error())
		return
	}
	defer sys.Down()
	if k, ok := sys.(nodeKeeper); ok {
		l.mu.Lock()
		l.keep = k
		l.mu.Unlock()
	}
	serve := func(ctx context.Context, c net.Conn) { l.current().ServeConn(ctx, c) }
	if err := s.hooks.Serve(ctx, sys, serve, l.user, l.pass, s.logf); err != nil {
		s.fail(ctx, reasonTunnel, err.Error())
		return
	}
	on := State{State: "on", Proof: &proof, SinceMs: time.Now().UnixMilli(), FromSaved: fromSaved}
	s.publish(ctx, on)
	s.logf("on: %s %s, %d ms to the first byte", proof.Path, proof.Rail, proof.FirstByteMs)
	if fw, ok := sys.(follower); ok {
		go fw.Follow(ctx, func(network string) {
			s.logf("network changed: %s", network)
			l.current().SetNetwork(network)
			select {
			case s.netKick <- struct{}{}:
			default:
			}
		})
	}
	first := everyMs(provider)
	if fromSaved {
		first = refreshRetry
	}
	s.refresh(ctx, l, p.Source, first)
}

func everyMs(p *catalogue.Provider) time.Duration {
	if p == nil || p.UpdateHours <= 0 {
		return refreshDefault
	}
	return min(max(time.Duration(p.UpdateHours)*time.Hour, refreshMin), refreshMax)
}

// refresh keeps the catalogue current under the open tunnel until ctx ends.
func (s *Session) refresh(ctx context.Context, l *live, source string, first time.Duration) {
	nextAt, triedAt := time.Now().Add(first), time.Now()
	for {
		kicked := false
		select {
		case <-ctx.Done():
			return
		case <-s.hooks.After(max(time.Until(nextAt), time.Second)):
		case <-s.netKick:
			kicked = true
		}
		if kicked {
			if time.Since(triedAt) < refreshNetGap {
				continue
			}
			if !s.hooks.Sleep(ctx, refreshSettle) {
				return
			}
		}
		triedAt = time.Now()
		s.mu.Lock()
		had := s.prefs.UpdatedMs
		s.mu.Unlock()
		f, err := s.fetch(ctx, source)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.logf("catalogue refresh: %v", err)
			s.refused(source, had, err)
			nextAt = time.Now().Add(refreshRetry)
			continue
		}
		s.remember(f)
		s.savedCopyGone(ctx)
		changed, err := s.reload(ctx, l, f.cat)
		s.logf("catalogue refresh: changed=%v paths=%d err=%v", changed, f.paths, err)
		nextAt = time.Now().Add(everyMs(f.provider))
		if err != nil && strings.HasPrefix(err.Error(), "restricted") {
			nextAt = time.Now().Add(refreshRetry)
		}
	}
}

// savedCopyGone takes the "using the saved copy" note off once a fresh
// catalogue has come.
func (s *Session) savedCopyGone(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() == nil && s.state.State == "on" {
		s.state.FromSaved = false
	}
}

// reload gives the open tunnel a fresh catalogue (mobile.Reload on the
// phones): same paths change nothing; otherwise a new switchboard takes over
// with what the session has learned, and the flows open on the old one
// finish there.
func (s *Session) reload(ctx context.Context, l *live, cat *catalogue.Catalogue) (bool, error) {
	l.swap.Lock()
	defer l.swap.Unlock()
	l.mu.Lock()
	had := l.cat
	l.mu.Unlock()
	if samePaths(had, cat) {
		return false, nil
	}
	return true, s.replace(ctx, l, cat)
}

// replace hands the open tunnel a new switchboard built from cat and the
// session's settings now; the flows open on the old one finish there. The
// caller holds l.swap.
func (s *Session) replace(ctx context.Context, l *live, cat *catalogue.Catalogue) error {
	l.mu.Lock()
	old := l.sb
	l.mu.Unlock()
	restricted := old.Restricted()
	_ = old.SaveMemory()
	next, err := switchboard.New(s.config(cat, l.user, l.pass, strings.TrimSuffix(old.Ctx(), brain.RestrictedSuffix)), cat)
	if err != nil {
		return err
	}
	if restricted { // the new one starts where the old one stood
		next.EnterRestricted()
	}
	if ctx.Err() != nil {
		next.Discard()
		return ctx.Err()
	}
	next.Inherit(old)
	life, cancel := context.WithCancel(ctx)
	next.Attach(life)
	l.mu.Lock()
	oldLife, oldCancel := l.life, l.cancel
	l.sb, l.cat, l.life, l.cancel = next, cat, life, cancel
	keep := l.keep
	l.mu.Unlock()
	if keep != nil {
		keep.KeepNodes(desktop.NodeAddrs(cat))
	}
	if n := strings.TrimSuffix(old.Ctx(), brain.RestrictedSuffix); n != "" {
		next.SetNetwork(n) // the machine moved while the new one was built
	}
	go drain(old, oldLife, oldCancel)
	return nil
}

func drain(old *switchboard.Switchboard, ctx context.Context, c context.CancelFunc) {
	t := time.NewTicker(drainTick)
	defer t.Stop()
	until := time.Now().Add(drainMax)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if old.Active() == 0 || time.Now().After(until) {
			c()
			return
		}
	}
}

func samePaths(a, b *catalogue.Catalogue) bool {
	if a == nil || b == nil {
		return false
	}
	return slices.Equal(pathKeys(a), pathKeys(b))
}

func pathKeys(c *catalogue.Catalogue) []string {
	out := make([]string, 0, len(c.Paths))
	for _, e := range c.Paths {
		l, _ := json.Marshal(e.Labels)
		out = append(out, e.ID+"\x00"+e.URI+"\x00"+string(l))
	}
	slices.Sort(out)
	return out
}

// setDirect keeps the person's list of sites around the tunnel and, with the
// tunnel open, gives it a switchboard that knows the list: nothing is
// reconnected, flows already open finish as they began.
func (s *Session) setDirect(text string) []string {
	s.mu.Lock()
	s.prefs.Direct = text
	s.writePrefs()
	l := s.live
	s.mu.Unlock()
	if l != nil {
		l.swap.Lock()
		l.mu.Lock()
		cat := l.cat
		l.mu.Unlock()
		if err := s.replace(l.run, l, cat); err != nil {
			s.logf("direct list: %v", err)
		}
		l.swap.Unlock()
	}
	return switchboard.DirectNames(text)
}

// setApps keeps the person's list of programs around the tunnel. The engine
// reads it for every new connection, so nothing is reconnected.
func (s *Session) setApps(text string) []string {
	names := desktop.AppNames(text)
	s.mu.Lock()
	s.prefs.Apps = text
	s.writePrefs()
	s.mu.Unlock()
	desktop.SetApps(names)
	return names
}

// setOnly keeps «only the chosen over the VPN» and its two lists. The engine
// reads it for every new connection, so nothing is reconnected.
func (s *Session) setOnly(on bool, sites, programs string) map[string]any {
	names, apps := switchboard.DirectNames(sites), desktop.AppNames(programs)
	s.mu.Lock()
	s.prefs.Only, s.prefs.OnlySites, s.prefs.OnlyApps = on, sites, programs
	s.writePrefs()
	desktop.SetOnly(on, names, apps) // under the lock: two calls cannot leave the engine and the file apart
	s.mu.Unlock()
	return map[string]any{"ok": true, "on": on, "sites": names, "apps": apps}
}

// withoutProbes leaves out the direct names that cover a delivery probe's
// host: a probe that went around the paths would prove a delivery no path
// made (mobile.withoutProbes on the phones).
func withoutProbes(names, probeURLs []string) []string {
	out := []string{}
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

// directFailures passes on only the switchboard's lines about a failed
// direct dial (a listed or Russian site the computer's own network did not
// reach): the one thing service.log cannot tell otherwise, without a receipt
// line for every flow.
func directFailures(logf func(string, ...any)) func(string, ...any) {
	return func(format string, args ...any) {
		for _, p := range []string{"direct %s: %v", "ru direct %s: %v", "udp ru direct %s: %v", "direct only %s: %v"} {
			if strings.HasPrefix(format, p) {
				logf(format, args...)
				return
			}
		}
	}
}
