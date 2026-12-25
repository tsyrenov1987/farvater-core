// Package switchboard is the local SOCKS5 front door. It owns the app sockets,
// asks the brain which path to use, drives wires, and turns what happened into
// receipts. It contains no transport code and no selection math.
package switchboard

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tsyrenov1987/farvater-core/brain"
	"github.com/tsyrenov1987/farvater-core/catalogue"
	"github.com/tsyrenov1987/farvater-core/wire"
)

// Version of the core; the CLI prints it and the admin API reports it.
const Version = "0.1.0-dev"

// Config of a switchboard.
type Config struct {
	Listen string
	Ctx    string // network context the receipts are filed under at start; SetNetwork changes it
	Brain  brain.Config

	// MemoryFile, when set, keeps what the brain learned about each network
	// between sessions (DESIGN §9): read by New, written every
	// MemorySaveEvery, on a network change and by SaveMemory.
	MemoryFile      string
	MemorySaveEvery time.Duration

	// WhiteProbes are allow-listed sites a restricted mobile network still
	// lets through. When no path connects, they are dialled directly: an
	// answer means the network is up and shuts the paths out. Empty: never.
	WhiteProbes []string

	// ControlProbes are neutral foreign sites, not blocked and on no
	// operator's list, each in a network of its own. On a cellular network
	// they are dialled directly beside WhiteProbes: allow-listed sites
	// answering while none of these does is a whitelist zone, both answering
	// is the open internet (brain.Verdict). The catalogue's "#control=" line
	// replaces them. Empty: the network is never asked.
	ControlProbes []string

	// Hosted names the kinds of path the app runs beside the core
	// (wire.IsHosted): they start asleep and wake when the app hands their
	// door to SetEndpoint. A path of a hosted kind not named here is skipped.
	Hosted []wire.Kind

	// Direct names the sites whose flows go straight to the network, around
	// every path (serveDirect): a name covers its subdomains, an IP address
	// only itself. In DirectNames form. Empty: none.
	Direct []string

	// RuDirect sends Russian sites straight to the network too (ru.go): the
	// .ru, .su and .рф zones, big Russian services and "what is my IP"
	// services by name, Russian addresses by address. A site whose direct
	// dial fails goes over the paths for a while. The probes' hosts never go.
	// The directOnly names (ru.go) go direct and never over a path, whatever
	// this, RuPaths and the person's own list say.
	RuDirect bool
	// DirectName, when set, adds names to RuDirect's on the same terms: it is
	// asked with RuDirect on and for names only, and a site whose direct dial
	// fails goes over the paths for a while (desktop.DirectName; nil on phones).
	DirectName func(host string) bool
	// RuPaths are names RuDirect leaves to the paths and RuNames names it
	// sends direct, each with its subdomains, before its own lists: set from
	// the catalogue's "#rupaths=" and "#rudirect=" lines, so a newly blocked
	// Russian site, or one blocked by mistake, needs no new build.
	RuPaths, RuNames []string
	// RuDialTimeout bounds a Russian site's direct dial, the name lookup
	// included, and RuRetryAfter is how long the site then goes over the paths
	// (ru.go's values when zero, made for phones on allow-listed networks). A
	// computer's paths are all foreign, and a bank refuses a foreign address:
	// it waits longer and comes back sooner.
	RuDialTimeout time.Duration
	RuRetryAfter  time.Duration

	// User and Pass, when set, make SOCKS5 clients authenticate (RFC 1929).
	// The mobile apps set fresh random ones each session: every app on the
	// device can reach a loopback port, and an open proxy there would show it
	// the exit address.
	User, Pass string

	// ProbeURL is the https volume probe a sweep fetches over each path
	// (brain/sweep.go). Empty: no sweeps.
	ProbeURL string

	// Pressed, when set and true, refuses new flows at once (a SOCKS failure
	// the app sees as a reset and retries): an iOS tunnel past about 50 MiB is
	// killed with every flow it carries, so near that line a burst of new
	// flows is turned away rather than let in. The flows already running are
	// left alone. Nil: never.
	Pressed func() bool

	// Tight, when set and true, holds the core's own sweeps back (sweep.go):
	// a sweep opens up to SweepMax probe flows and the leader's at once, past
	// Pressed, and on a network that resets often they came as memory peaked
	// (iOS builds 66-81: half the tunnel's high-memory marks had a trip or a
	// lead change in the two minutes before, against 14% of moments at
	// random). The sweep is put off, not dropped: it runs once memory is back
	// down. The app's flows and the paths they may take are untouched. Nil:
	// never.
	Tight func() bool

	DialTimeout      time.Duration
	FirstByteTimeout time.Duration
	FirstPayloadWait time.Duration
	StallMs          int64
	PreludeCap       int
	ReceiptHistory   int

	Log func(format string, args ...any)
}

// DefaultConfig returns the defaults the CLI uses.
func DefaultConfig() Config {
	return Config{
		Listen:           "127.0.0.1:1080",
		Ctx:              "default",
		Brain:            brain.DefaultConfig(),
		DialTimeout:      8 * time.Second,
		FirstByteTimeout: 6 * time.Second,
		FirstPayloadWait: 500 * time.Millisecond,
		StallMs:          4000,
		PreludeCap:       64 * 1024,
		ReceiptHistory:   200,
		MemorySaveEvery:  2 * time.Minute,
		WhiteProbes:      []string{"ya.ru", "vk.com", "gosuslugi.ru"},
		// Wikimedia, GitHub, OSUOSL, the Internet Archive, Fastly: all five
		// answered from a Russian network on 18.11.2026.
		ControlProbes: []string{"www.wikipedia.org", "github.com", "www.debian.org", "archive.org", "www.python.org"},
	}
}

// A restricted-network check runs at most this often and gives up after whiteProbeTimeout.
const (
	whiteProbeEveryMs = 60_000
	whiteProbeTimeout = 4 * time.Second
)

// carried counts the bytes one path has carried this session, both ways,
// flows still running and UDP included: the apps draw its live flow from how
// it grows.
type carried struct{ up, down atomic.Int64 }

// Switchboard serves SOCKS5 and keeps the brain fed.
type Switchboard struct {
	cfg     Config
	cat     *catalogue.Catalogue
	wires   map[string]wire.Wire
	infos   map[string]brain.PathInfo
	carried map[string]*carried
	order   []string
	Skipped []string

	handshake time.Duration // bounds an app's SOCKS5 handshake

	// net is done once the device leaves the network a dial began on (dialCtx).
	net atomic.Pointer[netEpoch]

	mu       sync.Mutex
	b        *brain.Brain
	receipts []brain.Receipt
	savedAt  int64  // last periodic memory write
	saveSeq  uint64 // memory snapshots taken
	probing  bool   // a restricted-network check is out
	probedAt int64
	probe    func(ctx context.Context, hosts []string) bool
	zprobing bool  // a zone check is out (checkZone)
	zprobed  int64 // when the last one began
	count    func(ctx context.Context, hosts []string) int
	udpBack  map[string]int64 // path → until when UDP tries it last (udp.go)
	wantTill map[string]int64 // hosted path → until when it is wanted up (Hosted)
	ruFailed map[string]int64 // listed or Russian site → until when it goes over the paths (ru.go)

	probeHosts []string // the delivery probes' hosts: never sent around the paths

	// served and blocked count the session's receipts as PathStatus does, but
	// on every network at once (a path's counts are its network's and change
	// with it) and without the switchboard's own probes (probeHost): what the
	// apps asked for and got, or got a block signature instead.
	served, blocked int64
	slept           int64 // the session's receipts of flows the device slept through: neither served nor blocked
	probeHost       string

	lostAt sync.Map // path → when a flow open across a sleep asked on it and heard nothing (ms)

	life context.Context // the serving context, for the switchboard's own flows (sweeps)

	lnMu   sync.Mutex
	ln     net.Listener // the SOCKS listener the accept loop waits on
	lnAddr string

	handing atomic.Int32  // the accept loop's handover state (handover.go)
	letGone chan struct{} // closed once the accept loop let the listener go
	retired bool          // handed over: the memory file is the next switchboard's

	saveMu  sync.Mutex // one memory write at a time, never an older snapshot over a newer one
	written uint64

	started time.Time
	flows   atomic.Int64
	active  atomic.Int64
	retries atomic.Int64
	// The governor's queue: handshakes it made wait, their wait in all and
	// the longest one (ms). What a burst of flows on a per-flow path costs.
	paced, pacedMs, pacedMaxMs atomic.Int64
	udp                        atomic.Int64
	direct                     atomic.Int64
	shed                       atomic.Int64 // flows refused while Pressed
}

// labTune, when set (only by the chaos lab's build, sleep_chaos.go), changes
// the config New is given.
var labTune func(*Config)

// labForeign, when set (only by the chaos lab's build), answers the zone
// check's foreign sites in place of dialling them.
var labForeign func(hosts []string) int

// New builds wires for every supported path of the catalogue and a brain over them.
func New(cfg Config, cat *catalogue.Catalogue) (*Switchboard, error) {
	if labTune != nil {
		labTune(&cfg)
	}
	if len(cat.ControlProbes) > 0 {
		cfg.ControlProbes = cat.ControlProbes
	}
	if len(cat.RuPaths) > 0 {
		cfg.RuPaths = cat.RuPaths
	}
	if len(cat.RuDirect) > 0 {
		cfg.RuNames = cat.RuDirect
	}
	if l := cat.Lag; l != nil {
		cfg.Brain.LagMs, cfg.Brain.LagFactor, cfg.Brain.LagGapMs = l.Ms, l.Factor, l.GapMs
	}
	s := &Switchboard{cfg: cfg, cat: cat, handshake: 10 * time.Second, wires: map[string]wire.Wire{}, infos: map[string]brain.PathInfo{}, carried: map[string]*carried{}, started: time.Now(), savedAt: nowMs(), probe: probeWhite, count: probeCount, udpBack: map[string]int64{}, wantTill: map[string]int64{}, ruFailed: map[string]int64{}, letGone: make(chan struct{})}
	if f := labForeign; f != nil {
		s.count = func(_ context.Context, hosts []string) int { return f(hosts) }
	}
	s.newEpoch()
	var infos []brain.PathInfo
	hosts := make([]string, 0, len(cat.Paths))
	for _, e := range cat.Paths {
		hosts = append(hosts, e.Spec.Host)
	}
	ips := resolveIPs(hosts)
	for _, e := range cat.Paths {
		if wire.IsHosted(e.Spec.Kind) && !slices.Contains(cfg.Hosted, e.Spec.Kind) {
			s.Skipped = append(s.Skipped, e.ID+": "+string(e.Spec.Kind)+" paths are not run by this app")
			continue
		}
		w, err := wire.Build(e.Spec)
		if err != nil {
			s.Skipped = append(s.Skipped, e.ID+": "+err.Error())
			continue
		}
		info := brain.PathInfo{ID: e.ID, SNI: e.Spec.ServerSNI(), IP: ips[e.Spec.Host], Rail: e.Spec.Rail(), White: e.Labels.White, Net: e.Labels.Net, Group: e.Labels.Group, Door: e.Labels.Door, NotHTTP: !e.Spec.HTTPLike()}
		s.wires[e.ID] = w
		if cw, ok := w.(wire.ConnWatcher); ok {
			id := e.ID
			// Off the connection's goroutine: it may be closing under a lock of ours.
			cw.WatchConns(func(end wire.ConnEnd, bytes int64, made time.Time) { go s.noteConnEnd(id, end, bytes, made) })
		}
		s.infos[e.ID] = info
		s.carried[e.ID] = &carried{}
		s.order = append(s.order, e.ID)
		infos = append(infos, info)
	}
	if len(infos) == 0 {
		return nil, errors.New("switchboard: no usable paths")
	}
	s.b = brain.New(cfg.Brain, cfg.Ctx, infos, uint64(time.Now().UnixNano()))
	if u, err := url.Parse(cfg.ProbeURL); err == nil {
		s.probeHost = u.Hostname()
	}
	for _, p := range append([]string{cfg.ProbeURL}, cat.ProbeURLs...) {
		if u, err := url.Parse(p); err == nil && u.Hostname() != "" {
			s.probeHosts = append(s.probeHosts, strings.ToLower(u.Hostname()))
		}
	}
	for _, id := range s.order {
		if _, ok := s.wires[id].(wire.HostedWire); ok {
			s.b.Sleep(id, nowMs()) // until the app brings it up
		}
	}
	priors := map[string]map[string]brain.Prior{}
	for ctx, ps := range cat.Priors {
		priors[ctx] = map[string]brain.Prior{}
		for path, pr := range ps {
			priors[ctx][path] = brain.Prior{A: pr.A, B: pr.B}
		}
	}
	s.b.UseMemory(s.loadMemory(), priors, nowMs())
	// The handshakes are the process's, not one switchboard's: the newest
	// switchboard files them. Off the dial's goroutine, as with WatchConns.
	wire.WatchHandshakes(func(path string, gapMs int64, end wire.HandshakeEnd) { go s.noteHandshake(path, gapMs, end) })
	return s, nil
}

// loadMemory reads Config.MemoryFile. A missing or unreadable file starts an
// empty memory; no file configured, none at all.
func (s *Switchboard) loadMemory() *brain.Memory {
	if s.cfg.MemoryFile == "" {
		return nil
	}
	m := brain.NewMemory()
	if data, err := os.ReadFile(s.cfg.MemoryFile); err == nil {
		if err := json.Unmarshal(data, m); err != nil || m.V != 1 {
			s.logf("memory: unreadable (%v), starting empty", err)
			m = brain.NewMemory()
		}
	}
	if m.Ctx == nil {
		m.Ctx = map[string]map[string]brain.PathMemory{}
	}
	m.Prune(nowMs())
	return m
}

// snapshot serialises the brain's memory for writing; called under s.mu.
func (s *Switchboard) snapshot(now int64) ([]byte, uint64) {
	if s.retired || s.cfg.MemoryFile == "" {
		return nil, 0
	}
	m := s.b.Remember(now)
	if m == nil {
		return nil, 0
	}
	data, err := json.Marshal(m)
	if err != nil {
		return nil, 0
	}
	s.saveSeq++
	return data, s.saveSeq
}

func (s *Switchboard) writeMemory(data []byte, seq uint64) error {
	if data == nil {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if seq <= s.written {
		return nil
	}
	tmp := s.cfg.MemoryFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.cfg.MemoryFile); err != nil {
		return err
	}
	s.written = seq
	return nil
}

// SaveMemory writes what the brain learned to Config.MemoryFile now; the apps
// call it when the tunnel stops. A no-op without a file.
func (s *Switchboard) SaveMemory() error {
	s.mu.Lock()
	data, seq := s.snapshot(nowMs())
	s.mu.Unlock()
	return s.writeMemory(data, seq)
}

// SetNetwork tells the switchboard the device moved to another network
// ("wifi:<gateway hash>", "cell", "wired"; DESIGN §9). The brain files new
// evidence under it and resumes what it knows of it, with no restart: live
// flows finish on their paths. The restricted variant of the same network is
// kept.
func (s *Switchboard) SetNetwork(ctx string) {
	s.mu.Lock()
	old := s.b.Ctx()
	if ctx == "" || strings.TrimSuffix(old, brain.RestrictedSuffix) == ctx {
		s.mu.Unlock()
		return
	}
	now := nowMs()
	s.b.SwitchContext(ctx, now)
	leader := s.b.Leader()
	data, seq := s.snapshot(now)
	s.mu.Unlock()
	s.logf("network %s → %s (leader %s)", old, ctx, leader)
	_ = s.writeMemory(data, seq)
	// A filter counts handshakes by the client's address, and that is new.
	wire.ForgetHandshakes()
	wire.ForgetAddrs() // a name may answer with other addresses here
	// Dials begun on the network left behind hang to their timeout: end them.
	s.newEpoch()
	// Connections shared across flows were made on the network left behind.
	s.refreshAll(time.Now())
}

// SetBlocked tells the switchboard the system blocked the app's network on
// the same network, or gave it back (Android cuts a cached app off, resetting
// its sockets, until a push wakes it). What fails meanwhile is not the paths'
// doing (brain.Blocked). Once it is back, a connection shared across flows may
// have lost what it sent while blocked and wait out its retransmit timer: the
// next flow over each path dials a fresh one, and live flows finish where
// they are.
func (s *Switchboard) SetBlocked(blocked bool) {
	s.mu.Lock()
	if blocked {
		s.b.Blocked(nowMs())
		s.mu.Unlock()
		return
	}
	was := s.b.Unblocked(nowMs())
	s.mu.Unlock()
	if was {
		s.newEpoch() // dials begun while blocked went nowhere
	}
	s.refreshAll(time.Now())
}

// netEpoch is the time the device spends on one network.
type netEpoch struct {
	ctx    context.Context
	cancel context.CancelFunc
}

// newEpoch ends the dials begun before now (dialCtx): the network they went
// out on is gone, or the system had it blocked.
func (s *Switchboard) newEpoch() {
	e := &netEpoch{}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	if old := s.net.Swap(e); old != nil {
		old.cancel()
	}
}

// dialCtx is ctx with the dial timeout, ended early if the device changes
// network meanwhile; left then reports it, and the dial is worth making again.
func (s *Switchboard) dialCtx(ctx context.Context) (dctx context.Context, cancel context.CancelFunc, left func() bool) {
	return s.dialCtxFor(ctx, s.cfg.DialTimeout)
}

// dialCtxFor is dialCtx with a timeout of the caller's.
func (s *Switchboard) dialCtxFor(ctx context.Context, timeout time.Duration) (dctx context.Context, cancel context.CancelFunc, left func() bool) {
	e := s.net.Load()
	dctx, stop := context.WithTimeout(ctx, timeout)
	unhook := context.AfterFunc(e.ctx, stop)
	return dctx, func() { unhook(); stop() }, func() bool { return e.ctx.Err() != nil && ctx.Err() == nil }
}

// refreshAll refreshes every path at once and waits for none: a wire holds
// its lock while it dials, a dial begun on the network left behind hangs to
// its timeout, and one after another each such path held back every path
// after it, and the platform's network callback, for that long.
func (s *Switchboard) refreshAll(at time.Time) {
	for _, id := range s.order {
		if n, ok := s.wires[id].(wire.NetChanger); ok {
			n.NetChanged(at) // a few stores: nothing to wait for
		}
		if r, ok := s.wires[id].(wire.Refresher); ok {
			go r.Refresh(at)
		}
	}
}

// refresh makes the next flow over path dial a fresh connection when the
// path's wire shares one across flows (wire.Refresher) and made it before at.
func (s *Switchboard) refresh(path string, at time.Time) {
	if r, ok := s.wires[path].(wire.Refresher); ok {
		r.Refresh(at)
	}
}

// checkRestricted runs when no path connects: if an allow-listed site answers
// directly, the network is up and shuts the paths out, and the brain moves to
// (or stays in) the network's restricted variant. A result that arrives after
// the network changed is ignored. A path that answered while the check was out
// is not shut out: the network is up, and the brain stays where it is (its
// restricted variant would start over without the leader that answered).
// Neutral foreign sites (ControlProbes) are dialled beside the allow-listed
// ones: when they answer too, the internet is open and only the paths are
// down (a node or its route is out, as in the Hop179 outage of 24.11), so the
// network is up but not restricted. Without them every Wi-Fi with paths down
// read as a whitelist zone (KS-002).
func (s *Switchboard) checkRestricted(ctxAtStart string) {
	ctx, cancel := context.WithTimeout(context.Background(), whiteProbeTimeout)
	defer cancel()
	wc := make(chan bool, 1)
	go func() { wc <- s.probe(ctx, s.cfg.WhiteProbes) }()
	foreign := 0
	if len(s.cfg.ControlProbes) > 0 {
		foreign = s.count(ctx, s.cfg.ControlProbes)
	}
	up := <-wc
	open := foreign >= brain.VerdictOpenAnswers
	s.mu.Lock()
	s.probing = false
	same := s.b.Ctx() == ctxAtStart
	answered := s.b.AnsweredSince(s.probedAt)
	switch {
	case up && same && (answered || open):
		s.b.NetworkUp(nowMs())
	case up && same:
		s.b.EnterRestricted(nowMs())
	}
	ctxNow := s.b.Ctx()
	s.mu.Unlock()
	s.logf("no path connects; allow-listed sites answer: %v; foreign sites answering: %d of %d; a path answered since: %v; network %s", up && same, foreign, len(s.cfg.ControlProbes), answered, ctxNow)
}

// checkZone asks a cellular network directly, past the paths, whether it is a
// whitelist zone: allow-listed sites and neutral foreign sites are dialled
// side by side, and the brain takes the count (brain.NoteZoneProbe). The
// paths' own failures cannot tell: they fail for an address blocked, a node
// loaded, a poor radio. A result that arrives after the network changed is
// ignored.
func (s *Switchboard) checkZone(ctxAtStart string) {
	ctx, cancel := context.WithTimeout(context.Background(), whiteProbeTimeout)
	defer cancel()
	wc := make(chan bool, 1)
	go func() { wc <- s.probe(ctx, s.cfg.WhiteProbes) }()
	foreign := s.count(ctx, s.cfg.ControlProbes)
	white := <-wc
	s.mu.Lock()
	s.zprobing = false
	same := s.b.Ctx() == ctxAtStart
	if same {
		s.b.NoteZoneProbe(white, foreign, nowMs())
	}
	v := s.b.Verdict(nowMs())
	s.mu.Unlock()
	s.logf("zone check: allow-listed sites answer: %v; foreign sites answering: %d of %d; same network: %v; verdict %s", white, foreign, len(s.cfg.ControlProbes), same, v)
}

// probeWhite reports whether any of hosts completes a verified TLS handshake
// on port 443, dialled directly rather than through a path. The handshake is
// Chrome's: these go out in the open just as the paths stop answering.
func probeWhite(ctx context.Context, hosts []string) bool {
	res := probeHosts(ctx, hosts)
	for range hosts {
		if <-res {
			return true
		}
	}
	return false
}

// probeCount is probeWhite counting the hosts that answered, waiting for all.
func probeCount(ctx context.Context, hosts []string) int {
	res, n := probeHosts(ctx, hosts), 0
	for range hosts {
		if <-res {
			n++
		}
	}
	return n
}

func probeHosts(ctx context.Context, hosts []string) chan bool {
	res := make(chan bool, len(hosts))
	for _, h := range hosts {
		go func() {
			nd := wire.NewDialer(0)
			raw, err := nd.DialContext(ctx, "tcp", net.JoinHostPort(h, "443"))
			if err != nil {
				res <- false
				return
			}
			c, err := wire.ChromeHandshake(ctx, raw, h)
			if err != nil {
				raw.Close()
				res <- false
				return
			}
			c.Close()
			res <- true
		}()
	}
	return res
}

// lookupIP is resolveIP, replaced in tests.
var lookupIP = resolveIP

// resolveIPs resolves every distinct host once, all at the same time: a
// catalogue names a few servers on hundreds of lines, and with the resolver
// down each name costs its whole timeout. One after another that held the
// start, and every reload of the catalogue, for the sum of them.
func resolveIPs(hosts []string) map[string]string {
	out := make(map[string]string, len(hosts))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, h := range hosts {
		mu.Lock()
		_, seen := out[h]
		ip := net.ParseIP(h)
		if !seen {
			out[h] = h
			if ip != nil {
				out[h] = ip.String()
			}
		}
		mu.Unlock()
		if seen || ip != nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := lookupIP(h)
			mu.Lock()
			out[h] = got
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func resolveIP(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return host
	}
	return addrs[0].IP.String()
}

// Paths lists the usable path ids in catalogue order.
func (s *Switchboard) Paths() []string { return append([]string(nil), s.order...) }

// Serve accepts SOCKS5 connections until ctx ends.
func (s *Switchboard) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	return s.serveListener(ctx, ln)
}

// Start listens synchronously (so the caller knows the port is up) and serves
// in the background until ctx ends. Used by the mobile apps.
func (s *Switchboard) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	s.own(ctx, ln)
	go func() { _ = s.serveListener(ctx, ln) }()
	return nil
}

// own makes ln the switchboard's listener before the accept loop starts, so a
// Detach or EnsureListening right after Start (a catalogue reloaded at once)
// finds it instead of "not listening".
func (s *Switchboard) own(ctx context.Context, ln net.Listener) {
	s.mu.Lock()
	s.life = ctx
	s.mu.Unlock()
	s.lnMu.Lock()
	s.ln, s.lnAddr = ln, ln.Addr().String()
	s.lnMu.Unlock()
}

func (s *Switchboard) serveListener(ctx context.Context, ln net.Listener) error {
	s.own(ctx, ln)
	addr := ln.Addr().String()
	go func() {
		<-ctx.Done()
		s.lnMu.Lock()
		if s.ln != nil { // nil once handed over
			s.ln.Close()
		}
		s.lnMu.Unlock()
		for _, w := range s.wires {
			w.Close()
		}
	}()
	s.logf("listening on %s (%d paths, ctx=%s)", s.cfg.Listen, len(s.order), s.cfg.Ctx)
	for {
		c, err := ln.Accept()
		if err != nil {
			if s.handing.CompareAndSwap(letGo, detached) {
				close(s.letGone) // Detach takes the listener, open
				return nil
			}
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			// iOS takes the listening socket away from an app it suspends; the
			// app wakes to a port nobody listens on while Running still says yes.
			// Listen again on the same address: the clients keep the port and the
			// credentials they were given.
			s.logf("listener on %s failed (%v), listening again", addr, err)
			ln.Close()
			next, rerr := relisten(ctx, addr)
			if rerr != nil {
				return rerr
			}
			s.lnMu.Lock()
			s.ln, ln = next, next
			s.lnMu.Unlock()
			if ctx.Err() != nil {
				next.Close()
				return nil
			}
			continue
		}
		go s.handle(ctx, c)
	}
}

// EnsureListening checks that the SOCKS port still takes connections and,
// when it does not, has the accept loop listen again on the same address,
// waiting up to wait for the port to come back. iOS can take the listening
// socket of a suspended app without failing the Accept that waits on it: the
// app wakes to a refused port and the loop never learns. Closing the listener
// wakes that Accept with an error, and the loop listens again.
func (s *Switchboard) EnsureListening(wait time.Duration) bool {
	s.lnMu.Lock()
	ln, addr := s.ln, s.lnAddr
	s.lnMu.Unlock()
	if ln == nil {
		return false
	}
	if takesConnections(addr) {
		return true
	}
	s.logf("listener on %s refuses connections, listening again", addr)
	ln.Close()
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
		if takesConnections(addr) {
			return true
		}
	}
	return false
}

func takesConnections(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// relisten binds addr again, retrying while the old socket lets go of it,
// until ctx ends.
func relisten(ctx context.Context, addr string) (net.Listener, error) {
	delay := 50 * time.Millisecond
	for {
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			return ln, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		delay = min(delay*2, 2*time.Second)
	}
}

// nonGlobal are ranges that Go's netip does not flag but that mean nothing
// at a path's exit.
var nonGlobal = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // shared address space (CGNAT)
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking; the apps' tunnel and DNS addresses
}

// routable reports whether a destination can mean anything at a path's exit:
// any name, or a global unicast address outside private and shared ranges.
func routable(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return true
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range nonGlobal {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func classify(port int) brain.DstClass {
	switch port {
	case 443:
		return brain.DstTLS443
	case 53:
		return brain.DstDNS
	}
	return brain.DstOther
}

// serverSpeaksFirst reports the ports of protocols whose client says nothing
// until the server's greeting (FTP, SMTP, POP3, IMAP, MySQL): waiting for a
// first payload there only puts FirstPayloadWait before the dial.
func serverSpeaksFirst(port int) bool {
	switch port {
	case 21, 25, 110, 143, 587, 2525, 3306:
		return true
	}
	return false
}

func (s *Switchboard) handle(ctx context.Context, c net.Conn) {
	s.active.Add(1)
	defer s.active.Add(-1)
	_ = c.SetDeadline(time.Now().Add(s.handshake))
	req, err := readSocks5(c, s.cfg.User, s.cfg.Pass)
	if err != nil {
		c.Close()
		return
	}
	if req.Cmd == socksFwdUDP {
		if s.refused(c) {
			return
		}
		s.serveUDP(ctx, c)
		return
	}
	if !routable(req.Host) {
		// Refused at once, with no dial and no receipt: such a flow would only
		// file failures against healthy paths. The usual case is Android probing
		// DNS-over-TLS on the tunnel's own DNS address.
		_ = replySocks5(c, 2) // connection not allowed by ruleset
		c.Close()
		return
	}
	if s.refused(c) {
		return
	}
	if isDirectOnly(req.Host) {
		s.serveDirectOnly(ctx, c, req)
		return
	}
	if s.isDirect(req.Host) && !s.failedDirect(req.Host) && s.serveDirect(ctx, c, req) {
		return
	}
	if s.ruDirect(req.Host) && s.serveRuDirect(ctx, c, req) {
		return
	}
	// Counted only once admitted: scanners, the iOS tunnel's liveness probe
	// and refused targets are no app's connection. Counted before the reply,
	// so a client that has its reply already sees itself in Status.
	s.flows.Add(1)
	// A failed direct dial may have used up the handshake's time (on a computer
	// it lasts as long): the reply gets its own.
	_ = c.SetDeadline(time.Now().Add(s.handshake))
	if err := replySocks5(c, 0); err != nil {
		c.Close()
		return
	}
	f := &flow{
		s: s, client: c,
		target: wire.Target{Host: req.Host, Port: req.Port},
		class:  classify(req.Port),
		up:     make(chan []byte, 8),
		done:   make(chan struct{}),
	}
	// First payload: most apps send it right after the SOCKS reply. Carrying it
	// together with the proxy request saves a round trip.
	wait := s.cfg.FirstPayloadWait
	if serverSpeaksFirst(req.Port) {
		wait = time.Millisecond // nothing is coming: do not hold the dial for it
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	pb := wire.GetBuf()
	n, rerr := c.Read((*pb)[:16*1024])
	_ = c.SetDeadline(time.Time{})
	if n > 0 {
		f.prelude = append([]byte(nil), (*pb)[:n]...)
	}
	wire.PutBuf(pb)
	if rerr != nil {
		var ne net.Error
		if !errors.As(rerr, &ne) || !ne.Timeout() {
			c.Close()
			return
		}
	}
	if a, err := netip.ParseAddr(req.Host); err == nil && (req.Port == 443 || req.Port == 80 || namesSite(f.prelude)) && isRuIP(a) {
		var only bool
		if only, f.prelude = namedDirectOnly(c, f.prelude); only {
			s.pipeDirectOnly(ctx, c, req, f.prelude)
			return
		}
	}
	go f.readLoop()
	f.serve(ctx)
}

// refused turns c away under memory pressure (Config.Pressed).
func (s *Switchboard) refused(c net.Conn) bool {
	if s.cfg.Pressed == nil || !s.cfg.Pressed() {
		return false
	}
	s.shed.Add(1)
	_ = replySocks5(c, 1) // general failure
	c.Close()
	return true
}

func (s *Switchboard) pick(now int64, dst string, class brain.DstClass) brain.Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Pick(now, dst, class)
}

// held reports whether the wire's own pacing would refuse path's handshake now.
func (s *Switchboard) held(path string) bool {
	w := s.wires[path]
	p, ok := w.(wire.PacedWire)
	return ok && w.NeedsHandshake() && p.HandshakeHeld()
}

// spares adds to order, for each path in it whose handshake is held, the
// brain's next escape that is not held. The gate counts handshakes by server
// name, and several lines can share one (kilvater through Russian doors): after
// a storm of resets to it the brain, which does not see the gate, kept choosing
// the same held pair, and the flow closed at once while other paths stood ready.
// Only adds: the held paths stay in order and are passed over by the race.
func (s *Switchboard) spares(order []string) []string {
	n := 0
	for _, id := range order {
		if s.held(id) {
			n++
		}
	}
	ex := append([]string(nil), order...)
	for n > 0 {
		s.mu.Lock()
		p := s.b.Escape(nowMs(), ex)
		s.mu.Unlock()
		if p == "" {
			break
		}
		ex = append(ex, p)
		if !s.held(p) {
			order = append(order, p)
			n--
		}
	}
	return order
}

// lateWhite is the brain's white path to join a race whose dials, order, have
// all hung or failed (brain.LateWhite), passing over one whose handshake is
// held; "" when there is none.
func (s *Switchboard) lateWhite(order []string) string {
	ex := append([]string(nil), order...)
	for {
		s.mu.Lock()
		p := s.b.LateWhite(nowMs(), ex)
		s.mu.Unlock()
		if p == "" || !s.held(p) {
			return p
		}
		ex = append(ex, p)
	}
}

// pace waits for the governor's slot when dialling path means a handshake.
func (s *Switchboard) pace(ctx context.Context, path string) error {
	if !s.wires[path].NeedsHandshake() {
		return nil
	}
	// A handshake the wire's own pacing would refuse takes no slot here.
	if p, ok := s.wires[path].(wire.PacedWire); ok && p.HandshakeHeld() {
		return wire.ErrHandshakePaced
	}
	at := s.acquire(path)
	if wait := at - nowMs(); wait > 0 {
		from := nowMs()
		defer func() { s.notePaced(nowMs() - from) }()
		select {
		case <-time.After(time.Duration(wait) * time.Millisecond):
		case <-ctx.Done():
			s.release(path, at) // given up before its turn: the slot goes to the next dial
			return ctx.Err()
		}
	}
	return nil
}

// notePaced counts a handshake that waited ms in the governor's queue.
func (s *Switchboard) notePaced(ms int64) {
	s.paced.Add(1)
	s.pacedMs.Add(ms)
	for {
		m := s.pacedMaxMs.Load()
		if ms <= m || s.pacedMaxMs.CompareAndSwap(m, ms) {
			return
		}
	}
}

func (s *Switchboard) release(path string, at int64) {
	info := s.infos[path]
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.Gov.Release(info.SNI, info.IP, at)
}

func (s *Switchboard) acquire(path string) int64 {
	info := s.infos[path]
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Gov.Acquire(info.SNI, info.IP, nowMs())
}

func (s *Switchboard) noteGoodput(path string, busyDown, busyMs, startMs int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.NoteGoodput(path, busyDown, busyMs, startMs, nowMs())
	s.sweepDue(nowMs())
}

func (s *Switchboard) noteRace(path string, lost bool, startMs int64) {
	if s.b == nil {
		return // a bare test switchboard
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.NoteRace(path, lost, startMs, nowMs())
	if lost {
		s.sweepDue(nowMs())
	}
}

func (s *Switchboard) noteSlow(path string, heldDown, heldMs, startMs int64) {
	if s.b == nil {
		return // a bare test switchboard
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.NoteSlow(path, heldDown, heldMs, startMs, nowMs())
	s.sweepDue(nowMs())
}

func (s *Switchboard) noteStall(path string, startMs int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.NoteStall(path, startMs, nowMs())
	s.sweepDue(nowMs())
}

func (s *Switchboard) noteUnanswered(path string, startMs int64) {
	if s.b == nil {
		return // a bare test switchboard
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.NoteUnanswered(path, startMs, nowMs())
	s.sweepDue(nowMs())
}

// probeLost returns when the path last lost a sweep without delivering its
// probe, if it has not led since (brain.ProbeLost); 0 if not.
func (s *Switchboard) probeLost(path string) int64 {
	if s.b == nil {
		return 0 // a bare test switchboard
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.ProbeLost(path)
}

// leaderHeld reports whether a flow on the leader was held back lately
// (brain.LeaderHeld): the network is slow there too.
func (s *Switchboard) leaderHeld(now int64) bool {
	if s.b == nil {
		return false // a bare test switchboard
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.LeaderHeld(now)
}

func (s *Switchboard) noteAnswered(path string, startMs int64) {
	if s.b == nil {
		return // a bare test switchboard
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.NoteAnswered(path, startMs, nowMs())
}

// tripped reports whether the breaker avoids a path now.
func (s *Switchboard) tripped(path string, now int64) bool {
	if s.b == nil {
		return false // a bare test switchboard
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Breaker.Tripped(path, now)
}

// noteConnEnd tells the brain how a connection that path's flows shared ended,
// and with how many bytes carried.
func (s *Switchboard) noteConnEnd(path string, end wire.ConnEnd, bytes int64, made time.Time) {
	slept := sleptMs(made)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.b == nil {
		return // a bare test switchboard
	}
	how := brain.ConnOurs
	switch end {
	case wire.ConnEndFin:
		how = brain.ConnFin
	case wire.ConnEndReset:
		how = brain.ConnReset
	case wire.ConnEndDead:
		how = brain.ConnDead
	}
	s.b.NoteConnEnd(path, how, bytes, made.UnixMilli(), slept, nowMs())
}

// noteHandshake tells the brain of a TLS handshake made for path: how long
// after the previous one to the same name, and how it ended.
func (s *Switchboard) noteHandshake(path string, gapMs int64, end wire.HandshakeEnd) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.b == nil {
		return
	}
	how := brain.HsOK
	switch end {
	case wire.HandshakeFail:
		how = brain.HsFail
	case wire.HandshakeTimeout:
		how = brain.HsTimeout
	}
	s.b.NoteHandshake(path, gapMs, how, nowMs())
}

func (s *Switchboard) observe(r brain.Receipt) {
	s.mu.Lock()
	r.Ctx = s.b.Ctx()
	netDown := s.b.Drops.NetDown
	s.b.Observe(r)
	if s.probeHost == "" || r.Dst != s.probeHost {
		s.b.NoteQuiet(r)
		switch {
		case r.SleptMs >= brain.SleepGraceMs:
			// The brain does not hold these against the path (drop_sleep), nor do
			// the session's counts: a phone asleep loses its flows whatever the path.
			s.slept++
		case s.b.Drops.NetDown > netDown:
			// No path connects (drop_netdown): a network without the internet,
			// not a block. Counted in drops.netdown, not in the session's blocked.
		case r.DstRefused:
			// The path carried the question and the node's answer to it: the
			// brain drops it (drop_dst), and it is no block either.
		case r.Sig() != brain.SigNone:
			s.blocked++
		case r.FirstByte():
			s.served++
		}
	}
	s.receipts = append(s.receipts, r)
	if n := s.cfg.ReceiptHistory; n > 0 && len(s.receipts) > n {
		s.receipts = s.receipts[len(s.receipts)-n:]
	}
	now := nowMs()
	s.sweepDue(now)
	check := ""
	if len(s.cfg.WhiteProbes) > 0 && !s.probing && now-s.probedAt >= whiteProbeEveryMs && s.b.NetDown(now) {
		s.probing, s.probedAt, check = true, now, s.b.Ctx()
	}
	zone := ""
	if len(s.cfg.WhiteProbes) > 0 && len(s.cfg.ControlProbes) > 0 && !s.zprobing && s.b.ZoneProbeDue(now, s.zprobed) {
		s.zprobing, s.zprobed, zone = true, now, s.b.Ctx()
	}
	var data []byte
	var seq uint64
	if every := s.cfg.MemorySaveEvery.Milliseconds(); every > 0 && now-s.savedAt >= every {
		s.savedAt = now
		data, seq = s.snapshot(now)
	}
	s.mu.Unlock()
	if check != "" {
		go s.checkRestricted(check)
	}
	if zone != "" {
		go s.checkZone(zone)
	}
	_ = s.writeMemory(data, seq)
	s.logf("receipt %s %s wire=%dms fb=%dms down=%d up=%d dur=%dms stalls=%d dst=%s", r.Path, r.End, r.WireReadyMs, r.FirstByteMs, r.Down, r.Up, r.DurMs, r.Stalls, r.Dst)
}

func (s *Switchboard) logf(format string, args ...any) {
	if s.cfg.Log != nil {
		s.cfg.Log(format, args...)
	}
}

// answerStatusMs is how far back Status looks for a path's answer times: a
// journal's half hour, so a path that only carries a flow now and then still
// has a few. The brain decides on a shorter window of its own; no decision
// reads this one.
const answerStatusMs = 30 * 60_000

// PathStatus is one row of Status.
type PathStatus struct {
	ID             string             `json:"id"`
	Rail           string             `json:"rail"`
	Exit           string             `json:"exit,omitempty"` // the catalogue's country of the exit, when it names one
	Server         string             `json:"server"`
	Leader         bool               `json:"leader"`
	DelivMean      float64            `json:"deliv_mean"`
	FbMean         float64            `json:"fb_mean"`
	Receipts       int                `json:"receipts"`
	Recent15m      int                `json:"recent_15m"`
	P90FirstByteMs int64              `json:"p90_first_byte_ms"`
	Cut16          bool               `json:"cut16"`
	Parked         bool               `json:"parked"`
	Tripped        string             `json:"tripped,omitempty"`         // breaker signature while avoided as primary
	TrippedLeftMs  int64              `json:"tripped_left_ms,omitempty"` // until it is tried as a primary again
	Served         int                `json:"served"`                    // receipts served: first byte, no block signature
	Blocked        int                `json:"blocked"`                   // receipts with a block signature
	Asleep         bool               `json:"asleep,omitempty"`          // a hosted path whose transport is down
	UpBytes        int64              `json:"up_bytes"`                  // carried this session, running flows and UDP included
	DownBytes      int64              `json:"down_bytes"`
	GoodputBps     int64              `json:"goodput_bps,omitempty"` // download rate while bytes flowed, 0 until measured
	AnswerMs       int64              `json:"answer_ms,omitempty"`   // median dial-to-first-byte of the last half hour's flows; absent until one answered
	AnswerN        int                `json:"answer_n,omitempty"`    // how many flows AnswerMs is the median of
	Vol            *Volume            `json:"vol,omitempty"`         // bytes carried when flows and connections ended; absent until one has
	Bond           []wire.BondLegStat `json:"bond,omitempty"`        // a bond's legs: bytes each carried, drops, returns
}

// Volume says at what volume things ended on a path in this network: each list
// counts events by the step of brain's volume ladder (under 4 KB, 12 KB,
// 28 KB, 256 KB, 4 MB, 32 MB, 128 MB, and beyond), cut short after its last
// step that counted anything. A filter that freezes a connection past some
// volume shows as cuts crowding on one step.
type Volume struct {
	// Flows that had their first byte, by the bytes that had come down: cut by
	// a reset, cut by a stall or a timeout, ended any other way.
	FlowReset []int `json:"flow_reset,omitempty"`
	FlowStall []int `json:"flow_stall,omitempty"`
	FlowEnded []int `json:"flow_ended,omitempty"`
	// Connections the flows shared (kilvater, gRPC, XHTTP), by the bytes they
	// had carried both ways: let go by us, closed by the far side, broken, or
	// gone silent (a PING never answered).
	ConnOurs  []int `json:"conn_ours,omitempty"`
	ConnFin   []int `json:"conn_fin,omitempty"`
	ConnReset []int `json:"conn_reset,omitempty"`
	ConnDead  []int `json:"conn_dead,omitempty"`
	// TLS handshakes made for the path, by the time since the previous one to
	// the same server name (none before it, under 1 s, 2 s, 10 s, 1 min,
	// 2 min, 10 min, and beyond): completed, failed, unanswered. A filter
	// that counts handshakes to a name shows as failures on the short steps.
	HsOK      []int `json:"hs_ok,omitempty"`
	HsFail    []int `json:"hs_fail,omitempty"`
	HsTimeout []int `json:"hs_timeout,omitempty"`
}

func volStatus(ps brain.PathState) *Volume {
	list := func(h [brain.VolSteps]int) []int {
		n := len(h)
		for n > 0 && h[n-1] == 0 {
			n--
		}
		if n == 0 {
			return nil
		}
		return append([]int(nil), h[:n]...)
	}
	v := Volume{
		FlowReset: list(ps.CutReset), FlowStall: list(ps.CutStall), FlowEnded: list(ps.Ended),
		ConnOurs: list(ps.ConnOurs), ConnFin: list(ps.ConnFin), ConnReset: list(ps.ConnReset), ConnDead: list(ps.ConnDead),
		HsOK: list(ps.HsOK), HsFail: list(ps.HsFail), HsTimeout: list(ps.HsTimeout),
	}
	if v.HsOK == nil && v.HsFail == nil && v.HsTimeout == nil && v.FlowReset == nil && v.FlowStall == nil && v.FlowEnded == nil && v.ConnOurs == nil && v.ConnFin == nil && v.ConnReset == nil && v.ConnDead == nil {
		return nil
	}
	return &v
}

func tripName(sig brain.BlockSig) string {
	if sig == brain.SigNone {
		return ""
	}
	return sig.String()
}

// ReceiptView is the JSON form of a receipt.
type ReceiptView struct {
	At      int64  `json:"at_ms"`
	Path    string `json:"path"`
	End     string `json:"end"`
	WireMs  int64  `json:"wire_ms"`
	FbMs    int64  `json:"first_byte_ms"`
	AnsMs   int64  `json:"answer_ms,omitempty"` // dial to first byte, pacing left out; absent when unknown
	Up      int64  `json:"up"`
	Down    int64  `json:"down"`
	DurMs   int64  `json:"dur_ms"`
	GapMs   int64  `json:"max_gap_ms"`
	Stalls  int    `json:"stalls"`
	Dst     string `json:"dst"`
	Explore bool   `json:"explore"`
	Sig     string `json:"sig,omitempty"` // the breaker's block signature; empty when none
}

func view(r brain.Receipt) ReceiptView {
	return ReceiptView{r.AtMs, r.Path, r.End.String(), r.WireReadyMs, r.FirstByteMs, r.AnswerMs, r.Up, r.Down, r.DurMs, r.MaxGapMs, r.Stalls, r.Dst, r.Explore, tripName(r.Sig())}
}

// Status is the admin snapshot.
type Status struct {
	Version   string        `json:"version"`
	UptimeSec int64         `json:"uptime_sec"`
	Listen    string        `json:"listen"`
	Ctx       string        `json:"ctx"`
	Catalogue string        `json:"catalogue"`
	Leader    string        `json:"leader"`
	Flows     int64         `json:"flows"`
	Active    int64         `json:"active"`
	Retries   int64         `json:"retries"`
	Paced     int64         `json:"paced,omitempty"`        // handshakes the governor made wait their turn
	PacedMs   int64         `json:"paced_ms,omitempty"`     // their wait in all
	PacedMax  int64         `json:"paced_max_ms,omitempty"` // and the longest
	UDP       int64         `json:"udp"`                    // UDP associations that reached a path
	Direct    int64         `json:"direct"`                 // flows that went around the paths (Config.Direct)
	Shed      int64         `json:"shed,omitempty"`         // flows refused under memory pressure (Config.Pressed)
	Dropped   int           `json:"dropped"`
	Served    int64         `json:"served"`                 // the session's receipts served, on every network, probes left out
	Blocked   int64         `json:"blocked"`                // the session's receipts with a block signature, the same way
	Slept     int64         `json:"slept"`                  // the session's receipts of flows the device slept through, the same way
	Drops     brain.Drops   `json:"drops"`                  // receipts the brain left out of the evidence, by why
	White     bool          `json:"white,omitempty"`        // the network is a restricted (white-list) one
	VKOpen    bool          `json:"vk_open,omitempty"`      // bare vkturn paths are allowed as primaries here
	Verdict   string        `json:"zone_verdict,omitempty"` // what a cellular network said when asked directly: zone, open
	CDNOpen   bool          `json:"cdn_open,omitempty"`     // CDNvideo paths and the bond take flows here (a cellular network)
	ZoneGuess bool          `json:"zone_guess,omitempty"`   // the zone is a guess from the paths' own failures, no verdict behind it
	Paths     []PathStatus  `json:"paths"`
	Skipped   []string      `json:"skipped"`
	Journal   int           `json:"journal_entries"`
	Recent    []ReceiptView `json:"recent_receipts"`
}

// Status returns the current snapshot.
// ActiveFlows is the number of flows open now; cheap, without the status lock.
func (s *Switchboard) ActiveFlows() int64 { return s.active.Load() }

func (s *Switchboard) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowMs()
	verdict := ""
	if v := s.b.Verdict(now); v != brain.VerdictUnknown {
		verdict = v.String()
	}
	st := Status{Verdict: verdict,
		Version: Version, UptimeSec: int64(time.Since(s.started).Seconds()),
		Listen: s.cfg.Listen, Ctx: s.b.Ctx(), Catalogue: s.cat.Title, Leader: s.b.Leader(),
		Flows: s.flows.Load(), Active: s.active.Load(), Retries: s.retries.Load(), Paced: s.paced.Load(), PacedMs: s.pacedMs.Load(), PacedMax: s.pacedMaxMs.Load(), UDP: s.udp.Load(), Direct: s.direct.Load(), Shed: s.shed.Load(), Dropped: s.b.Dropped,
		Skipped: s.Skipped, Journal: s.b.J.Len(), Served: s.served, Blocked: s.blocked, Slept: s.slept, Drops: s.b.Drops,
		White: s.b.Restricted(), VKOpen: s.b.VKOpen(now), CDNOpen: s.b.CDNOpen(now), ZoneGuess: s.b.ZoneGuessed(now),
	}
	exits := s.exits()
	for _, id := range s.order {
		ps := s.b.State(id)
		ansMs, ansN := ps.Answer(now, answerStatusMs)
		sp := s.wires[id].Spec()
		c := s.carried[id]
		st.Paths = append(st.Paths, PathStatus{
			ID: id, Rail: sp.Rail(), Exit: exits[id], Server: serverName(sp), Leader: id == s.b.Leader(),
			DelivMean: ps.DelivMean(), FbMean: ps.FbMean(), Receipts: ps.Receipts,
			Recent15m: ps.RecentReceipts(now, 15*60*1000), P90FirstByteMs: ps.P90FirstByteMs(),
			Cut16: ps.Cut16, Parked: s.b.Diag.Parked(id, now), Tripped: tripName(s.b.Breaker.TrippedSig(id, now)),
			TrippedLeftMs: s.b.Breaker.TrippedLeftMs(id, now), Served: ps.Served, Blocked: ps.Blocked,
			Asleep: s.b.Asleep(id), UpBytes: c.up.Load(), DownBytes: c.down.Load(), GoodputBps: int64(ps.GoodputBps),
			AnswerMs: ansMs, AnswerN: ansN, Vol: volStatus(ps),
		})
		if bs, ok := s.wires[id].(wire.BondStater); ok {
			st.Paths[len(st.Paths)-1].Bond = bs.BondStats()
		}
	}
	st.Recent = s.recentViews()
	return st
}

// Journal returns the brain's decision journal.
func (s *Switchboard) Journal() []brain.Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.J.Entries()
}

// JournalSince returns the decisions made at or after sinceMs (unix ms).
func (s *Switchboard) JournalSince(sinceMs int64) []brain.Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.J.Since(sinceMs)
}

// ProbeTries says what the flows to host that ended since sinceMs did, oldest
// first, the last probeTriesKeep of them: "path end wire_ms" each (wire_ms -1:
// the wire never connected). A delivery probe that took seconds names here
// the paths it waited on and for how long (audit P-03, 14.12.2026). They are
// told by the host and the time alone: on a phone a flow of the person's own
// to the same host in those seconds is among them.
func ProbeTries(rs []ReceiptView, host string, sinceMs int64) []string {
	var out []string
	for _, r := range rs {
		if r.Dst == host && r.At >= sinceMs {
			out = append(out, r.Path+" "+r.End+" "+strconv.FormatInt(r.WireMs, 10))
		}
	}
	if len(out) > probeTriesKeep {
		out = out[len(out)-probeTriesKeep:]
	}
	return out
}

const probeTriesKeep = 6

// JoinProbeTries puts the tries of a probe that failed before those of the
// one asked after it, the last probeTriesKeep of them.
func JoinProbeTries(first, second []string) []string {
	out := append(append([]string(nil), first...), second...)
	if len(out) > probeTriesKeep {
		out = out[len(out)-probeTriesKeep:]
	}
	return out
}

// FailedProbeTries is ProbeTries for a probe that has just given up. The
// receipt of the flow it hung on is written as that flow closes, a moment
// later, after those of the paths that refused the dial: the list is taken
// once it has stopped growing, within wait. took is how long the probe ran: one
// that failed at once opened no flow, and is not waited for.
func FailedProbeTries(receipts func() []ReceiptView, host string, sinceMs int64, took, wait time.Duration) []string {
	out := ProbeTries(receipts(), host, sinceMs)
	if took < probeTriesStep {
		return out
	}
	for end := time.Now().Add(wait); time.Now().Before(end); {
		time.Sleep(probeTriesStep)
		next := ProbeTries(receipts(), host, sinceMs)
		settled := len(next) > 0 && len(next) == len(out)
		out = next
		if settled {
			break
		}
	}
	return out
}

const probeTriesStep = 50 * time.Millisecond

// Receipts returns the receipt history (oldest first).
func (s *Switchboard) Receipts() []ReceiptView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ReceiptView, 0, len(s.receipts))
	for _, r := range s.receipts {
		out = append(out, view(r))
	}
	return out
}
