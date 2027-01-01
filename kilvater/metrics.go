package kilvater

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// A fixed generation in the same scrape as the counters lets a collector
// detect a restart even if the next sample already exceeds the previous one.
var processStartMillis = time.Now().UnixMilli()

// Metrics counts traffic and health for a Server, exported in Prometheus text
// form. Per-key counters are labelled by a key's identity (the v2 key id, or
// "v1" for the shared flat key) — never the key bytes, and never a target
// address. All methods are safe on a nil *Metrics, so a Server without metrics
// pays nothing and needs no guards at the call sites.
type Metrics struct {
	// Version, if set, is the build this server runs (kilvater_build_info).
	Version string
	// Resume, if set, reports the server's resumable flows (Server.ResumeStats).
	Resume func() ResumeStats

	mu   sync.Mutex
	keys map[string]*keyStat
	// rates are the per-key speed limits from SetKeyRates, by label.
	rates map[string]int64
	// whiteOff are the labels from SetWhiteBlocked.
	whiteOff map[string]bool
	// fails counts refused v2 tags by claimed key id and reason. The id in a
	// refused tag is unverified, so a scanner could mint endless ids: past
	// maxFailLabels distinct ids the rest fold into key="other".
	fails map[failLabel]int64
	// failSeen is when each id's label last counted (failTick), for the one
	// to give up when the labels are used up.
	failSeen    map[failLabel]uint64
	failTick    uint64
	failEvicted time.Time        // when a label was last given up
	failFull    time.Time        // the last look that found every label a known key's
	now         func() time.Time // a test's clock

	bond bondMetrics

	connsTotal    atomic.Int64
	connsOpen     atomic.Int64
	handshakeFail atomic.Int64
	streamsTotal  atomic.Int64
	streamsOpen   atomic.Int64
	authFailures  atomic.Int64
	limitRejects  atomic.Int64
	openTimeouts  atomic.Int64
	dialFails     atomic.Int64
	dialWhy       [len(dialFailNames)]atomic.Int64
	dialForbidden atomic.Int64
	dialByName    atomic.Int64
	upBytes       atomic.Int64
	downBytes     atomic.Int64
	whiteHosts    atomic.Int64
	whiteBlocked  atomic.Int64
	whiteRefused  atomic.Int64
	whiteOut      [len(whiteFromNames)]atomic.Int64
	whiteCrowd    whiteCrowd
	whiteFrom     sync.Map // host → *[len(whiteFromNames)]atomic.Int64
	whiteOpen     atomic.Int64

	verifier *Verifier
}

// keyStat is one key's running totals. It holds a back-pointer so a byte count
// rolls up into the global total in the same call.
type keyStat struct {
	m           *Metrics
	up, down    atomic.Int64
	streams     atomic.Int64 // opened over the process's life
	streamsOpen atomic.Int64 // active now
	torrents    atomic.Int64 // BitTorrent handshakes sent to targets

	// Of the traffic, what came through a metered entrance (whitemeter.go):
	// frame bytes on the stream, so a bond's repeated chunks count each time.
	whiteUp, whiteDown atomic.Int64
	// The key may not use a metered entrance now (SetWhiteBlocked).
	whiteOff atomic.Bool

	winMu    sync.Mutex
	winStart time.Time // when the current volume window began
	winBase  int64     // up+down at that moment

	pace keyPace // the key's speed limit, if Metrics.SetKeyRates gave it one
}

// windowBytes is what the key has carried in the current window of length win,
// starting a new window when the last has passed. With no window it is the
// total for the life of the process.
func (ks *keyStat) windowBytes(now time.Time, win time.Duration) int64 {
	total := ks.up.Load() + ks.down.Load()
	if win <= 0 {
		return total
	}
	ks.winMu.Lock()
	defer ks.winMu.Unlock()
	if ks.winStart.IsZero() {
		ks.winStart = now
	} else if now.Sub(ks.winStart) >= win {
		ks.winStart, ks.winBase = now, total
	}
	return total - ks.winBase
}

// btHandshake is what every plain BitTorrent peer connection opens with.
const btHandshake = "\x13BitTorrent protocol"

// noteTorrent counts a piece of client data that opens a BitTorrent peer
// connection. Only the count is kept, never the peer: an exit node holds no
// record of where users go.
func (ks *keyStat) noteTorrent(p []byte) {
	if ks != nil && len(p) >= len(btHandshake) && p[0] == btHandshake[0] && string(p[:len(btHandshake)]) == btHandshake {
		ks.torrents.Add(1)
	}
}

func (ks *keyStat) addUp(ctx context.Context, n int) {
	if ks == nil {
		return
	}
	ks.up.Add(int64(n))
	ks.m.upBytes.Add(int64(n))
	pace(ctx, &ks.pace.up, n)
}

func (ks *keyStat) addDown(ctx context.Context, n int) {
	if ks == nil {
		return
	}
	ks.down.Add(int64(n))
	ks.m.downBytes.Add(int64(n))
	pace(ctx, &ks.pace.down, n)
}

// NewMetrics makes a metrics sink. v, if given, supplies the replay-hit count
// (the verifier owns the replay cache); it may be nil.
func NewMetrics(v *Verifier) *Metrics {
	return &Metrics{keys: map[string]*keyStat{}, verifier: v}
}

// stat returns the per-key counters for label, creating them on first use. Only
// an authenticated key reaches here, so the label set stays bounded by the
// subscribers that actually connected.
func (m *Metrics) stat(label string) *keyStat {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ks := m.keys[label]
	if ks == nil {
		ks = &keyStat{m: m}
		ks.pace.set(m.rates[label])
		ks.whiteOff.Store(m.whiteOff[label])
		m.keys[label] = ks
	}
	return ks
}

// openStream records a new stream for label and returns its counters. With
// max above zero the stream is counted only while the key has fewer than max
// open, in one step; otherwise it reports false and counts nothing.
func (m *Metrics) openStream(label string, max int64) (*keyStat, bool) {
	if m == nil {
		return nil, true
	}
	ks := m.stat(label)
	if max > 0 {
		for {
			n := ks.streamsOpen.Load()
			if n >= max {
				return nil, false
			}
			if ks.streamsOpen.CompareAndSwap(n, n+1) {
				break
			}
		}
	} else {
		ks.streamsOpen.Add(1)
	}
	m.streamsTotal.Add(1)
	m.streamsOpen.Add(1)
	ks.streams.Add(1)
	return ks, true
}

// closeStream records that a stream opened with openStream has ended.
func (m *Metrics) closeStream(ks *keyStat) {
	if ks == nil {
		return
	}
	ks.m.streamsOpen.Add(-1)
	ks.streamsOpen.Add(-1)
}

// maxFailLabels caps the distinct key ids kept in the per-key failure counters.
const maxFailLabels = 512

type failLabel struct{ key, reason string }

// failEvictEvery is how often a new id may take a label from an old one.
const failEvictEvery = time.Minute

// authFailKey records a refused v2 tag under the key id it claimed and why it
// was refused (a Fail* reason), on top of the global auth-failure count. A
// subscriber whose own key is refused on many nodes, or one id piling up "mac"
// failures, is a key being used where it does not belong.
func (m *Metrics) authFailKey(id Identity, reason string) {
	if m == nil {
		return
	}
	m.authFailures.Add(1)
	if !id.V2 || reason == "" {
		return
	}
	l := failLabel{id.Label(), reason}
	// An id that is on no list can be any random 8 bytes: such refusals are
	// counted under "other", so made-up ids cannot use up the labels and hide
	// the refusals of real keys (audit KL-05). The verifier reports an unlisted
	// id as FailUnknown whatever else is wrong with the tag.
	if reason == FailUnknown || reason == FailNoV2 {
		l.key = "other"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fails == nil {
		m.fails = map[failLabel]int64{}
	}
	// A server without an allow list cannot tell a made-up id from a real
	// one by the refusal: each is FailMAC under its own label. What tells
	// them apart is that a real key has got in here at some time (m.keys has
	// it) and a made-up id never has. When the labels are used up, a key that
	// has got in takes at once the place of the id that never has and was
	// refused longest ago, and its own label is never given up: a flood of
	// ids, sent once or round and round, neither pushes it out nor keeps it
	// waiting (KV-12.4). An id that never got in takes such a place no more
	// than once in failEvictEvery, so the series a scraper sees change no
	// faster than that; between those it is counted under "other", where the
	// count of a label given up also goes. A key that fails here without ever
	// having got in (another node's, say) is one more such id: its label
	// lasts only while it is not the one refused longest ago. maxFailLabels
	// bounds the ids; "other" has one more label per reason.
	if m.failSeen == nil {
		m.failSeen = map[failLabel]uint64{}
	}
	now := time.Now()
	if m.now != nil {
		now = m.now()
	}
	if _, ok := m.failSeen[l]; !ok && l.key != "other" && len(m.failSeen) >= maxFailLabels {
		known := m.keys[l.key] != nil
		var old failLabel
		at, found := ^uint64(0), false
		// A look that found no place to take is not repeated for
		// failEvictEvery: every label is then a known key's, none of them is
		// given up, and a flood would have each refusal walk them all under
		// the lock the admissions take.
		if now.Sub(m.failFull) >= failEvictEvery && (known || now.Sub(m.failEvicted) >= failEvictEvery) {
			for k, v := range m.failSeen {
				if v < at && m.keys[k.key] == nil {
					old, at, found = k, v, true
				}
			}
			if !found {
				m.failFull = now
			}
		}
		if !found {
			l.key = "other"
		} else {
			if !known {
				m.failEvicted = now
			}
			m.fails[failLabel{"other", old.reason}] += m.fails[old]
			delete(m.fails, old)
			delete(m.failSeen, old)
		}
	}
	if l.key != "other" {
		m.failTick++
		m.failSeen[l] = m.failTick
	}
	m.fails[l]++
}

func (m *Metrics) limitReject() {
	if m != nil {
		m.limitRejects.Add(1)
	}
}

// dialFail counts a target the server did not reach, by CLOSE code.
func (m *Metrics) dialFail(code byte) {
	if m == nil {
		return
	}
	if code == CloseForbidden {
		m.dialForbidden.Add(1)
		return
	}
	m.dialFails.Add(1)
}

// The reasons a dial fails, as dialFailWhy tells them apart.
var dialFailNames = [...]string{"timeout", "refused", "unreachable", "dns", "left", "other"}

// dialFailWhy is why a dial failed: the target did not answer in time, it
// refused, there was no way to it, its name did not resolve, or the client
// left before the answer.
func dialFailWhy(err error) int {
	var dns *net.DNSError
	switch {
	case errors.Is(err, context.Canceled):
		return 4
	case errors.As(err, &dns):
		return 3
	case errors.Is(err, syscall.ECONNREFUSED):
		return 1
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return 2
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, syscall.ETIMEDOUT):
		return 0
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return 0
	}
	return 5
}

// dialFailed counts a dial that failed: by CLOSE code, as dialFail does, and
// by reason for the targets that were not reached.
func (m *Metrics) dialFailed(err error) {
	if m == nil {
		return
	}
	code := closeCode(err)
	m.dialFail(code)
	if code != CloseForbidden {
		m.dialWhy[dialFailWhy(err)].Add(1)
	}
}

// dialedByName counts a target given as an address and reached by name.
func (m *Metrics) dialedByName() {
	if m != nil {
		m.dialByName.Add(1)
	}
}

// ConnOpened and ConnClosed count a connection from the listener's side, for
// a server whose connections net/http stops reporting once they are hijacked
// (the h2c path): there ConnState sees StateNew and never StateClosed, and the
// open gauge would only grow.
func (m *Metrics) ConnOpened() {
	if m != nil {
		m.connsTotal.Add(1)
		m.connsOpen.Add(1)
	}
}

func (m *Metrics) ConnClosed() {
	if m != nil {
		m.connsOpen.Add(-1)
	}
}

func (m *Metrics) openTimeout() {
	if m != nil {
		m.openTimeouts.Add(1)
	}
}

// HandshakeFailed records a TLS handshake that did not complete, from the
// listener that handshakes before net/http sees the connection.
func (m *Metrics) HandshakeFailed() {
	if m != nil {
		m.handshakeFail.Add(1)
	}
}

// ConnState tracks connection lifecycle, for http.Server.ConnState. Only a
// connection that completed its TLS handshake reaches net/http, so these count
// established connections; failed handshakes are counted by HandshakeFailed.
func (m *Metrics) ConnState(c net.Conn, state http.ConnState) {
	if m == nil {
		return
	}
	switch state {
	case http.StateNew:
		m.connsTotal.Add(1)
		m.connsOpen.Add(1)
	case http.StateClosed:
		m.connsOpen.Add(-1)
	}
}

// ServeHTTP exposes the metrics at /metrics in Prometheus text format and 404s
// elsewhere, so it can run on its own loopback listener.
func (m *Metrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/metrics" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	m.WritePrometheus(w)
}

// WritePrometheus writes the current counters in Prometheus text format.
func (m *Metrics) WritePrometheus(w io.Writer) {
	if m == nil {
		return
	}
	var replays int64
	if m.verifier != nil {
		replays = m.verifier.Replays()
	}
	for _, s := range []struct {
		name, typ, help string
		val             int64
	}{
		{"kilvater_process_start_time_milliseconds", "gauge", "process start in Unix milliseconds", processStartMillis},
		{"kilvater_connections_total", "counter", "TCP connections accepted", m.connsTotal.Load()},
		{"kilvater_connections_open", "gauge", "TCP connections open now", m.connsOpen.Load()},
		{"kilvater_handshake_failures_total", "counter", "TLS handshakes that did not complete", m.handshakeFail.Load()},
		{"kilvater_streams_total", "counter", "tunnel streams opened", m.streamsTotal.Load()},
		{"kilvater_streams_open", "gauge", "tunnel streams open now", m.streamsOpen.Load()},
		{"kilvater_auth_failures_total", "counter", "requests with a tag cookie that did not verify", m.authFailures.Load()},
		{"kilvater_replay_hits_total", "counter", "tags rejected as replays", replays},
		{"kilvater_open_timeouts_total", "counter", "authenticated streams that never sent OPEN in time", m.openTimeouts.Load()},
		{"kilvater_limit_rejects_total", "counter", "streams refused by a per-key limit", m.limitRejects.Load()},
		{"kilvater_dial_fails_total", "counter", "targets the server could not reach", m.dialFails.Load()},
		{"kilvater_dial_forbidden_total", "counter", "targets the server refused to dial (private, denied address or port)", m.dialForbidden.Load()},
		{"kilvater_dial_by_name_total", "counter", "targets given as an address and reached by the name in the client's TLS hello first: the address refused, was silent or was late", m.dialByName.Load()},
		{"kilvater_up_bytes_total", "counter", "payload bytes from clients to targets", m.upBytes.Load()},
		{"kilvater_down_bytes_total", "counter", "payload bytes from targets to clients", m.downBytes.Load()},
		{"kilvater_white_hosts", "gauge", "metered CDN entrances loaded; 0 means kilvater_key_white_* counts nothing", m.whiteHosts.Load()},
		{"kilvater_white_blocked_keys", "gauge", "keys loaded from -white-block-file", m.whiteBlocked.Load()},
		{"kilvater_white_refused_total", "counter", "streams refused at a metered entrance: the key is in -white-block-file", m.whiteRefused.Load()},
		{"kilvater_white_open_pairs", "gauge", "keys, by address, that free entrances of the host serve now, as read from -white-open-dir", m.whiteOpen.Load()},
	} {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %d\n", s.name, s.help, s.name, s.typ, s.name, s.val)
	}

	fmt.Fprintf(w, "# HELP kilvater_white_from_total streams at the entrances that are always metered, by where they came from, refused ones too\n# TYPE kilvater_white_from_total counter\n")
	m.whiteFrom.Range(func(host, n any) bool {
		for i, from := range whiteFromNames {
			fmt.Fprintf(w, "kilvater_white_from_total{host=%q,from=%q} %d\n", host, from, n.(*[len(whiteFromNames)]atomic.Int64)[i].Load())
		}
		return true
	})
	fmt.Fprintf(w, "# HELP kilvater_white_out_of_zone_total streams refused at a metered entrance, by where they came from: the address is not a mobile one (home, home6 for IPv6) or the key has a free way in from it (open)\n# TYPE kilvater_white_out_of_zone_total counter\n")
	for i, from := range whiteFromNames {
		fmt.Fprintf(w, "kilvater_white_out_of_zone_total{from=%q} %d\n", from, m.whiteOut[i].Load())
	}
	for i, from := range whiteFromNames {
		keys, addrs := m.whiteCrowd.sizes(i)
		fmt.Fprintf(w, "kilvater_white_from_keys{from=%q} %d\nkilvater_white_from_addrs{from=%q} %d\n", from, keys, from, addrs)
	}
	for p, keys := range m.whiteCrowd.netKeys() {
		fmt.Fprintf(w, "kilvater_white_home_net_keys{net=%q} %d\n", p, keys)
	}

	fmt.Fprintf(w, "# HELP kilvater_dial_fail_reasons_total targets the server could not reach, by reason\n# TYPE kilvater_dial_fail_reasons_total counter\n")
	for i, n := range dialFailNames {
		fmt.Fprintf(w, "kilvater_dial_fail_reasons_total{why=%q} %d\n", n, m.dialWhy[i].Load())
	}
	if m.Version != "" {
		fmt.Fprintf(w, "# HELP kilvater_build_info the build this server runs\n# TYPE kilvater_build_info gauge\nkilvater_build_info{version=%q} 1\n", m.Version)
	}

	m.writeBond(w)

	if m.Resume != nil {
		rs := m.Resume()
		for _, s := range []struct {
			name, typ, help string
			val             int64
		}{
			{"kilvater_resumed_total", "counter", "streams that continued a flow after its stream was lost", rs.Resumed},
			{"kilvater_resume_gone_total", "counter", "streams that asked to continue a flow the server no longer had", rs.Gone},
			{"kilvater_resume_lost_total", "counter", "flows dropped while waiting for their client to return", rs.Lost},
			{"kilvater_resume_kept", "gauge", "flows waiting for their client to return now", rs.Kept},
			{"kilvater_resume_held_bytes", "gauge", "bytes buffered for clients until they confirm them", rs.HeldBytes},
		} {
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %d\n", s.name, s.help, s.name, s.typ, s.name, s.val)
		}
	}

	if m.verifier != nil {
		fmt.Fprintf(w, "# HELP kilvater_master_accepts_total v2 tags verified, by the position of the master in the -master file\n# TYPE kilvater_master_accepts_total counter\n")
		for i, n := range m.verifier.MasterHits() {
			fmt.Fprintf(w, "kilvater_master_accepts_total{master=\"%d\"} %d\n", i, n)
		}
	}

	// Per-key failures, sorted so the output is stable.
	m.mu.Lock()
	fl := make([]failLabel, 0, len(m.fails))
	for l := range m.fails {
		fl = append(fl, l)
	}
	sort.Slice(fl, func(i, j int) bool {
		if fl[i].key != fl[j].key {
			return fl[i].key < fl[j].key
		}
		return fl[i].reason < fl[j].reason
	})
	fv := make([]int64, len(fl))
	for i, l := range fl {
		fv[i] = m.fails[l]
	}
	m.mu.Unlock()
	fmt.Fprintf(w, "# HELP kilvater_key_auth_failures_total refused v2 tags by the key id they claimed and the reason\n# TYPE kilvater_key_auth_failures_total counter\n")
	for i, l := range fl {
		// Labels are hex, "other" and fixed reason words: Prometheus-valid.
		fmt.Fprintf(w, "kilvater_key_auth_failures_total{key=%q,reason=%q} %d\n", l.key, l.reason, fv[i])
	}

	// Per-key counters, sorted so the output is stable.
	m.mu.Lock()
	labels := make([]string, 0, len(m.keys))
	for l := range m.keys {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	type row struct {
		label                                  string
		up, down, streams, streamsUp, torrents int64
		whiteUp, whiteDown                     int64
	}
	rows := make([]row, 0, len(labels))
	for _, l := range labels {
		ks := m.keys[l]
		rows = append(rows, row{l, ks.up.Load(), ks.down.Load(), ks.streams.Load(), ks.streamsOpen.Load(), ks.torrents.Load(), ks.whiteUp.Load(), ks.whiteDown.Load()})
	}
	m.mu.Unlock()

	for _, s := range []struct {
		name, typ, help string
		get             func(row) int64
	}{
		{"kilvater_key_up_bytes_total", "counter", "payload bytes from a key's clients to targets", func(r row) int64 { return r.up }},
		{"kilvater_key_down_bytes_total", "counter", "payload bytes from targets to a key's clients", func(r row) int64 { return r.down }},
		{"kilvater_key_streams_total", "counter", "tunnel streams opened by a key", func(r row) int64 { return r.streams }},
		{"kilvater_key_streams_open", "gauge", "a key's tunnel streams open now", func(r row) int64 { return r.streamsUp }},
		{"kilvater_key_bt_total", "counter", "BitTorrent handshakes a key's clients sent to TCP targets", func(r row) int64 { return r.torrents }},
		{"kilvater_key_white_up_bytes_total", "counter", "frame bytes from a key's clients through the metered CDN entrances", func(r row) int64 { return r.whiteUp }},
		{"kilvater_key_white_down_bytes_total", "counter", "frame bytes to a key's clients through the metered CDN entrances", func(r row) int64 { return r.whiteDown }},
	} {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", s.name, s.help, s.name, s.typ)
		for _, r := range rows {
			// %q quotes and escapes the label; our labels are hex or "v1", pure
			// ASCII, so the result is Prometheus-valid.
			fmt.Fprintf(w, "%s{key=%q} %d\n", s.name, r.label, s.get(r))
		}
	}
}
