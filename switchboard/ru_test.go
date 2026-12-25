package switchboard

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tsyrenov1987/farvater-core/wire"
)

func TestRussianNamesAndAddresses(t *testing.T) {
	for host, want := range map[string]bool{
		"sberbank.ru":              true,
		"ONLINE.Sberbank.RU.":      true,
		"gosuslugi.ru":             true,
		"xn--80abap1arsf.xn--p1ai": true, // сбербанк.рф
		"kremlin.su":               true,
		"vk.com":                   true,
		"sun9-1.userapi.vk.com":    true,
		"api.ipify.org":            true,
		"ifconfig.me":              true,
		"checkip.amazonaws.com":    true,
		"sun9-1.userapi.com":       true,
		"yastatic.net":             true,
		"cdn1.ozonusercontent.com": true,
		"Online.TBank-Online.com":  true,
		"st.okko.tv":               true,
		"notozon.com":              false,
		"userapi.com.evil.io":      false,
		"ozon.com.example":         false,
		"amazonaws.com":            false,
		"rutracker.org":            false,
		"guru":                     false,
		"evil.guru":                false,
		"ru.example.com":           false,
		"notvk.com":                false,
		"youtube.com":              false,
	} {
		if got := isRuName(host); got != want {
			t.Errorf("isRuName(%q) = %v, want %v", host, got, want)
		}
	}
	for ip, want := range map[string]bool{
		"77.88.8.8":            true, // Yandex DNS
		"87.250.250.242":       true, // ya.ru
		"95.213.4.1":           true, // Selectel
		"::ffff:77.88.8.8":     true,
		"2a02:6b8::feed:0ff":   true, // Yandex
		"8.8.8.8":              false,
		"1.1.1.1":              false,
		"104.16.1.1":           false,
		"2001:4860:4860::8888": false,
		"0.0.0.0":              false,
		"255.255.255.255":      false,
		"::":                   false,
	} {
		if got := isRuIP(netip.MustParseAddr(ip)); got != want {
			t.Errorf("isRuIP(%s) = %v, want %v", ip, got, want)
		}
	}
}

// Names are stored lower-case, without dots at the ends and once each: the
// matcher lower-cases the host only, and a duplicate is a sign of a bad merge.
func TestRussianNamesAreClean(t *testing.T) {
	seen := map[string]bool{}
	for _, n := range ruNames {
		if n == "" || n != strings.ToLower(n) || strings.Trim(n, ".") != n || strings.ContainsAny(n, " /*") || seen[n] {
			t.Errorf("ruNames entry %q", n)
		}
		seen[n] = true
	}
}

// The tables are sorted, merged pairs: a lookup at each pair's edges finds it,
// and one just outside does not (unless the neighbour starts there).
func TestRussianRangesAreSortedAndFound(t *testing.T) {
	for _, tc := range []struct {
		t     string
		width int
	}{{ru4, 4}, {ru6, 8}} {
		n := len(tc.t) / tc.width / 2
		if n < 1000 || len(tc.t)%(2*tc.width) != 0 {
			t.Fatalf("width %d: %d bytes, %d pairs", tc.width, len(tc.t), n)
		}
		at := func(i int) uint64 {
			if tc.width == 4 {
				return uint64(binary.BigEndian.Uint32([]byte(tc.t[i*4:])))
			}
			return binary.BigEndian.Uint64([]byte(tc.t[i*8:]))
		}
		for i := 0; i < n; i++ {
			lo, hi := at(2*i), at(2*i+1)
			if lo > hi || (i > 0 && lo <= at(2*i-1)+1) {
				t.Fatalf("width %d pair %d [%x, %x] not sorted and merged", tc.width, i, lo, hi)
			}
			if !inRanges(tc.t, tc.width, lo) || !inRanges(tc.t, tc.width, hi) || inRanges(tc.t, tc.width, hi+1) || (lo > 0 && inRanges(tc.t, tc.width, lo-1)) {
				t.Fatalf("width %d pair %d [%x, %x] edges", tc.width, i, lo, hi)
			}
		}
	}
}

// localhostIsRussian counts the name localhost as Russian for the test
// (loopback addresses are refused as unroutable, names are not).
func localhostIsRussian(t *testing.T) {
	old := ruNames
	t.Cleanup(func() { ruNames = old })
	ruNames = append(append([]string(nil), old...), "localhost")
}

func ruBoard(t *testing.T) (*Switchboard, string) {
	t.Helper()
	s, addr := directBoard(t)
	s.cfg.RuDirect = true
	return s, addr
}

// A Russian site goes around the paths; one whose direct dial fails is
// carried over the paths, now and for ruDirectFor after.
func TestRussianSiteGoesAroundThePathsOrOverThemWhenUnreachable(t *testing.T) {
	localhostIsRussian(t)
	site, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	go func() {
		for {
			c, err := site.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("hi"))
			c.Close()
		}
	}()
	s, addr := ruBoard(t)
	c, status := socksTo(t, addr, "localhost", site.Addr().(*net.TCPAddr).Port)
	if b, err := io.ReadAll(c); status != 0 || err != nil || string(b) != "hi" {
		t.Fatalf("status %d, answer %q %v; want 0, \"hi\"", status, b, err)
	}
	if st := s.Status(); st.Direct != 1 || st.Flows != 0 || len(st.Recent) != 0 {
		t.Fatalf("direct=%d flows=%d receipts=%d; want 1, 0, 0", st.Direct, st.Flows, len(st.Recent))
	}

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if _, status := socksTo(t, addr, "x.localhost", closed); status != 0 {
		t.Fatalf("unreachable Russian site: reply %d, want 0 (taken over the paths)", status)
	}
	waitFor(t, func() bool { return s.Status().Flows == 1 })
	if !s.ruDirect("localhost") || s.ruDirect("x.localhost") {
		t.Fatal("want only the site whose direct dial failed over the paths")
	}
	s.mu.Lock()
	s.ruFailed["x.localhost"] = nowMs() - 1
	s.mu.Unlock()
	if !s.ruDirect("x.localhost") {
		t.Fatal("the site still over the paths after its time")
	}
}

func TestRussianDirectSparesTheProbesAndCanBeOff(t *testing.T) {
	s, _ := ruBoard(t)
	s.probeHosts = []string{"speed.yandex.ru"}
	if s.ruDirect("speed.yandex.ru") || !s.ruDirect("yandex.ru") {
		t.Fatal("a probe's host went direct, or its parent did not")
	}
	s.cfg.RuDirect = false
	if s.ruDirect("yandex.ru") || s.ruDirect("77.88.8.8") {
		t.Fatal("RuDirect off, yet a Russian site went direct")
	}
}

func TestDirectNameGoesOnRussianTerms(t *testing.T) {
	s, _ := ruBoard(t)
	if s.ruDirect("cdn.example.net") {
		t.Fatal("no DirectName (the phones), yet a foreign name went direct")
	}
	s.cfg.DirectName = func(h string) bool { return h == "cdn.example.net" || h == "probe.example.net" }
	s.probeHosts = []string{"probe.example.net"}
	if !s.ruDirect("CDN.example.net.") || s.ruDirect("other.example.net") {
		t.Fatal("DirectName's answer was not used")
	}
	if s.ruDirect("probe.example.net") {
		t.Fatal("a probe's host went direct")
	}
	s.cfg.DirectName = func(string) bool { return true }
	if s.ruDirect("8.8.8.8") {
		t.Fatal("DirectName was asked about an address")
	}
	s.ruFail("cdn.example.net")
	if s.ruDirect("cdn.example.net") {
		t.Fatal("a name whose direct dial failed still goes direct")
	}
	s.cfg.RuDirect = false
	if s.ruDirect("other.example.net") {
		t.Fatal("RuDirect off, yet a name went direct")
	}
}

// A UDP association to a Russian address goes over the device's own network
// and dials no path; replies come back from the destination.
func TestRussianUDPGoesAroundThePaths(t *testing.T) {
	localhostIsRussian(t)
	pc, err := net.ListenPacket("udp", ":0") // localhost may be ::1 or 127.0.0.1
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(append([]byte("re:"), b[:n]...), from)
		}
	}()
	s, addr, fakes := udpBoard(t)
	s.cfg.RuDirect = true
	c := associate(t, addr)
	port := pc.LocalAddr().(*net.UDPAddr).Port
	// As hev sends a mapped name: [len u16][header len u8][3, name len, name, port][data].
	f := []byte{0, 4, byte(3 + 4 + len("localhost")), 3, byte(len("localhost"))}
	f = append(f, "localhost"...)
	f = append(f, byte(port>>8), byte(port))
	if _, err := c.Write(append(f, "ping"...)); err != nil {
		t.Fatal(err)
	}
	d, err := readDatagram(c)
	if err != nil || d.to.Port != port || string(d.data) != "re:ping" {
		t.Fatalf("reply %+v %v, want re:ping from port %d", d, err, port)
	}
	for id, f := range fakes {
		if f.dials.Load() != 0 {
			t.Fatalf("path %s dialled for a Russian destination", id)
		}
	}
	if st := s.Status(); st.Direct != 1 || st.UDP != 0 {
		t.Fatalf("direct=%d udp=%d; want 1, 0", st.Direct, st.UDP)
	}
	// A foreign destination still rides the paths.
	c2 := associate(t, addr)
	send(t, c2, "1.1.1.1:53", []byte("x"))
	if d, err := readDatagram(c2); err != nil || d.to != (wire.Target{Host: "1.1.1.1", Port: 53}) {
		t.Fatalf("foreign reply %+v %v", d, err)
	}
	if s.Status().UDP != 1 {
		t.Fatal("foreign association not over a path")
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("timed out")
}

// The phones keep the short limits; a computer sets its own.
func TestRussianDirectLimits(t *testing.T) {
	s, _ := ruBoard(t)
	if s.ruDial() != min(s.cfg.DialTimeout, ruDialTimeout) || s.ruRetry() != ruDirectFor {
		t.Fatalf("defaults: dial %v, retry %v", s.ruDial(), s.ruRetry())
	}
	s.cfg.RuDialTimeout, s.cfg.RuRetryAfter = 10*time.Second, 30*time.Second
	if s.ruDial() != 10*time.Second || s.ruRetry() != 30*time.Second {
		t.Fatalf("set: dial %v, retry %v", s.ruDial(), s.ruRetry())
	}
	start := nowMs()
	s.ruFail("x.ru")
	s.mu.Lock()
	left := s.ruFailed["x.ru"] - start
	s.mu.Unlock()
	if left < 30_000 || left > 31_000 {
		t.Fatalf("the site is over the paths for %d ms, want 30 s", left)
	}
}

// The blocked names go over the paths with their subdomains; their parents and
// neighbours, and every Russian service named in ruNames, still go direct.
func TestBlockedRussianNamesGoOverThePaths(t *testing.T) {
	s, _ := ruBoard(t)
	for host, want := range map[string]bool{
		"4pda.ru":          false,
		"forum.4PDA.ru.":   false,
		"x4pda.ru":         true,
		"sberbank.ru":      true,
		"yandex.ru":        true,
		"gosuslugi.ru":     true,
		"yandex.by":        true,
		"api.sypexgeo.net": true,
	} {
		if got := s.ruDirect(host); got != want {
			t.Errorf("ruDirect(%q) = %v, want %v", host, got, want)
		}
	}
	for _, n := range ruNames {
		if strings.Contains(n, ".") && isRuBlocked(n) {
			t.Errorf("ruNames entry %q is in ru_blocked.txt", n)
		}
	}
}

// The table is sorted, newline-ended, one clean name per line with no line
// under another, and every line is found by the search.
func TestBlockedTableIsSearchable(t *testing.T) {
	if len(ruBlocked) < 100_000 || !strings.HasSuffix(ruBlocked, "\n") {
		t.Fatalf("ru_blocked.txt: %d bytes", len(ruBlocked))
	}
	lines := strings.Split(strings.TrimSuffix(ruBlocked, "\n"), "\n")
	seen := map[string]bool{}
	for i, l := range lines {
		if i > 0 && lines[i-1] >= l {
			t.Fatalf("line %d %q not after %q", i, l, lines[i-1])
		}
		if l == "" || l != strings.ToLower(l) || !strings.Contains(l, ".") {
			t.Fatalf("line %d %q", i, l)
		}
		seen[l] = true
	}
	for _, l := range lines {
		for p := l[strings.IndexByte(l, '.')+1:]; strings.Contains(p, "."); p = p[strings.IndexByte(p, '.')+1:] {
			if seen[p] {
				t.Fatalf("%q is under %q", l, p)
			}
		}
		if !inSorted(ruBlocked, l) || inSorted(ruBlocked, l+"x") || inSorted(ruBlocked, "a"+l) && !seen["a"+l] {
			t.Fatalf("search for %q", l)
		}
	}
	if inSorted("b.ru\nc.ru", "c.ru") {
		t.Fatal("a table without its last newline was searched")
	}
}

// The catalogue's word comes before the built-in lists: "#rupaths=" sends a
// Russian name over the paths, "#rudirect=" sends a blocked or foreign one
// direct, and "#rupaths=" wins where both name a site.
func TestCatalogueCorrectsRussianSites(t *testing.T) {
	s, _ := ruBoard(t)
	s.cfg.RuPaths = []string{"newly-blocked.ru", "both.example.com"}
	s.cfg.RuNames = []string{"4pda.ru", "bank.example.com", "both.example.com"}
	for host, want := range map[string]bool{
		"newly-blocked.ru":     false,
		"m.newly-blocked.ru":   false,
		"4pda.ru":              true,
		"app.bank.example.com": true,
		"both.example.com":     false,
		"other.example.com":    false,
		"sberbank.ru":          true,
	} {
		if got := s.ruDirect(host); got != want {
			t.Errorf("ruDirect(%q) = %v, want %v", host, got, want)
		}
	}
}

// The push channels go direct, on RuDirect's terms: off with it, and over the
// paths after a failed dial; Google's other names do not.
func TestPushChannelsGoDirect(t *testing.T) {
	s, _ := ruBoard(t)
	for host, want := range map[string]bool{
		"mtalk.google.com":        true,
		"alt3-mtalk.google.com":   true,
		"courier.push.apple.com":  true,
		"api.push.apple.com":      true,
		"www.google.com":          false,
		"fcm.googleapis.com":      false,
		"push.apple.com.evil.org": false,
	} {
		if got := s.ruDirect(host); got != want {
			t.Errorf("ruDirect(%q) = %v, want %v", host, got, want)
		}
	}
	s.ruFail("mtalk.google.com")
	if s.ruDirect("mtalk.google.com") {
		t.Fatal("a push channel whose direct dial failed still goes direct")
	}
	s.cfg.RuDirect = false
	if s.ruDirect("courier.push.apple.com") {
		t.Fatal("RuDirect off, yet a push channel went direct")
	}
}

func TestDirectOnlyNames(t *testing.T) {
	for host, want := range map[string]bool{
		"gosuslugi.ru": true, "www.gosuslugi.ru": true, "ESIA.gosuslugi.ru.": true,
		"notgosuslugi.ru": false, "gosuslugi.ru.example.com": false, "yandex.ru": false,
	} {
		if got := isDirectOnly(host); got != want {
			t.Errorf("isDirectOnly(%q) = %v, want %v", host, got, want)
		}
	}
}

// A direct-only site never goes over a path: a failed direct dial is refused,
// by TCP and by UDP, and the next connection is dialled directly again; with
// RuDirect off and with the site on the person's own list too.
func TestDirectOnlyNeverGoesOverThePaths(t *testing.T) {
	old := directOnly
	t.Cleanup(func() { directOnly = old })
	directOnly = append(append([]string(nil), old...), "localhost")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	for _, ru := range []bool{true, false} {
		s, addr := directBoard(t, "localhost")
		s.cfg.RuDirect = ru
		s.cfg.RuPaths = []string{"localhost"}
		for range 2 {
			if _, status := socksTo(t, addr, "localhost", port); status != 4 {
				t.Fatalf("RuDirect %v: reply %d, want 4 (refused)", ru, status)
			}
		}
		if st := s.Status(); st.Flows != 0 || st.Direct != 0 || s.failedDirect("localhost") {
			t.Fatalf("flows=%d direct=%d; want nothing carried or held over the paths", st.Flows, st.Direct)
		}
		site, err := net.Listen("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			if c, err := site.Accept(); err == nil {
				_, _ = c.Write([]byte("hi"))
				c.Close()
			}
		}()
		c, status := socksTo(t, addr, "localhost", port)
		if b, _ := io.ReadAll(c); status != 0 || string(b) != "hi" {
			t.Fatalf("RuDirect %v: status %d, answer %q; want the site, directly", ru, status, b)
		}
		site.Close()
	}

	// UDP: a name that does not resolve cannot be dialled; the association ends.
	directOnly = append(directOnly, "invalid")
	_, addr, fakes := udpBoard(t)
	c := associate(t, addr)
	name := "x.invalid"
	f := []byte{0, 1, byte(3 + 4 + len(name)), 3, byte(len(name))}
	f = append(append(f, name...), 0, 53, 'x')
	if _, err := c.Write(f); err != nil {
		t.Fatal(err)
	}
	if d, err := readDatagram(c); err == nil {
		t.Fatalf("got %+v, want the association closed", d)
	}
	for id, f := range fakes {
		if f.dials.Load() != 0 {
			t.Fatalf("path %s dialled for a direct-only destination", id)
		}
	}
}

// clientHello is what a TLS client sends first to name.
func clientHello(t *testing.T, name string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: name}).Handshake() }()
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16*1024)
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func TestFirstName(t *testing.T) {
	hello := clientHello(t, "www.gosuslugi.ru")
	for _, c := range []struct {
		what, in, name string
		whole          bool
	}{
		{"hello", string(hello), "www.gosuslugi.ru", true},
		{"half a hello", string(hello[:len(hello)/2]), "", false},
		{"nothing", "", "", false},
		{"http", "GET / HTTP/1.1\r\nHost: gosuslugi.ru:80\r\n\r\n", "gosuslugi.ru", true},
		{"half of http", "GET / HTTP/1.1\r\nHo", "", false},
		{"half of a method", "GE", "", false},
		{"ssh", "SSH-2.0-OpenSSH_9.9\r\n", "", true},
		{"a broken hello", "\x16\x03\x01\x00\x05\x01\x00\x00\x01\xff", "", true},
		{"another protocol", "\x05\x01\x00", "", true},
	} {
		if name, whole := firstName([]byte(c.in)); name != c.name || whole != c.whole {
			t.Errorf("%s: %q, %v; want %q, %v", c.what, name, whole, c.name, c.whole)
		}
	}
}

// On a computer the direct dial lasts as long as the handshake may: the app
// still gets its answer, and the site goes over the paths at once.
func TestRussianDialAsLongAsTheHandshake(t *testing.T) {
	localhostIsRussian(t)
	wire.SocketControl = func(string, string, syscall.RawConn) error {
		time.Sleep(300 * time.Millisecond)
		return errors.New("no answer")
	}
	t.Cleanup(func() { wire.SocketControl = nil })
	s, _ := ruBoard(t)
	s.handshake = 200 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0") // served once the time is set
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = s.serveListener(ctx, ln) }()
	if _, status := socksTo(t, ln.Addr().String(), "localhost", 9); status != 0 {
		t.Fatalf("reply %d, want 0 (taken over the paths)", status)
	}
}

// An app that asked a DNS of its own gives the portal's address: the site is
// known by the first message, in pieces too, and still never goes over a path.
func TestDirectOnlyByAddress(t *testing.T) {
	const portal = "217.107.108.114" // dom.gosuslugi.ru, not in directOnlyNets: only the name tells
	for _, name := range []string{"www.gosuslugi.ru", "yandex.ru"} {
		var mu sync.Mutex
		var log []string
		s, addr := directBoardLog(t, func(f string, a ...any) {
			mu.Lock()
			defer mu.Unlock()
			log = append(log, fmt.Sprintf(f, a...))
		})
		s.cfg.DialTimeout = time.Nanosecond // every dial fails here, before it leaves the machine
		c, status := socksTo(t, addr, portal, 443)
		if status != 0 {
			t.Fatalf("status %d", status)
		}
		hello := clientHello(t, name)
		_, _ = c.Write(hello[:100])
		time.Sleep(50 * time.Millisecond)
		_, _ = c.Write(hello[100:])
		var direct, path bool
		for end := time.Now().Add(4 * time.Second); time.Now().Before(end) && !direct && !path; time.Sleep(20 * time.Millisecond) {
			mu.Lock()
			for _, l := range log {
				direct = direct || strings.HasPrefix(l, "direct only "+portal)
				path = path || strings.Contains(l, "dead")
			}
			mu.Unlock()
			direct = direct || s.Status().Direct > 0
		}
		if want := isDirectOnly(name); direct != want || path == want {
			t.Errorf("%s: direct %v, path %v; log %q", name, direct, path, log)
		}
	}
}
