package switchboard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/tsyrenov1987/farvater-core/wire"
)

// Russian sites go straight to the network by default (Config.RuDirect): a
// Russian bank, marketplace or messenger that sees a foreign address refuses
// the person, or reports the address as a VPN's. The same set the Orden
// clients send direct: the .ru, .su and .рф zones, the big Russian services
// on other names, the "what is my IP" services such apps ask, and addresses
// registered to Russia (RIPE NCC, go run ./tools/ruip). A name is matched as
// the app gave it (hev hands names, not addresses, for what it resolved);
// the address ranges cover apps that dial an address of their own.

// ruNames are matched with their subdomains.
var ruNames = []string{
	"ru", "su", "xn--p1ai", // .рф
	"vk.com", "yandex.com", "yandex.net", "sberbank.com", "gazprombank.com",
	// "What is my IP" services (MAX asks ifconfig.me, api.ipify.org and
	// checkip.amazonaws.com, Habr 1006666).
	"ifconfig.me", "ifconfig.co", "ipify.org", "checkip.amazonaws.com", "icanhazip.com",
	"ipinfo.io", "ip-api.com", "ipapi.co", "ident.me", "myexternalip.com", "ipecho.net", "2ip.io",
	// The Russian services' own names outside the zones: their CDNs, apps and
	// payment pages (the list support handed out on 09.11 for iOS's direct list).
	// Yandex
	"yastatic.net", "yastat.net", "yandexcloud.net", "yandex.cloud", "yandex.st", "yandex.market",
	"yandex.taxi", "yandexgo.com", "yandex-bank.net", "yadi.sk", "ya.cc", "naydex.net", "yndx.net",
	"clstorage.net", "static-storage.net", "yandexadexchange.net", "yandexmetrica.com",
	"webvisor.com", "webvisor.org", "turbopages.org", "yandexwebcache.net", "yandexwebcache.org",
	"shedevrum.ai", "shedevrum.com",
	// VK and Mail.ru
	"userapi.com", "vkuser.net", "vkuseraudio.net", "vkuseraudio.com", "vkuservideo.net",
	"vkuservideo.com", "vkuserlive.net", "vkuserlive.com", "vk-cdn.net", "cdn-vk.net",
	"vk-portal.net", "vkcdnservice.com", "vk.me", "vk.cc", "vk.link", "mvk.com", "vkontakte.com",
	"vkmessenger.com", "vkmessenger.app", "vkpay.com", "vkpay.app", "vkpay.io", "vk.company",
	"vk.team", "vkgo.app", "vkclips.app", "vklive.app", "vkplay.live", "vkcs.cloud", "vk-apps.com",
	"mycdn.me", "ok.me", "mradx.net", "myadx.net", "smailru.net", "vmailru.net", "bizmrg.com",
	"my.games", "my.com", "mytrk.link", "staticmy.com", "youla.io", "tamtam.chat",
	// Banks and payments
	"tbank-online.com", "tinkoffmobile.com", "tinkoff-group.com", "t.finance", "alfa.me",
	"alfabank.st", "vtb.com", "tochka.com", "home.bank", "koronapay.com", "sber.pro", "sberauto.com",
	"sberbank-tele.com", "spasibo.digital", "spasibo.market", "gazprombank.investments", "giga.chat",
	"best2pay.net", "bank131.com", "rbsgate.com", "moex.com", "renins.com",
	// Shops, marketplaces and delivery
	"ozon.com", "ozon.app", "ozon.tech", "ozon.travel", "ozon.express", "ozon.market",
	"ozonusercontent.com", "wbstatic.net", "wbcontent.net", "paywb.com", "wbwh.tech", "wibes.com",
	"avito.com", "avito.st", "avito.tech", "megamarket.tech", "flowwow.com", "flowwow-images.com",
	"funpay.com", "lenta.com", "magnit.com", "perekrestok.com", "fix-price.com", "5post.market",
	"chizhik.club", "ostin.com", "cdek.shopping", "dodopizza.com", "dodois.com", "dodois.io",
	"dodostatic.net",
	// Video and streaming
	"ivi.tv", "ivicdn.tv", "okko.tv", "okkoapi.tv", "okko.sport", "more.tv", "premier.one", "wink.am",
	"restream-media.net", "smotreshka.tv", "24h.tv", "rutube.sport", "kinescopecdn.net",
	"cdnvideohub.com", "boosty.to", "donationalerts.com", "memealerts.com",
	// Other services
	"2gis.com", "aviasales.com", "gismeteo.com", "gismeteo.net", "gismeteo.st", "meteofor.com",
	"megafon.com", "beeline.tv", "mts-ws.net", "bitrix24.com", "bitrix24.net", "bitrixsoft.com",
	"bitrix.info", "kaspersky.com", "kaspersky-labs.com", "drweb.com", "otzovik.com", "taxsee.com",
	"medsi.com", "gorzdrav.org", "emias.info", "selcdn.net", "ngenix.net", "ktalk.host",
	"kontur.host", "express.ms",
	// Added 28.11.2026 from v2fly/roscomvpn category-ru, each resolving to
	// Russian addresses: Yandex's national domains, banks, 2GIS abroad, CDNs.
	"yandex.by", "yandex.uz", "yandex.az", "yandex.md", "yandex.tj", "yandex.tm", "yandex.ee",
	"yandex.lv", "yandex.lt", "yandex.co.il", "yandex.com.am", "yandex.com.ge",
	"alfabank.com", "vtb24.com", "sber.world",
	"2gis.ae", "2gis.am", "2gis.az", "2gis.kg", "2gis.uz",
	"trbcdn.net", "timeweb.cloud", "jivosite.com", "x5.tech",
	// More "what is my IP" services the Russian apps ask.
	"sypexgeo.net", "ipapi.is", "iplocate.io", "ip.sb", "showip.net",
}

// directOnly are names, with their subdomains, that never go over a path: not
// after a failed direct dial, not with RuDirect off, not by the catalogue's
// RuPaths. The state services portal must never see the person come from a
// VPN's address (the owner's word, 25.12.2026); where the device's own network
// cannot reach it, the app gets the refusal.
var directOnly = []string{
	"gosuslugi.ru", "xn--c1aapkosapc.xn--p1ai", // госуслуги.рф
	"gu-st.ru", // the portal's static files
}

// directOnlyNets are the portal's own addresses, for an app that asked a DNS of
// its own and gives an address: over UDP, or before its first message has come,
// nothing else names the site. 109.207.0.0/20 is registered as "Electronic
// government of the Russian Federation" (RIPE NCC, AS196747); the other two are
// gosuslugi.ru's A records in Rostelecom's common range (25.12.2026).
var directOnlyNets = []netip.Prefix{
	netip.MustParsePrefix("109.207.0.0/20"),
	netip.MustParsePrefix("213.59.253.7/32"),
	netip.MustParsePrefix("213.59.254.7/32"),
}

func isDirectOnly(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		for _, p := range directOnlyNets {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	return matchName(directOnly, strings.TrimSuffix(strings.ToLower(host), "."))
}

// serveDirectOnly dials a directOnly site over the device's own network and
// refuses the app when that fails.
func (s *Switchboard) serveDirectOnly(ctx context.Context, c net.Conn, req socksRequest) {
	defer c.Close()
	// The dial may take as long as handle gave the whole handshake.
	_ = c.SetDeadline(time.Now().Add(2*s.directOnlyDial() + 5*time.Second))
	r, err := s.dialDirectOnly(ctx, req.String())
	if err != nil {
		_ = replySocks5(c, 4) // host unreachable
		return
	}
	s.pipeDirect(ctx, c, r)
}

// pipeDirectOnly is serveDirectOnly for an app that already has its reply and
// has sent first: a site known only by its first message.
func (s *Switchboard) pipeDirectOnly(ctx context.Context, c net.Conn, req socksRequest, first []byte) {
	defer c.Close()
	s.flows.Add(-1) // no path's
	r, err := s.dialDirectOnly(ctx, req.String())
	if err != nil {
		return
	}
	if _, err := r.Write(first); err != nil {
		r.Close()
		return
	}
	s.carryDirect(ctx, c, r)
}

// directOnlyDial bounds a directOnly site's dial. Nothing stands in for it, so
// it has the longer of the two waits.
func (s *Switchboard) directOnlyDial() time.Duration {
	return max(s.cfg.DialTimeout, s.ruDial())
}

// dialDirectOnly dials addr over the device's own network, once more when the
// device changed network meanwhile.
func (s *Switchboard) dialDirectOnly(ctx context.Context, addr string) (net.Conn, error) {
	d := wire.NewDialer(0)
	for again := false; ; again = true {
		dctx, cancel, left := s.dialCtxFor(ctx, s.directOnlyDial())
		r, err := d.DialContext(dctx, "tcp", addr)
		cancel()
		if err == nil || again || !left() {
			if err != nil && ctx.Err() == nil {
				s.logf("direct only %s: %v; refused", addr, err)
			}
			return r, err
		}
	}
}

// helloWait is how long a Russian address waits for the whole first message,
// which names the site.
const helloWait = time.Second

// namedDirectOnly reports whether the app, which gave an address and not a
// name (it asked a DNS of its own), names a directOnly site in its first
// message; first is what of it has come, and more is read when that is not
// all. Asked of Russian addresses only, where the portal is.
func namedDirectOnly(c net.Conn, first []byte) (bool, []byte) {
	_ = c.SetReadDeadline(time.Now().Add(helloWait))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	buf := make([]byte, 4096)
	for {
		name, whole := firstName(first)
		if whole || len(first) >= 16*1024 {
			return isDirectOnly(name), first
		}
		n, err := c.Read(buf)
		first = append(first, buf[:n]...)
		if err != nil {
			name, _ = firstName(first)
			return isDirectOnly(name), first
		}
	}
}

// firstName is the site b, an app's first bytes, names: a TLS ClientHello's
// server name or an HTTP request's Host. whole is false while more of it may
// be coming.
func firstName(b []byte) (name string, whole bool) {
	if len(b) == 0 {
		return "", false
	}
	if b[0] == 0x16 { // a TLS handshake record
		err := tls.Server(helloConn{r: bytes.NewReader(b)}, &tls.Config{
			GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				name, whole = h.ServerName, true
				return nil, net.ErrClosed // read, not answered
			},
		}).Handshake()
		// Cut short, more of it may come; anything else wrong with it stays wrong.
		cut := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		return name, whole || !cut
	}
	if !httpStart(b) {
		return "", true // no protocol that names a site
	}
	if !bytes.Contains(b, []byte("\r\n\r\n")) {
		return "", false
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(b)))
	if err != nil {
		return "", true
	}
	if h, _, err := net.SplitHostPort(req.Host); err == nil {
		return h, true
	}
	return req.Host, true
}

// namesSite reports whether an app's first bytes, on whatever port, begin a
// protocol that names its site.
func namesSite(b []byte) bool { return len(b) > 0 && (b[0] == 0x16 || httpStart(b)) }

// httpStart reports whether b begins as an HTTP request, or as much of it as
// has come does: SSH's banner, for one, does not.
func httpStart(b []byte) bool {
	for _, m := range []string{"GET ", "POST ", "HEAD ", "PUT ", "OPTIONS ", "DELETE ", "PATCH ", "CONNECT ",
		"TRACE ", "PROPFIND ", "PROPPATCH ", "REPORT ", "MKCOL ", "COPY ", "MOVE ", "LOCK ", "UNLOCK "} {
		n := min(len(m), len(b))
		if string(b[:n]) == m[:n] {
			return true
		}
	}
	return false
}

// helloConn gives a TLS server the bytes already read and drops its answer.
type helloConn struct {
	net.Conn // nil: the handshake asks for nothing more
	r        io.Reader
}

func (h helloConn) Read(p []byte) (int, error)  { return h.r.Read(p) }
func (h helloConn) Write(p []byte) (int, error) { return len(p), nil }
func (h helloConn) Close() error                { return nil }

// pushNames are the phones' push channels, sent direct on RuDirect's terms:
// Google's FCM connections (mtalk, port 5228) and Apple's APNs (*.push.apple.com,
// 5223/443). Held for hours, over a path such a connection dies with every
// change of path and the pushes wait for the next one; direct, it outlives
// them. Where the network drops it (an allow-listed one), the failed dial
// sends it over the paths, as for a Russian site.
var pushNames = []string{
	"mtalk.google.com", "mtalk4.google.com",
	"alt1-mtalk.google.com", "alt2-mtalk.google.com", "alt3-mtalk.google.com", "alt4-mtalk.google.com",
	"alt5-mtalk.google.com", "alt6-mtalk.google.com", "alt7-mtalk.google.com", "alt8-mtalk.google.com",
	"push.apple.com",
}

// ruBlocked is the names in the zones Roskomnadzor blocks (go run
// ./tools/rublocked): sorted, one per line, each covering its subdomains, and
// searched in place like the address tables. They go over the paths: direct,
// such a site answers with the provider's stub page or not at all.
//
//go:embed ru_blocked.txt
var ruBlocked string

// RIPE NCC delegations to RU, merged: ru4 is big-endian uint32 pairs
// [first, last], ru6 big-endian uint64 pairs over an address's top 64 bits.
// Searched in place, so they cost no heap (the iOS tunnel has 28 MB in all).
//
//go:embed ru4.bin
var ru4 string

//go:embed ru6.bin
var ru6 string

// ruDirectFor is how long a site whose direct dial failed goes over the paths
// instead (an allow-listed mobile network drops the sites not on its list,
// which the paths still reach); ruDialTimeout bounds that direct dial.
const (
	ruDirectFor   = 10 * time.Minute
	ruDialTimeout = 3 * time.Second
)

func isRuName(host string) bool {
	return matchName(ruNames, strings.TrimSuffix(strings.ToLower(host), "."))
}

// isRuBlocked reports whether host or a parent of it is in ruBlocked.
func isRuBlocked(host string) bool {
	return inNames(ruBlocked, strings.TrimSuffix(strings.ToLower(host), "."))
}

// inNames reports whether host or a parent of it is a line of t, sorted
// names one per line, each ended by a newline.
func inNames(t, host string) bool {
	for h := host; strings.Contains(h, "."); h = h[strings.IndexByte(h, '.')+1:] {
		if inSorted(t, h) {
			return true
		}
	}
	return false
}

// inSorted reports whether s is a line of t. A binary search over the bytes:
// the middle byte's line is compared, and the search goes on before or after it.
func inSorted(t, s string) bool {
	lo, hi := 0, len(t) // both at the start of a line, or hi at the end
	for lo < hi {
		m := lo + (hi-lo)/2
		st := strings.LastIndexByte(t[:m], '\n') + 1
		e := strings.IndexByte(t[st:], '\n')
		if e < 0 {
			return false // not newline-ended: a broken table finds nothing
		}
		e += st
		switch line := t[st:e]; {
		case line == s:
			return true
		case line < s:
			lo = e + 1
		default:
			hi = st
		}
	}
	return false
}

// matchName reports whether host is one of names or under one.
func matchName(names []string, host string) bool {
	for _, n := range names {
		if host == n || strings.HasSuffix(host, "."+n) {
			return true
		}
	}
	return false
}

func isRuIP(a netip.Addr) bool {
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return inRanges(ru4, 4, uint64(binary.BigEndian.Uint32(b[:])))
	}
	b := a.As16()
	return inRanges(ru6, 8, binary.BigEndian.Uint64(b[:8]))
}

// inRanges reports whether v is in one of the sorted [first, last] pairs of
// width-byte numbers in t.
func inRanges(t string, width int, v uint64) bool {
	at := func(i int) uint64 {
		if width == 4 {
			return uint64(binary.BigEndian.Uint32([]byte(t[i*4 : i*4+4])))
		}
		return binary.BigEndian.Uint64([]byte(t[i*8 : i*8+8]))
	}
	n := len(t) / width / 2
	// The first pair that ends at or after v.
	i := sort.Search(n, func(i int) bool { return at(2*i+1) >= v })
	return i < n && at(2*i) <= v
}

// ruDirect reports whether host goes straight to the network as a Russian
// site: Config.RuDirect is on, host is not a delivery probe's, and no direct
// dial to it failed in the last ruDirectFor. For a name, the catalogue's word
// comes first (RuPaths over the paths, then RuNames direct), then
// DirectName's, then ruNames less the blocked ruBlocked.
func (s *Switchboard) ruDirect(host string) bool {
	if !s.cfg.RuDirect {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	ru := false
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.Unmap().String()
		ru = isRuIP(a)
	} else {
		switch {
		case matchName(s.cfg.RuPaths, host):
			return false
		case matchName(s.cfg.RuNames, host), s.cfg.DirectName != nil && s.cfg.DirectName(host):
			ru = true
		default:
			ru = isRuName(host) && !isRuBlocked(host) || matchName(pushNames, host)
		}
	}
	if !ru {
		return false
	}
	for _, p := range s.probeHosts {
		if p == host {
			return false
		}
	}
	return !s.failedDirect(host)
}

// failedDirect reports whether a direct dial to host failed in the last
// ruRetry: the site goes over the paths until then.
func (s *Switchboard) failedDirect(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.Unmap().String()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ruFailed[host] > nowMs()
}

// serveRuDirect dials a Russian site over the device's own network, as
// serveDirect does. A failed dial is no answer to the app: it reports false,
// the site goes over the paths for ruDirectFor and the caller carries this
// flow there.
func (s *Switchboard) serveRuDirect(ctx context.Context, c net.Conn, req socksRequest) bool {
	d := wire.NewDialer(s.ruDial())
	r, err := d.DialContext(ctx, "tcp", req.String())
	if err != nil {
		if ctx.Err() == nil {
			s.ruFail(req.Host)
			s.logf("ru direct %s: %v; over the paths for %s", req, err, s.ruRetry())
		}
		return false
	}
	defer c.Close()
	s.pipeDirect(ctx, c, r)
	return true
}

func (s *Switchboard) ruDial() time.Duration {
	if s.cfg.RuDialTimeout > 0 {
		return s.cfg.RuDialTimeout
	}
	return min(s.cfg.DialTimeout, ruDialTimeout)
}

func (s *Switchboard) ruRetry() time.Duration {
	if s.cfg.RuRetryAfter > 0 {
		return s.cfg.RuRetryAfter
	}
	return ruDirectFor
}

func (s *Switchboard) ruFail(host string) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.Unmap().String()
	}
	now := nowMs()
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, until := range s.ruFailed {
		if until <= now {
			delete(s.ruFailed, h)
		}
	}
	s.ruFailed[host] = now + s.ruRetry().Milliseconds()
}

// openRuUDP opens the association's socket to a Russian destination over the
// device's own network. False: it cannot (the name does not resolve, say),
// and the association goes over the paths.
func (s *Switchboard) openRuUDP(ctx context.Context, a *udpAssoc, d datagram) bool {
	dctx, cancel := context.WithTimeout(ctx, s.ruDial())
	defer cancel()
	dl := wire.NewDialer(0)
	dc, err := dl.DialContext(dctx, "udp", d.to.String())
	if err != nil {
		if ctx.Err() == nil {
			s.logf("udp ru direct %s: %v", d.to, err)
		}
		return false
	}
	s.direct.Add(1)
	a.dc, a.to, a.name, a.start = dc, d.to, d.name, time.Now()
	return true
}

// pumpDirect writes the destination's datagrams back to the app until either
// side ends.
func (a *udpAssoc) pumpDirect(cancel context.CancelFunc, c net.Conn) {
	defer cancel()
	buf := make([]byte, hevUDPBuf+1) // a longer one reads cut short, and is dropped
	for {
		n, err := a.dc.Read(buf)
		if err != nil {
			return
		}
		a.last.Store(nowMs())
		src := wire.Target{}
		if ua, ok := a.dc.RemoteAddr().(*net.UDPAddr); ok {
			ap := ua.AddrPort()
			src = wire.Target{Host: ap.Addr().Unmap().String(), Port: int(ap.Port())}
		}
		from := replyFrom(src, a.to, a.name)
		if n+addrLen(from) > hevUDPBuf {
			a.overHevSize.Add(1)
			continue
		}
		if err := writeDatagram(c, from, buf[:n]); err != nil {
			return
		}
		a.answers.Add(1)
		a.down.Add(int64(n))
	}
}

// RuPrefixes4 lists the Russian IPv4 ranges as prefixes, for a firewall that
// lets the direct dials of Russian sites out (the desktop kill switch).
func RuPrefixes4() []netip.Prefix {
	var out []netip.Prefix
	for i := 0; i+8 <= len(ru4); i += 8 {
		lo := uint64(binary.BigEndian.Uint32([]byte(ru4[i : i+4])))
		hi := uint64(binary.BigEndian.Uint32([]byte(ru4[i+4 : i+8])))
		for lo <= hi {
			bits := 32
			for bits > 0 {
				size := uint64(1) << (33 - bits)
				if lo%size != 0 || lo+size-1 > hi {
					break
				}
				bits--
			}
			a := netip.AddrFrom4([4]byte{byte(lo >> 24), byte(lo >> 16), byte(lo >> 8), byte(lo)})
			out = append(out, netip.PrefixFrom(a, bits))
			lo += uint64(1) << (32 - bits)
		}
	}
	return out
}
