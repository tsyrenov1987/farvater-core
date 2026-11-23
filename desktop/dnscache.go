package desktop

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsCache keeps the network's answers to the core's own lookups (the
// Russian and direct sites it dials itself). Go's resolver has no cache, so
// without it every new connection asked the network's server again, A and
// AAAA both: 0.2-1 s before each connection on Windows CI (run 45140352317),
// while the system's own cache answers in 10 ms. A page opens dozens.
type dnsCache struct {
	mu sync.Mutex
	m  map[dnsKey]dnsEntry
}

type dnsKey struct {
	name string
	typ  dnsmessage.Type
}

type dnsEntry struct {
	msg     []byte // the answer, ID zeroed
	expires time.Time
}

const (
	dnsMinTTL  = 10 * time.Second
	dnsMaxTTL  = 5 * time.Minute
	dnsNoTTL   = time.Minute // an empty answer with no SOA to say how long
	dnsMaxKeys = 4096
)

func newDNSCache() *dnsCache { return &dnsCache{m: map[dnsKey]dnsEntry{}} }

func questionKey(msg []byte) (dnsKey, uint16, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return dnsKey{}, 0, false
	}
	q, err := p.Question()
	if err != nil || q.Class != dnsmessage.ClassINET {
		return dnsKey{}, 0, false
	}
	return dnsKey{strings.ToLower(q.Name.String()), q.Type}, h.ID, true
}

// get is the cached answer to query q under q's ID.
func (c *dnsCache) get(q []byte, now time.Time) []byte {
	k, id, ok := questionKey(q)
	if !ok {
		return nil
	}
	c.mu.Lock()
	e, ok := c.m[k]
	c.mu.Unlock()
	if !ok || now.After(e.expires) {
		return nil
	}
	out := append([]byte(nil), e.msg...)
	out[0], out[1] = byte(id>>8), byte(id)
	return out
}

// put keeps answer a for as long as its records say: an answer with records
// for their lowest TTL, an empty or NXDOMAIN one for its SOA's. Failures and
// truncated answers are not kept.
func (c *dnsCache) put(a []byte, now time.Time) {
	var p dnsmessage.Parser
	h, err := p.Start(a)
	if err != nil || !h.Response || h.Truncated || (h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError) {
		return
	}
	q, err := p.Question()
	if err != nil || q.Class != dnsmessage.ClassINET {
		return
	}
	_ = p.SkipAllQuestions()
	ttl, seen := time.Duration(0), false
	answers, err := p.AllAnswers()
	if err != nil {
		return
	}
	for _, r := range answers {
		if d := time.Duration(r.Header.TTL) * time.Second; !seen || d < ttl {
			ttl, seen = d, true
		}
	}
	if !seen {
		ttl = dnsNoTTL
		if auth, err := p.AllAuthorities(); err == nil {
			for _, r := range auth {
				if soa, ok := r.Body.(*dnsmessage.SOAResource); ok {
					ttl = min(time.Duration(r.Header.TTL), time.Duration(soa.MinTTL)) * time.Second
					break
				}
			}
		}
	}
	ttl = max(dnsMinTTL, min(dnsMaxTTL, ttl))
	msg := append([]byte(nil), a...)
	msg[0], msg[1] = 0, 0
	k := dnsKey{strings.ToLower(q.Name.String()), q.Type}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= dnsMaxKeys {
		for k, e := range c.m {
			if now.After(e.expires) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= dnsMaxKeys {
			clear(c.m)
		}
	}
	c.m[k] = dnsEntry{msg, now.Add(ttl)}
}

// cachedConn is what the resolver's Dial returns: a query it has the answer
// to is answered here, any other goes to the network's server (dialed only
// then) and its answer is kept. Go's resolver asks one query per Dial and
// frames it by whether the connection is a PacketConn, so the UDP form is one
// and the TCP form (2-byte length prefix) is not.
type cachedConn struct {
	c       *dnsCache
	ctx     context.Context
	dial    func(context.Context) (net.Conn, error)
	stream  bool
	mu      sync.Mutex
	up      net.Conn
	pending []byte // an answer from the cache, still to be read
	partial []byte // TCP: the query so far
	reply   []byte // TCP: the server's answer so far
	dl      time.Time
}

type cachedPacketConn struct{ *cachedConn }

func (c cachedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.RemoteAddr(), err
}
func (c cachedPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return c.Write(b) }

func (c *dnsCache) conn(ctx context.Context, network string, dial func(context.Context) (net.Conn, error)) net.Conn {
	cc := &cachedConn{c: c, ctx: ctx, dial: dial, stream: !strings.HasPrefix(network, "udp")}
	if cc.stream {
		return cc
	}
	return cachedPacketConn{cc}
}

func (cc *cachedConn) upstream() (net.Conn, error) {
	if cc.up != nil {
		return cc.up, nil
	}
	up, err := cc.dial(cc.ctx)
	if err != nil {
		return nil, err
	}
	if !cc.dl.IsZero() {
		_ = up.SetDeadline(cc.dl)
	}
	cc.up = up
	return up, nil
}

func (cc *cachedConn) Write(b []byte) (int, error) {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	q := b
	if cc.stream {
		cc.partial = append(cc.partial, b...)
		if len(cc.partial) < 2 || len(cc.partial) < 2+int(cc.partial[0])<<8|int(cc.partial[1]) {
			return len(b), nil
		}
		q = cc.partial[2:]
	}
	if a := cc.c.get(q, time.Now()); a != nil {
		if cc.stream {
			a = append([]byte{byte(len(a) >> 8), byte(len(a))}, a...)
		}
		cc.pending = a
		return len(b), nil
	}
	up, err := cc.upstream()
	if err != nil {
		return 0, err
	}
	if cc.stream {
		_, err = up.Write(cc.partial)
	} else {
		_, err = up.Write(b)
	}
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (cc *cachedConn) Read(b []byte) (int, error) {
	cc.mu.Lock()
	if len(cc.pending) > 0 {
		n := copy(b, cc.pending)
		cc.pending = cc.pending[n:]
		cc.mu.Unlock()
		return n, nil
	}
	up := cc.up
	cc.mu.Unlock()
	if up == nil {
		return 0, os.ErrDeadlineExceeded
	}
	n, err := up.Read(b)
	if n > 0 {
		cc.mu.Lock()
		if cc.stream {
			cc.reply = append(cc.reply, b[:n]...)
			if len(cc.reply) >= 2 && len(cc.reply) >= 2+int(cc.reply[0])<<8|int(cc.reply[1]) {
				cc.c.put(cc.reply[2:2+int(cc.reply[0])<<8|int(cc.reply[1])], time.Now())
			}
		} else {
			cc.c.put(b[:n], time.Now())
		}
		cc.mu.Unlock()
	}
	return n, err
}

func (cc *cachedConn) Close() error {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if cc.up != nil {
		return cc.up.Close()
	}
	return nil
}

func (cc *cachedConn) LocalAddr() net.Addr  { return &net.UDPAddr{} }
func (cc *cachedConn) RemoteAddr() net.Addr { return &net.UDPAddr{Port: 53} }

func (cc *cachedConn) SetDeadline(t time.Time) error {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	cc.dl = t
	if cc.up != nil {
		return cc.up.SetDeadline(t)
	}
	return nil
}
func (cc *cachedConn) SetReadDeadline(t time.Time) error  { return cc.SetDeadline(t) }
func (cc *cachedConn) SetWriteDeadline(t time.Time) error { return cc.SetDeadline(t) }
