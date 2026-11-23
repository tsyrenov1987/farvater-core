package desktop

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS answers A with 192.0.2.7 (TTL ttl) and AAAA with nothing, over
// UDP and TCP on one port, counting the queries it gets.
func fakeDNS(t *testing.T, ttl uint32) (string, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	answer := func(q []byte) []byte {
		n.Add(1)
		var p dnsmessage.Parser
		h, _ := p.Start(q)
		qq, _ := p.Question()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
		_ = b.StartQuestions()
		_ = b.Question(qq)
		_ = b.StartAnswers()
		if qq.Type == dnsmessage.TypeA {
			_ = b.AResource(dnsmessage.ResourceHeader{Name: qq.Name, Class: dnsmessage.ClassINET, TTL: ttl}, dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}})
		}
		out, _ := b.Finish()
		return out
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			k, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(answer(buf[:k]), from)
		}
	}()
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				a := answer(q)
				_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
			}()
		}
	}()
	return pc.LocalAddr().String(), &n
}

func cachedResolver(addr, force string) *net.Resolver {
	c := newDNSCache()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if force != "" {
			network = force
		}
		return c.conn(ctx, network, func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}), nil
	}}
}

// The second lookup of a name is answered from the cache, A and the empty
// AAAA both, over UDP and over TCP.
func TestDNSCacheAnswersARepeatedLookup(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			addr, n := fakeDNS(t, 300)
			r := cachedResolver(addr, network)
			for i := 0; i < 3; i++ {
				ips, err := r.LookupHost(context.Background(), "ozon.ru")
				if err != nil || len(ips) != 1 || ips[0] != "192.0.2.7" {
					t.Fatalf("lookup %d: %v %v", i, ips, err)
				}
			}
			if got := n.Load(); got != 2 { // one A, one AAAA
				t.Fatalf("server asked %d times, want 2", got)
			}
		})
	}
}

// An answer is kept no longer than its TTL (floored at dnsMinTTL).
func TestDNSCacheExpires(t *testing.T) {
	c := newDNSCache()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 9, Response: true})
	_ = b.StartQuestions()
	name := dnsmessage.MustNewName("max.ru.")
	_ = b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	_ = b.StartAnswers()
	_ = b.AResource(dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 1}, dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}})
	a, _ := b.Finish()
	now := time.Now()
	c.put(a, now)
	qb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 77})
	_ = qb.StartQuestions()
	_ = qb.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("MAX.ru."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, _ := qb.Finish()
	got := c.get(q, now.Add(dnsMinTTL-time.Second))
	if got == nil || binary.BigEndian.Uint16(got) != 77 {
		t.Fatalf("not answered under the query's ID: %x", got)
	}
	if c.get(q, now.Add(dnsMinTTL+time.Second)) != nil {
		t.Fatal("answered after it expired")
	}
}

// A failure is not kept: the next lookup asks the server again.
func TestDNSCacheSkipsFailures(t *testing.T) {
	c := newDNSCache()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, Response: true, RCode: dnsmessage.RCodeServerFailure})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("vtb.ru."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	a, _ := b.Finish()
	c.put(a, time.Now())
	if len(c.m) != 0 {
		t.Fatal("SERVFAIL kept")
	}
}
