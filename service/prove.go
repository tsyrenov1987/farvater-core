package service

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/tsyrenov1987/farvater-core/desktop"
	"github.com/tsyrenov1987/farvater-core/switchboard"
	"github.com/tsyrenov1987/farvater-core/wire"
)

type counter struct{ n *atomic.Int64 }

func (c counter) Write(b []byte) (int, error) {
	c.n.Add(int64(len(b)))
	return len(b), nil
}

// carrier is the part of the switchboard a delivery test uses.
type carrier interface {
	ServeConn(ctx context.Context, c net.Conn)
	Receipts() []switchboard.ReceiptView
	Status() switchboard.Status
}

// probeRoots is nil outside tests: the system's roots.
var probeRoots *x509.CertPool

func (s *Session) prove(ctx context.Context, sb *switchboard.Switchboard, user, pass, probeURL string) Proof {
	p := s.proveOver(ctx, sb, user, pass, probeURL)
	// No answer at all from the catalogue's probe: its site may be what
	// failed, so the second one is asked before the tunnel is called broken.
	if !p.OK && p.Bytes == 0 && probeURL != fallbackProbe && ctx.Err() == nil {
		if q := s.proveOver(ctx, sb, user, pass, fallbackProbe); q.OK {
			// (what the first probe's flows did stays in the answer: that is
			// where the seconds went)
			q.Tried = switchboard.JoinProbeTries(p.Tried, q.Tried)
			return q
		}
	}
	return p
}

// fallbackProbe is asked when the catalogue's probe gets no answer
// (mobile.FallbackProbeURL on the phones).
const fallbackProbe = "https://www.gstatic.com/generate_204"

// proveOver fetches the probe through the switchboard, as every app's traffic
// goes, and says what actually arrived (mobile.ProveDelivery on the phones).
func (s *Session) proveOver(ctx context.Context, sb carrier, user, pass, probeURL string) Proof {
	return fetchOver(ctx, sb, user, pass, probeURL, proofTimeout, false, &s.proofRead, &s.proofSize)
}

// checkTimeout: how long one site of the window's service check is waited for.
const checkTimeout = 10 * time.Second

// check fetches a site the person asked about through the open tunnel, as
// any app's traffic goes (op check; mobile.ProveDelivery with an address on
// the phones). It leaves the connection proof's progress alone: several
// checks run at once.
func (s *Session) check(probeURL string) Proof {
	s.mu.Lock()
	l := s.live
	s.mu.Unlock()
	var sb *switchboard.Switchboard
	if l != nil {
		sb = l.current()
	}
	if sb == nil {
		return Proof{Error: "not running"}
	}
	var read, size atomic.Int64
	return fetchOver(l.run, sb, l.user, l.pass, probeURL, checkTimeout, true, &read, &size)
}

// fetchOver fetches probeURL through the switchboard and says what arrived,
// counting the body into read and its announced length into size. asPage asks
// as Chrome opens a page: some sites refuse anything that names itself a
// program, and the check would call such a site closed to this address.
func fetchOver(ctx context.Context, sb carrier, user, pass, probeURL string, timeout time.Duration, asPage bool, read, size *atomic.Int64) Proof {
	read.Store(0)
	size.Store(0)
	u, err := url.Parse(probeURL)
	if err != nil || u.Scheme != "https" {
		return Proof{Error: "probe url must be https"}
	}
	ctx, c := context.WithTimeout(ctx, timeout)
	defer c()
	serve := desktop.Conns(func(ctx context.Context, c net.Conn) { sb.ServeConn(ctx, c) })
	// The probe's own TLS, inside the tunnel, is Chrome's too: Go's
	// ClientHello there would give every session the same telltale sizes at
	// its start, TLS inside TLS (F-133). Its connection closes with the body,
	// which ends the flow so its receipt is written.
	tr := &wire.BrowserTransport{
		Dial: func(_ context.Context, _, hostport string) (net.Conn, error) {
			host, p, err := net.SplitHostPort(hostport)
			if err != nil {
				return nil, err
			}
			port, err := strconv.ParseUint(p, 10, 16)
			if err != nil {
				return nil, err
			}
			return desktop.Dial(ctx, serve, user, pass, host, uint16(port))
		},
		RootCAs: probeRoots,
	}
	start := time.Now()
	var first atomic.Int64
	trace := &httptrace.ClientTrace{GotFirstResponseByte: func() { first.Store(time.Since(start).Milliseconds()) }}
	req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", probeURL, nil)
	client := &http.Client{Transport: tr}
	if asPage {
		client = wire.PageClient(tr)
		wire.PageHeaders(req.Header)
	} else {
		req.Header.Set("User-Agent", "farvater-probe/"+Version)
	}
	resp, err := client.Do(req)
	if err != nil {
		p := Proof{Ms: time.Since(start).Milliseconds(), Error: err.Error()}
		// What the paths it waited on did: their receipts are written as the
		// flows close, a moment after the request gives up.
		p.Tried = switchboard.FailedProbeTries(sb.Receipts, u.Hostname(), start.UnixMilli(), time.Since(start), 300*time.Millisecond)
		return p
	}
	size.Store(resp.ContentLength)
	n, rerr := io.Copy(counter{read}, resp.Body)
	resp.Body.Close()
	p := Proof{Bytes: n, Ms: time.Since(start).Milliseconds(), FirstByteMs: first.Load()}
	if rerr != nil {
		p.Error = rerr.Error()
	} else if resp.StatusCode/100 != 2 {
		p.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
	} else {
		p.OK = true
	}
	// Name the path that carried it: the receipt is written when the flow
	// closes, which can trail the body a little.
	host, since := u.Hostname(), start.UnixMilli()
	for deadline := time.Now().Add(3 * time.Second); p.Path == "" && time.Now().Before(deadline); {
		rs := sb.Receipts()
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
	p.Tried = switchboard.ProbeTries(sb.Receipts(), host, since)
	if p.Path != "" {
		for _, ps := range sb.Status().Paths {
			if ps.ID == p.Path {
				p.Rail = ps.Rail
			}
		}
	}
	return p
}
