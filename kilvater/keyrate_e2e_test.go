package kilvater_test

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/tsyrenov1987/farvater-core/kilvater"
	"golang.org/x/net/http2"
)

// downloadThrough pulls size bytes from a target through a tunnel and reports
// how long it took.
func downloadThrough(t *testing.T, rates map[string]int64, size int) time.Duration {
	t.Helper()
	src, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	go func() {
		for {
			c, err := src.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.Write(make([]byte, size))
			}()
		}
	}()

	key := testKey(t)
	m := kilvater.NewMetrics(nil)
	m.SetKeyRates(rates)
	srv := &kilvater.Server{
		Verifier:     kilvater.NewVerifier([]kilvater.Key{key}),
		Decoy:        http.NotFoundHandler(),
		AllowPrivate: true,
		Metrics:      m,
	}
	cert := selfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	hs := &http.Server{Handler: srv}
	http2.ConfigureServer(hs, &http2.Server{})
	go hs.Serve(ln)
	defer hs.Close()

	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	pool.AddCert(leaf)
	tr := &http2.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"}}

	pr, pw := io.Pipe()
	defer pw.Close()
	go func() {
		body := []byte{kilvater.NetTCP}
		body, _ = kilvater.AppendAddr(body, src.Addr().String())
		kilvater.WriteFrame(pw, kilvater.FrameOpen, body)
	}()
	req, _ := http.NewRequest("POST", "https://"+ln.Addr().String()+"/connect", pr)
	req.AddCookie(&http.Cookie{Name: kilvater.CookieName, Value: kilvater.NewTag(key, "/connect", time.Now())})
	start := time.Now()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got := 0
	var buf []byte
	for got < size {
		typ, data, err := kilvater.ReadFrame(resp.Body, buf)
		if err != nil {
			t.Fatalf("after %d bytes: %v", got, err)
		}
		buf = data[:0]
		if typ == kilvater.FrameData {
			got += len(data)
		}
	}
	return time.Since(start)
}

func TestKeyRateSlowsTheKeysDownload(t *testing.T) {
	const size = 1 << 20
	free := downloadThrough(t, nil, size)
	// 4 Mbit/s = 500 KB/s with a 125 KB start: 1 MiB takes ~1.8 s.
	held := downloadThrough(t, map[string]int64{"v1": 500_000}, size)
	if held < 1500*time.Millisecond {
		t.Fatalf("limited key pulled 1 MiB in %v (unlimited %v), want >= 1.5s", held, free)
	}
	if held > 4*time.Second {
		t.Fatalf("limited key pulled 1 MiB in %v, far below its rate", held)
	}
	t.Logf("unlimited %v, at 4 Mbit/s %v", free, held)
}
