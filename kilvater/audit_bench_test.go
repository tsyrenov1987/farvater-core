package kilvater_test

// Аудит 13.12.2026: цена гигабайта через kilvaterd в процессорном времени.
// Поток как на ноде: nginx → h2c → Server → цель на 127.0.0.1, набивка site.
// go test ./kilvater -run XXX -bench AuditDownload -benchtime 1x -cpuprofile cpu.out

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

func auditSource(b *testing.B, total int64) net.Listener {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 64*1024)
				for left := total; left > 0; {
					n := int64(len(buf))
					if n > left {
						n = left
					}
					if _, err := c.Write(buf[:n]); err != nil {
						return
					}
					left -= n
				}
			}()
		}
	}()
	return ln
}

func BenchmarkAuditDownload(b *testing.B) {
	total := int64(1 << 30)
	if v, _ := strconv.ParseInt(os.Getenv("AUDIT_MB"), 10, 64); v > 0 {
		total = v << 20
	}
	pad := kilvater.PadSite
	if os.Getenv("AUDIT_PAD") == "none" {
		pad = kilvater.PadMode(0)
	}
	src := auditSource(b, total)
	defer src.Close()
	key, err := kilvater.ParseKey("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		b.Fatal(err)
	}
	srv := &kilvater.Server{Verifier: kilvater.NewVerifier([]kilvater.Key{key}), Decoy: http.NotFoundHandler(), AllowPrivate: true, Pad: pad}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	hs := &http.Server{Handler: h2c.NewHandler(srv, &http2.Server{})}
	go hs.Serve(ln)
	defer hs.Close()
	tr := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	b.SetBytes(total)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		path := "/connect"
		pr, pw := io.Pipe()
		go func() {
			body := []byte{kilvater.NetTCP}
			body, _ = kilvater.AppendAddr(body, src.Addr().String())
			kilvater.WriteFrame(pw, kilvater.FrameOpen, body)
		}()
		req, _ := http.NewRequest("POST", "http://"+ln.Addr().String()+path, pr)
		req.AddCookie(&http.Cookie{Name: kilvater.CookieName, Value: kilvater.NewTag(key, path, time.Now())})
		resp, err := tr.RoundTrip(req)
		if err != nil {
			b.Fatal(err)
		}
		var got, pads, frames int64
		var buf []byte
		for {
			typ, data, err := kilvater.ReadFrame(resp.Body, buf)
			if err != nil {
				b.Fatalf("после %d байт: %v", got, err)
			}
			buf = data[:0]
			frames++
			if typ == kilvater.FrameData {
				got += int64(len(data))
			} else if typ == kilvater.FramePad {
				pads += int64(len(data))
			} else if typ == kilvater.FrameClose {
				break
			}
		}
		pw.Close()
		resp.Body.Close()
		if got != total {
			b.Fatalf("дошло %d из %d", got, total)
		}
		b.ReportMetric(float64(pads)/float64(got)*100, "pad%")
		b.ReportMetric(float64(got)/float64(frames), "B/frame")
	}
}
