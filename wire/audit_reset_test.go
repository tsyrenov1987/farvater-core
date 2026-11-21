package wire

// Audit 2026-11-21 (P-01): what Outcome does a flow get when the SITE, not the
// path, ends it rudely? Anything but RemoteFin/ClientFin after the first byte
// becomes EndWireReset -> SigReset -> the rail trips for 90 s on ONE receipt.

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

// rudeSite serves 64 KB and then ends the connection as mode says.
func rudeSite(t *testing.T, mode string) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				tc := c.(*net.TCPConn)
				_, _ = io.ReadFull(c, make([]byte, 6)) // the request
				_, _ = c.Write(make([]byte, 64<<10))
				switch mode {
				case "fin": // a polite server: answer, then close once the client is done
					_ = tc.CloseWrite()
					_, _ = io.Copy(io.Discard, c)
				case "rst": // the site resets (a crashed backend, a balancer's idle reaper, an anti-bot)
					time.Sleep(50 * time.Millisecond)
					_ = tc.SetLinger(0)
				case "close-unread": // the site closes while the client still sends (upload refused, h2 GOAWAY race)
					time.Sleep(50 * time.Millisecond)
				}
				c.Close()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestAuditSiteEndIsNotPathReset(t *testing.T) {
	if raceOn {
		t.Skip("Xray inbounds")
	}
	n := 20
	if v, err := strconv.Atoi(os.Getenv("AUDIT_N")); err == nil {
		n = v
	}
	type tr struct{ name, network, sec, flow string }
	trs := []tr{{"reality+vision", "tcp", "reality", "xtls-rprx-vision"}, {"reality", "tcp", "reality", ""}, {"xhttp+reality", "xhttp", "reality", ""},
		{"xhttp+tls", "xhttp", "tls", ""}, {"grpc+tls", "grpc", "tls", ""}, {"ws+tls", "ws", "tls", ""}}
	for _, x := range trs {
		var security proto.Message = serverTLS(t)
		var r *testREALITY
		if x.sec == "reality" {
			rr := newREALITY(t)
			r, security = &rr, rr.server
		}
		port := xrayServe(t, vlessServer(x.flow), serverStream(x.network, security))
		q := linkQuery(x.network, "", r)
		if x.flow != "" {
			q += "&flow=" + x.flow
		}
		spec, err := ParseURI(fmt.Sprintf("vless://%s@127.0.0.1:%d?%s#t", testUUID, port, q))
		if err != nil {
			t.Fatal(err)
		}
		w, err := Build(spec)
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"fin", "rst", "close-unread"} {
			site := rudeSite(t, mode)
			got := map[string]int{}
			errs := map[string]int{}
			var mu sync.Mutex
			for i := 0; i < n; i++ {
				dctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				sess, err := w.Dial(dctx)
				cancel()
				if err != nil {
					t.Fatalf("%s dial: %v", x.name, err)
				}
				ctx, cancelRun := context.WithTimeout(context.Background(), 10*time.Second)
				up := make(chan []byte, 1)
				pr, pw := io.Pipe()
				done := make(chan struct{})
				var down int64
				go func() { k, _ := io.Copy(io.Discard, pr); down = k; close(done) }()
				stop := make(chan struct{})
				go func() { // the app keeps sending, as an upload or an h2 client does
					defer close(up)
					if mode == "fin" {
						<-stop
						return
					}
					for {
						select {
						case <-stop:
							return
						case up <- make([]byte, 4<<10):
							time.Sleep(5 * time.Millisecond)
						}
					}
				}()
				o, err := sess.Run(ctx, Target{Host: "127.0.0.1", Port: site}, []byte("hello "), up, pw, nopMeter{})
				close(stop)
				pw.Close()
				<-done
				cancelRun()
				mu.Lock()
				k := o.String()
				if down >= 64<<10 {
					k += " (64К получено)"
				} else {
					k += fmt.Sprintf(" (получено %d)", down)
				}
				got[k]++
				if err != nil {
					e := err.Error()
					if len(e) > 60 {
						e = e[len(e)-60:]
					}
					errs[e]++
				}
				mu.Unlock()
			}
			t.Logf("AUDIT %-15s сайт=%-12s исходы=%v ошибки=%v", x.name, mode, got, errs)
		}
		w.Close()
	}
}
