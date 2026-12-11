// Command kbidle holds one flow open through a single link and says how its
// legs fared: how long each stream lived and why it ended. With -every the
// flow sends a line to an echoing target that often, so a leg is never quiet
// for longer; without it the flow is silent after the target's banner.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tsyrenov1987/farvater-core/wire"
)

type noMeter struct{}

func (noMeter) Up([]byte)   {}
func (noMeter) Down([]byte) {}

func main() {
	link := flag.String("link", "", "the path's link, or @file holding it")
	target := flag.String("target", "ssh.github.com:443", "host:port the flow opens (one that speaks first and then waits)")
	hold := flag.Duration("hold", 90*time.Second, "how long to hold the flow")
	every := flag.Duration("every", 0, "send a byte upstream this often (0: stay silent)")
	flag.Parse()
	raw := *link
	if strings.HasPrefix(raw, "@") {
		b, err := os.ReadFile(raw[1:])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		raw = strings.TrimSpace(string(b))
	}
	spec, err := wire.ParseURI(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "link:", err)
		os.Exit(2)
	}
	w, err := wire.Build(spec)
	if err != nil {
		fmt.Fprintln(os.Stderr, "build:", err)
		os.Exit(2)
	}
	defer w.Close()
	h, p, _ := net.SplitHostPort(*target)
	port, _ := strconv.Atoi(p)
	ctx, cancel := context.WithTimeout(context.Background(), *hold)
	defer cancel()
	t0 := time.Now()
	sess, err := w.Dial(ctx)
	if err != nil {
		fmt.Println("dial:", err)
		os.Exit(1)
	}
	fmt.Printf("%6.2f dialed\n", time.Since(t0).Seconds())
	up := make(chan []byte, 4)
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		_, err := sess.Run(ctx, wire.Target{Host: h, Port: port}, nil, up, pw, noMeter{})
		pw.CloseWithError(io.EOF)
		done <- err
	}()
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := pr.Read(buf)
			if n > 0 {
				fmt.Printf("%6.2f down %d\n", time.Since(t0).Seconds(), n)
			}
			if err != nil {
				return
			}
		}
	}()
	if *every > 0 {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-time.After(*every):
					select {
					case up <- []byte{0}:
					default:
					}
				}
			}
		}()
	}
	tk := time.NewTicker(10 * time.Second)
	defer tk.Stop()
	stat := func() {
		if bs, ok := w.(wire.BondStater); ok {
			b, _ := json.Marshal(bs.BondStats())
			fmt.Printf("%6.2f legs %s\n", time.Since(t0).Seconds(), b)
		}
	}
loop:
	for {
		select {
		case err := <-done:
			fmt.Printf("%6.2f flow ended: %v\n", time.Since(t0).Seconds(), err)
			break loop
		case <-tk.C:
			stat()
		}
	}
	sess.Close()
	time.Sleep(500 * time.Millisecond)
	stat()
}
