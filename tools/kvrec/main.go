// kvrec is a TCP relay that writes down what a passive observer of a TLS
// connection reads: the JA4 and the length of the ClientHello, and then every
// TLS record of both directions as time, direction, type and length. It is for
// a stand on one machine where a packet capture needs rights the user does
// not have (macOS /dev/bpf):
//
//	go run ./tools/kvrec -listen 127.0.0.1:8444 -to 127.0.0.1:8443 -out run.jsonl
//
// One JSON object per line: {"c":conn,"t":seconds since the connection began,
// "d":"u"|"d","y":record type,"n":record length with its 5-byte header};
// the first line of a connection is {"c":..,"hello":bytes,"ja4":"..","raw":".."}.
// It sees record boundaries as the sender wrote them, not TCP segments, and no
// network: sizes and order, coarse timing.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tsyrenov1987/farvater-core/ja4"
)

var (
	mu  sync.Mutex
	enc *json.Encoder
)

func put(v any) {
	mu.Lock()
	enc.Encode(v)
	mu.Unlock()
}

func main() {
	addr := flag.String("listen", "127.0.0.1:8444", "address to listen on")
	to := flag.String("to", "127.0.0.1:8443", "address to relay to")
	out := flag.String("out", "", "file to append the records to (default: stdout)")
	flag.Parse()
	w := os.Stdout
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			log.Fatal(err)
		}
		w = f
	}
	enc = json.NewEncoder(w)
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	var id atomic.Int64
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go relay(c, *to, id.Add(1))
	}
}

func relay(c net.Conn, to string, id int64) {
	defer c.Close()
	s, err := net.Dial("tcp", to)
	if err != nil {
		return
	}
	defer s.Close()
	t0 := time.Now()
	done := make(chan struct{}, 2)
	go func() { records(c, s, id, "u", t0); s.(*net.TCPConn).CloseWrite(); done <- struct{}{} }()
	go func() { records(s, c, id, "d", t0); c.(*net.TCPConn).CloseWrite(); done <- struct{}{} }()
	<-done
	<-done
	put(map[string]any{"c": id, "end": time.Since(t0).Seconds()})
}

// records copies src to dst one TLS record at a time and reports each.
func records(src, dst net.Conn, id int64, dir string, t0 time.Time) {
	r := bufio.NewReaderSize(src, 64<<10)
	first := dir == "u"
	var hdr [5]byte
	buf := make([]byte, 5+(1<<14)+2048)
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n > len(buf)-5 {
			io.Copy(dst, io.MultiReader(bytesOf(hdr[:]), r)) // not TLS: pass it on unread
			return
		}
		copy(buf, hdr[:])
		if _, err := io.ReadFull(r, buf[5:5+n]); err != nil {
			return
		}
		if first {
			first = false
			if hdr[0] == 22 {
				h := map[string]any{"c": id, "hello": 5 + n}
				if fp, raw, err := ja4.Of(buf[5 : 5+n]); err == nil {
					h["ja4"], h["raw"] = fp, raw
				}
				put(h)
			}
		}
		put(map[string]any{"c": id, "t": float64(time.Since(t0).Microseconds()) / 1e6, "d": dir, "y": hdr[0], "n": 5 + n})
		if _, err := dst.Write(buf[:5+n]); err != nil {
			return
		}
	}
}

type byteReader struct{ b []byte }

func (b *byteReader) Read(p []byte) (int, error) {
	if len(b.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.b)
	b.b = b.b[n:]
	return n, nil
}
func bytesOf(b []byte) io.Reader { return &byteReader{append([]byte(nil), b...)} }
