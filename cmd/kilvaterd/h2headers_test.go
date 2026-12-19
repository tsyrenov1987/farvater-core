package main

import (
	"bytes"
	"encoding/hex"
	"sort"
	"testing"

	"golang.org/x/net/http2/hpack"
)

// The header blocks nginx 1.26.3 sent for a file, a missing page (with an
// error_page), a range and a range past the end: the bytes of its HEADERS
// frames, taken on a node 2026-12-19.
var nginxBlocks = map[string]string{
	"200": "887684aa6355e76196dc34fd2817d4be52282009c502f5c69bb80714c5a37f5f87497ca589d34d1f5c0531333032386c96c361be9413ca436cca08027140b5702e5c6dd53168df00832a47378cfe5c1be17de6df599115afe7008919085ad2b583aa62a3848fd24a8f",
	"404": "8d7684aa6355e76196dc34fd2817d4be52282009c502f5c69bb80714c5a37f5f87497ca589d34d1f5c05313134383200832a47378cfe5c1be17de6df5844907fcf",
	"206": "8a7684aa6355e76196dc34fd2817d4be52282009c502f5c69bb80714c5a37f5f87497ca589d34d1f5c0231306c96c361be9413ca436cca08027140b5702e5c6dd53168df00832a47378cfe5c1be17de6df599115afe7008921ea496a4ad60ea98b8b8fd24a8500b3ec059009ef",
	"416": "48033431367684aa6355e76196dc34fd2817d4be52282009c502f5c69bb80794c5a37f5f87497ca589d34d1f5c03313930008921ea496a4ad60ea98b8a8fd24a853e580b2013df",
	// a stylesheet under add_header Cache-Control, whole and a range of it
	// (nginx 1.31.7, the same day): cache-control goes before accept-ranges
	// and content-range, not after
	"css":    "887684aa6355e76196dc34fd2817d4be52282009c502fdc082e05b53168dff5f86497ca582211f5c0231366c96dc34fd2817d4be52282009c502fdc082e05953168dff00832a47378bfe5c8c4e48e3edac107f3f008920c9395621ea4d87a390aed8e8313e94a47e561cc581e71a003f008919085ad2b583aa62a3848fd24a8f",
	"css206": "8a7684aa6355e76196dc34fd2817d4be52282009c502fdc082e05d53168dff5f86497ca582211f5c01346c96dc34fd2817d4be52282009c502fdc082e05953168dff00832a47378bfe5c8c4e48e3edac107f3f008920c9395621ea4d87a390aed8e8313e94a47e561cc581e71a003f008921ea496a4ad60ea98b898fd24a8500b32c05cf",
}

// goHeaders is the frames Go's server writes for those fields: :status, the
// rest sorted by name with content-length and date last, from one encoder
// that keeps its dynamic table over the connection, and DATA after them.
func goHeaders(t *testing.T, enc *hpack.Encoder, buf *bytes.Buffer, stream byte, fields []hpack.HeaderField) []byte {
	var status, mid, tail []hpack.HeaderField
	for _, f := range fields {
		switch f.Name {
		case ":status":
			status = append(status, f)
		case "content-length", "date":
			tail = append(tail, f)
		default:
			mid = append(mid, f)
		}
	}
	sort.Slice(mid, func(i, j int) bool { return mid[i].Name < mid[j].Name })
	sort.Slice(tail, func(i, j int) bool { return tail[i].Name < tail[j].Name })
	buf.Reset()
	for _, f := range append(append(status, mid...), tail...) {
		if err := enc.WriteField(f); err != nil {
			t.Fatal(err)
		}
	}
	n := buf.Len()
	out := []byte{byte(n >> 16), byte(n >> 8), byte(n), h2FrameHeaders, h2FlagEndHeaders, 0, 0, 0, stream}
	out = append(out, buf.Bytes()...)
	return append(out, 0, 0, 5, 0, h2FlagEndStream, 0, 0, 0, stream, 'h', 'e', 'l', 'l', 'o')
}

// A header block leaves as nginx writes it, byte for byte (KV-06), however
// the server's writes are cut, and the frames around it are untouched.
func TestHeaderShaperWritesNginxBlocks(t *testing.T) {
	for _, cut := range []int{1, 7, 1 << 20} {
		var buf bytes.Buffer
		enc := hpack.NewEncoder(&buf)
		var h headerShaper
		stream := byte(1)
		for _, name := range []string{"200", "404", "206", "416", "css", "css206", "200"} { // again: by now Go indexes its table
			want, _ := hex.DecodeString(nginxBlocks[name])
			fields, err := hpack.NewDecoder(4096, nil).DecodeFull(want)
			if err != nil {
				t.Fatal(err)
			}
			in := goHeaders(t, enc, &buf, stream, fields)
			var got []byte
			for len(in) > 0 {
				n := min(cut, len(in))
				out, err := h.frames(in[:n])
				if err != nil {
					t.Fatalf("%s cut %d: %v", name, cut, err)
				}
				got, in = append(got, out...), in[n:]
			}
			n := len(want)
			exp := append([]byte{byte(n >> 16), byte(n >> 8), byte(n), h2FrameHeaders, h2FlagEndHeaders, 0, 0, 0, stream}, want...)
			exp = append(exp, 0, 0, 5, 0, h2FlagEndStream, 0, 0, 0, stream, 'h', 'e', 'l', 'l', 'o')
			if !bytes.Equal(got, exp) {
				t.Fatalf("%s cut %d:\n got %x\nwant %x", name, cut, got, exp)
			}
			stream += 2
		}
	}
}

// A block over one frame leaves as HEADERS and CONTINUATIONs that decode to
// the same fields, a table size update at its head becomes nginx's one byte
// (0x20, as nginx 1.31.7 opened its first block to a client that sent
// SETTINGS_HEADER_TABLE_SIZE 65536, and no other block), and a response that
// is not HTTP/2 passes as it is.
func TestHeaderShaperLongBlockAndRaw(t *testing.T) {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	enc.SetMaxDynamicTableSizeLimit(1024)
	enc.SetMaxDynamicTableSize(1024) // the next block opens with the update
	long := make([]byte, 40000)
	for i := range long {
		long[i] = byte('a' + i%26)
	}
	fields := []hpack.HeaderField{{Name: ":status", Value: "200"}, {Name: "x-long", Value: string(long)}, {Name: "server", Value: "nginx"}}
	for _, f := range fields {
		enc.WriteField(f)
	}
	block := buf.Bytes()
	if block[0]&0xe0 != 0x20 {
		t.Fatalf("no table size update at the head: %x", block[:4])
	}
	// as Go writes it: HEADERS of 16384 and CONTINUATIONs
	var in []byte
	for i, typ := 0, byte(h2FrameHeaders); i < len(block); typ = h2FrameContinuation {
		n := min(16384, len(block)-i)
		fl := byte(0)
		if i+n == len(block) {
			fl = h2FlagEndHeaders
		}
		in = append(append(in, byte(n>>16), byte(n>>8), byte(n), typ, fl, 0, 0, 0, 1), block[i:i+n]...)
		i += n
	}
	var h headerShaper
	out, err := h.frames(in)
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	frames := 0
	for i := 0; i < len(out); frames++ {
		n := int(out[i])<<16 | int(out[i+1])<<8 | int(out[i+2])
		if n > h2MaxHeaderFrame {
			t.Fatalf("frame of %d bytes", n)
		}
		last := i+9+n == len(out)
		if (out[i+4]&h2FlagEndHeaders != 0) != last || (out[i+3] == h2FrameHeaders) != (i == 0) {
			t.Fatalf("frame %d: type %d flags %x", frames, out[i+3], out[i+4])
		}
		got = append(got, out[i+9:i+9+n]...)
		i += 9 + n
	}
	if frames < 2 || got[0] != 0x20 || got[1] != 0x88 {
		t.Fatalf("%d frames, head %x, want 20 88", frames, got[:3])
	}
	dec, err := hpack.NewDecoder(4096, nil).DecodeFull(got)
	if err != nil {
		t.Fatal(err)
	}
	if len(dec) != 3 || dec[0].Value != "200" || dec[1].Name != "server" || dec[2].Value != string(long) {
		t.Fatalf("decoded %d fields: %v", len(dec), dec[:min(2, len(dec))])
	}

	// a write with no header block in it is not copied, whole frames or the
	// middle of one
	data := append([]byte{0, 0, 5, 0, 0, 0, 0, 0, 1}, "hello"...)
	data = append(data, 0, 0, 8, 0, 0, 0, 0, 0, 1, 'a', 'b', 'c')
	if out, err := h.frames(data); err != nil || len(out) != len(data) || &out[0] != &data[0] {
		t.Fatalf("DATA frames: copied or cut (%d of %d bytes, %v)", len(out), len(data), err)
	}
	tail := []byte("defgh")
	if out, err := h.frames(tail); err != nil || len(out) != 5 || &out[0] != &tail[0] {
		t.Fatalf("the rest of a DATA frame: copied or cut (%v)", err)
	}

	raw := headerShaper{raw: true}
	p := []byte("HTTP/1.1 200 OK\r\n\r\n")
	if out, err := raw.frames(p); err != nil || !bytes.Equal(out, p) {
		t.Fatalf("raw: %q %v", out, err)
	}
}
