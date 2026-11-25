package kilvater

import "testing"

// A JOIN body comes from a peer that passed the key check and nothing more:
// parsing it must not panic, and what it accepts it must write back the same.
func FuzzParseJoin(f *testing.F) {
	var id [SessionIDLen]byte
	b, _ := AppendJoin(nil, id, 1, 1, "example.com:443")
	f.Add(b)
	f.Add([]byte{})
	f.Add(make([]byte, SessionIDLen+2))
	f.Fuzz(func(t *testing.T, in []byte) {
		id, flags, network, addr, err := ParseJoin(in)
		if err != nil {
			return
		}
		out, err := AppendJoin(nil, id, flags, network, addr)
		if err != nil {
			return
		}
		id2, f2, n2, a2, err := ParseJoin(out)
		if err != nil || id2 != id || f2 != flags || n2 != network || a2 != addr {
			t.Fatalf("round trip: %v %v/%v %v/%v %q/%q", err, f2, flags, n2, network, a2, addr)
		}
	})
}

func FuzzParseAck(f *testing.F) {
	f.Add(AckBody(1 << 40))
	f.Add([]byte{1, 2, 3})
	f.Fuzz(func(t *testing.T, in []byte) {
		if n, ok := ParseAck(in); ok && string(AckBody(n)) != string(in[:len(AckBody(n))]) {
			t.Fatalf("ack %d does not read back", n)
		}
	})
}
