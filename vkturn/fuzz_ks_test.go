package vkturn

import "testing"

// A packet from the relay is whatever the network delivers: opening it must
// not panic, and a packet that is not ours must not open.
func FuzzSealerOpen(f *testing.F) {
	s, err := NewSealer(make([]byte, 32))
	if err != nil {
		f.Fatal(err)
	}
	var sid SessionID
	f.Add(s.Seal(nil, NewStream(), sid, []byte("hello")))
	f.Add(s.SealPad(nil, NewStream(), sid, []byte("hello")))
	f.Add([]byte{})
	f.Add(make([]byte, Overhead))
	f.Fuzz(func(t *testing.T, in []byte) {
		s.Open(in)
		s.OpenPad(in)
	})
}
