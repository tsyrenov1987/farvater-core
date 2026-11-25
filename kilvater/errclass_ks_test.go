package kilvater

import (
	"errors"
	"testing"
)

// An HTTP status on a leg is reported by its code, not as "other".
func TestErrClassHTTPAnswer(t *testing.T) {
	for in, want := range map[string]string{
		"h2mux: upload answered 502 Bad Gateway":                        "http502",
		"h2mux: upload answered 403 Forbidden":                          "http403",
		"h2mux: upload answered 504 Gateway Timeout":                    "http504",
		"wire: the node did not accept the key: answered 404 Not Found": "http404",
		"turn: answered late":                                           "other",
		"allocate: 486 quota reached":                                   "quota",
	} {
		if got := ErrClass(errors.New(in)); got != want {
			t.Errorf("%q: got %s, want %s", in, got, want)
		}
	}
}
