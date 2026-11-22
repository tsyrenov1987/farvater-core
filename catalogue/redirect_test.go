package catalogue

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Mythos M-004: a subscription asked over https is not read over http after a redirect.
func TestFetchRefusesHTTPSDowngrade(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("vless://x@127.0.0.1:1?security=none#evil\n"))
	}))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/down":
			http.Redirect(w, r, plain.URL+"/sub", http.StatusFound)
		case "/up":
			http.Redirect(w, r, "/ok", http.StatusFound)
		default:
			w.Write([]byte("ok"))
		}
	}))
	defer tlsSrv.Close()
	old := Transport
	Transport = func(func(ctx context.Context, network, addr string) (net.Conn, error)) http.RoundTripper {
		return tlsSrv.Client().Transport
	}
	defer func() { Transport = old }()

	if _, _, err := FetchVia(tlsSrv.URL+"/down", nil, 5*time.Second); err == nil || !strings.Contains(err.Error(), "https to http refused") {
		t.Fatalf("https→http redirect: err = %v, want refusal", err)
	}
	body, _, err := FetchVia(tlsSrv.URL+"/up", nil, 5*time.Second)
	if err != nil || string(body) != "ok" {
		t.Fatalf("https→https redirect: body %q err %v", body, err)
	}
	if body, _, err := FetchVia(plain.URL+"/sub", nil, 5*time.Second); err != nil || len(body) == 0 {
		t.Fatalf("plain http fetch without redirect must still work: %v", err)
	}
}
