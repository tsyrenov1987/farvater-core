package service

import (
	"fmt"
	"testing"
)

// service.log gets the switchboard's failed direct dials and nothing else of
// it: a receipt for every flow would bury the log.
func TestDirectFailuresOnly(t *testing.T) {
	var got []string
	log := directFailures(func(f string, a ...any) { got = append(got, fmt.Sprintf(f, a...)) })
	log("direct %s: %v; over the paths for %s", "o.dns-shop.ru:443", "i/o timeout", "30s")
	log("ru direct %s: %v; over the paths for %s", "a.ru:443", "refused", "30s")
	log("udp ru direct %s: %v", "a.ru:443", "refused")
	log("direct only %s: %v; refused", "www.gosuslugi.ru:443", "i/o timeout")
	log("receipt %s %s wire=%dms", "p", "ok", 1)
	log("udp ru direct dst=%s up=%d", "a.ru", 1)
	log("network %s → %s (leader %s)", "a", "b", "c")
	if len(got) != 4 || got[0] != "direct o.dns-shop.ru:443: i/o timeout; over the paths for 30s" {
		t.Fatalf("got %q", got)
	}
}
