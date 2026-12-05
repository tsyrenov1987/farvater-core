package brain

import "testing"

// Owner, 05.12.2026 ("low speed in the whitelist zone"): the CDNvideo entry
// is one machine of about 10 Mbit/s for every phone on it. In the zone a
// leader there gives way to a Yandex CDN, VK CDN or bond path that answers.
func capBrain() *Brain {
	return New(DefaultConfig(), "cell:25002", []PathInfo{
		{ID: "de3-reality", Rail: "reality", IP: "1.1.1.1"},
		{ID: "de3-xhttp", Rail: "xhttp", IP: "1.1.1.2"},
		{ID: "ru8", Rail: "reality", IP: "203.0.113.140", White: true, Net: "cell", Door: "cdnv@zone"},
		{ID: "ams1-cdnv", Rail: "kilvater", IP: "203.0.113.140", White: true, Net: "cell", Door: "cdnv@zone"},
		{ID: "advin-ycdn", Rail: "kilvater", IP: "188.72.112.1", Door: DoorYandexCDN},
	}, 1)
}

func TestCapDoorKinds(t *testing.T) {
	for _, c := range []struct {
		p            PathInfo
		capped, wide bool
	}{
		{PathInfo{Rail: "reality", Door: "cdnv@zone"}, true, false},
		{PathInfo{Rail: "kilvater", Door: DoorCDNvideo}, true, false},
		{PathInfo{Rail: "kilbond", Door: "cdnv@zone"}, false, true},
		{PathInfo{Rail: "kilbond"}, false, true},
		{PathInfo{Rail: "kilvater", Door: DoorYandexCDN}, false, true},
		{PathInfo{Rail: "reality"}, false, false},
		{PathInfo{Rail: "vkturn", White: true}, false, false},
	} {
		if cappedDoor(c.p) != c.capped || wideWhite(c.p) != c.wide {
			t.Errorf("%+v: capped %v wide %v, want %v %v", c.p, cappedDoor(c.p), wideWhite(c.p), c.capped, c.wide)
		}
	}
}

// A phone that settled on the CDNvideo entry moves to the Yandex CDN path the
// moment that one answers, though the entry answers sooner and is not slow.
func TestCapDoorLeaderGivesWay(t *testing.T) {
	b := capBrain()
	now := int64(1_000_000)
	zoneEvidence(b, now)
	b.st["ru8"].AnsweredAt = now - 100
	b.Pick(now, "example.com:443", 0)
	if b.Leader() != "ru8" {
		t.Fatalf("leader %s, want ru8 (the only path that answered)", b.Leader())
	}
	later := now + 5000
	zoneEvidence(b, later)
	b.st["ru8"].AnsweredAt = later - 50
	b.st["advin-ycdn"].AnsweredAt = later - 2000
	b.Pick(later, "example.com:443", 0)
	if b.Leader() != "advin-ycdn" {
		t.Fatalf("leader %s, want the Yandex CDN path", b.Leader())
	}
	// It does not go back on a quicker answer alone.
	for i := int64(0); i < 10; i++ {
		at := later + 1000 + i*1000
		zoneEvidence(b, at)
		b.st["ru8"].AnsweredAt = at
		b.st["advin-ycdn"].AnsweredAt = at - 500
		b.Pick(at, "example.com:443", 0)
	}
	if b.Leader() != "advin-ycdn" {
		t.Fatalf("the Yandex CDN leader lost the lead to %s", b.Leader())
	}
}

// A start in the zone takes the wide path that answers over the capped one.
func TestCapDoorStartPrefersWide(t *testing.T) {
	b := capBrain()
	now := int64(1_000_000)
	zoneEvidence(b, now)
	b.st["ru8"].AnsweredAt = now - 50
	b.st["advin-ycdn"].AnsweredAt = now - 3000
	b.Pick(now, "example.com:443", 0)
	if b.Leader() != "advin-ycdn" {
		t.Fatalf("leader %s, want the Yandex CDN path", b.Leader())
	}
}

// A wide path that answered nothing lately, or one the breaker tripped, does
// not take the lead: the capped entry keeps it.
func TestCapDoorNeedsAnsweringWide(t *testing.T) {
	b := capBrain()
	now := int64(1_000_000)
	zoneEvidence(b, now)
	b.st["ru8"].AnsweredAt = now - 100
	b.Pick(now, "example.com:443", 0)
	later := now + 5000
	zoneEvidence(b, later)
	b.st["ru8"].AnsweredAt = later - 50
	b.st["advin-ycdn"].AnsweredAt = later - GateWindowMs - 1000
	b.Pick(later, "example.com:443", 0)
	if b.Leader() != "ru8" {
		t.Fatalf("leader %s on a stale answer", b.Leader())
	}
	for i := 0; i < 8; i++ {
		b.Breaker.NoteSig("advin-ycdn", SigReset, later)
	}
	b.st["advin-ycdn"].AnsweredAt = later
	b.Pick(later+100, "example.com:443", 0)
	if b.Leader() != "ru8" {
		t.Fatalf("a tripped wide path took the lead: %s", b.Leader())
	}
}

// Off the zone nothing changes: the open internet proved itself, the rule
// stays out of the way.
func TestCapDoorOnlyInZone(t *testing.T) {
	b := capBrain()
	now := int64(1_000_000)
	b.st["ru8"].AnsweredAt = now - 100
	b.leader, b.leaderSince = "ru8", now-1000
	openEvidence(b, now-2000)
	b.st["advin-ycdn"].AnsweredAt = now - 200
	if c, _ := b.uncapped(b.available(now), now); c != "" {
		t.Fatalf("uncapped %s outside the zone", c)
	}
}
