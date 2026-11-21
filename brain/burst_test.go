package brain

import "testing"

// P-04 (аудит 21.11): обрывы пачкой — у трёх и более разных путей за 5 с —
// одна общая причина, а не блок на каждом пути. Такие пути отставляются на
// 10 с, а не на 90 с; второй обрыв того же пути в течение 2 мин — полная
// отставка, чтобы блок, рвущий всё снова и снова, держал пути в стороне.

func TestBurstShortensResetCooldown(t *testing.T) {
	b := NewBreaker(DefaultBreakerConfig())
	b.Note(reset("a", 1000), 1000)
	b.Note(reset("b", 2000), 2000)
	if !b.Tripped("a", 20_000) {
		t.Fatal("two resets are not a burst: a keeps the full cooldown")
	}
	b.Note(reset("c", 3000), 3000)
	got := b.TakeBurst()
	if len(got) != 3 {
		t.Fatalf("burst rails = %v, want a, b, c", got)
	}
	for _, p := range []string{"a", "b", "c"} {
		if b.Tripped(p, 14_000) {
			t.Errorf("%s: a burst rail must lead again 10 s after its trip", p)
		}
	}
	if !b.Tripped("c", 12_000) {
		t.Error("c tripped at 3 s must stay avoided until 13 s")
	}
	if !b.Storm(3000) {
		t.Error("a burst still raises a storm: more rails get measured")
	}
	if len(b.TakeBurst()) != 0 {
		t.Error("TakeBurst hands the rails out once")
	}
}

func TestBurstSpreadOutIsNotBurst(t *testing.T) {
	b := NewBreaker(DefaultBreakerConfig())
	b.Note(reset("a", 1000), 1000)
	b.Note(reset("b", 7000), 7000)
	b.Note(reset("c", 13_000), 13_000)
	for _, p := range []string{"a", "b", "c"} {
		if !b.Tripped(p, 60_000) {
			t.Errorf("%s: resets 6 s apart are not one cause: full cooldown", p)
		}
	}
}

func TestBurstSecondResetKeepsFullCooldown(t *testing.T) {
	b := NewBreaker(DefaultBreakerConfig())
	for i, p := range []string{"a", "b", "c"} {
		b.Note(reset(p, int64(1000+i*500)), int64(1000+i*500))
	}
	// The same three rails reset together again 20 s later.
	for i, p := range []string{"a", "b", "c"} {
		at := int64(21_000 + i*500)
		if tripped, _ := b.Note(reset(p, at), at); !tripped {
			t.Fatalf("%s must trip again after its short cooldown", p)
		}
	}
	for _, p := range []string{"a", "b", "c"} {
		if !b.Tripped(p, 21_000+80_000) {
			t.Errorf("%s: a second burst within 2 min keeps the full cooldown", p)
		}
	}
	// After 2 min a burst is a burst again.
	for i, p := range []string{"a", "b", "c"} {
		at := int64(200_000 + i*500)
		b.Note(reset(p, at), at)
	}
	for _, p := range []string{"a", "b", "c"} {
		if b.Tripped(p, 212_000) {
			t.Errorf("%s: a burst 3 min later is shortened again", p)
		}
	}
}

func TestBurstNeedsResets(t *testing.T) {
	b := NewBreaker(DefaultBreakerConfig())
	b.Note(reset("a", 1000), 1000)
	b.Note(reset("b", 1500), 1500)
	for i := 0; i < 2; i++ { // two blackholes trip c
		at := int64(2000 + i*100)
		b.Note(blackhole("c", at), at)
	}
	if len(b.TakeBurst()) != 0 || !b.Tripped("a", 50_000) {
		t.Fatal("a blackhole on the third rail is not a reset burst")
	}
}

func TestBurstOffWhenDisabled(t *testing.T) {
	cfg := DefaultBreakerConfig()
	cfg.BurstRails = 0
	b := NewBreaker(cfg)
	for i, p := range []string{"a", "b", "c", "d"} {
		b.Note(reset(p, int64(1000+i*100)), int64(1000+i*100))
	}
	if !b.Tripped("a", 50_000) {
		t.Fatal("BurstRails 0 turns the burst off: full cooldown")
	}
}

// The leader torn down by a burst leads again once the burst cooldown ends:
// it is neither tripped nor held off as dethroned for what it did.
func TestBurstLeaderNotHeld(t *testing.T) {
	paths := []PathInfo{{ID: "A", SNI: "a", IP: "1", Rail: "reality"}, {ID: "B", SNI: "b", IP: "2", Rail: "xhttp"},
		{ID: "C", SNI: "c", IP: "3", Rail: "ws"}, {ID: "D", SNI: "d", IP: "4", Rail: "grpc"}}
	b := New(DefaultConfig(), "t", paths, 1)
	now := int64(0)
	for i := 0; i < 8; i++ {
		b.Pick(now, "h", DstTLS443)
		b.Observe(deliv("A", now))
		now += 1000
	}
	if b.Leader() != "A" {
		t.Fatalf("A should lead, got %q", b.Leader())
	}
	b.Observe(reset("A", now))
	if !b.held("A", now) {
		t.Fatal("a lone reset on the leader holds it off (unchanged)")
	}
	b.Observe(reset("B", now+300))
	b.Observe(reset("C", now+600))
	if b.held("A", now+600) {
		t.Fatal("the leader torn down by a burst must not be held off as dethroned")
	}
	if b.J.Count("trip_burst") != 3 {
		t.Fatalf("trip_burst entries = %d, want 3", b.J.Count("trip_burst"))
	}
	if b.Breaker.Tripped("A", now+10_500) {
		t.Fatal("A must be free 10 s after its trip")
	}
}
