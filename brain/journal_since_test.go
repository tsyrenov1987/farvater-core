package brain

import "testing"

func TestJournalSince(t *testing.T) {
	j := NewJournal(4)
	for i := int64(1); i <= 6; i++ {
		j.Add(i*100, "act", "why", "p")
	}
	if got := j.Since(0); len(got) != 4 || got[0].AtMs != 300 {
		t.Fatalf("Since(0) = %+v, want the 4 kept entries from 300", got)
	}
	if got := j.Since(500); len(got) != 2 || got[0].AtMs != 500 || got[1].AtMs != 600 {
		t.Fatalf("Since(500) = %+v, want 500 and 600", got)
	}
	if got := j.Since(601); len(got) != 0 {
		t.Fatalf("Since(601) = %+v, want none", got)
	}
	got := j.Since(600)
	got[0].Act = "changed"
	if j.Entries()[3].Act != "act" {
		t.Fatal("Since handed out the journal's own memory")
	}
}
