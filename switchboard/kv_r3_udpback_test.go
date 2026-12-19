package switchboard

import (
	"context"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/tsyrenov1987/farvater-core/wire"
)

// KV-R3: an association that ends early and unanswered sends its path to the
// back for UDP, as a path that refuses it. Not when the bond says its legs
// went away under a stream it had handed out on trust: the next association
// fails on opening, and the next path is tried there.
func TestUDPBackNotForBondLegsGone(t *testing.T) {
	s := &Switchboard{udpBack: map[string]int64{}}
	a := &udpAssoc{s: s, path: "bond", start: time.Now()}
	a.pathEnded(context.Background(), fmt.Errorf("%w: 403", wire.ErrBondLegsGone))
	if s.udpBack["bond"] != 0 {
		t.Fatal("the bond went to the back for its legs' refusal")
	}
	a.pathEnded(context.Background(), io.EOF)
	if s.udpBack["bond"] == 0 {
		t.Fatal("a path that ended the association early and unanswered did not go to the back")
	}
}
