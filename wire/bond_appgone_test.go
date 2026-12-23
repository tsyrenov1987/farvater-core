package wire

import (
	"context"
	"errors"
	"testing"
	"time"
)

type goneApp struct{}

func (goneApp) Write([]byte) (int, error) { return 0, errors.New("write: broken pipe") }

// An app that closed its connection before the answer came is the app's doing:
// the bond, whose legs are up and answered, is not a dead path for it. A
// single stream ends such a flow as closed by the app.
func TestBondAppGoneIsNotADeadPath(t *testing.T) {
	w := bondOver(t, 2, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := w.Dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	up := make(chan []byte)
	out, err := sess.Run(ctx, Target{Host: "127.0.0.1", Port: echoTCP(t)}, []byte("hello"), up, goneApp{}, nopMeter{})
	if out != OutcomeClientFin || errors.Is(err, ErrWireDead) {
		t.Fatalf("outcome %v, err %v; want the app's close", out, err)
	}
}
