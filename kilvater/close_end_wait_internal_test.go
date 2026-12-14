package kilvater

import (
	"context"
	"io"
	"testing"
	"time"
)

// A client that never ends its side after the CLOSE must not hold the stream
// (05.12.2026: such streams filled a key's limit of 512 on ams1).
func TestCloseEndWaitCutsSilentClient(t *testing.T) {
	old := closeEndWait.Swap(int64(200 * time.Millisecond))
	t.Cleanup(func() { closeEndWait.Store(old) })

	for _, resumable := range []bool{false, true} {
		addr, conn := resumeTarget(t)
		srv := &Server{AllowPrivate: true, ResumeGrace: time.Minute}
		st := openStream(func(up io.Reader, down io.Writer) {
			if resumable {
				srv.tcpSession(context.Background(), addr, sessKey{"k", testSID}, up, down, nil)
			} else {
				srv.tcp(context.Background(), addr, up, down, nil)
			}
		})
		conn().Close() // the target is done at once
		for {
			typ, _ := st.next(t)
			if typ == FrameClose {
				break
			}
		}
		select {
		case <-st.done:
		case <-time.After(2 * time.Second):
			t.Fatalf("resumable=%v: the handler still waits on a silent client after its CLOSE", resumable)
		}
		if resumable && srv.sess.get(sessKey{"k", testSID}) != nil {
			t.Fatal("the finished flow is still kept for a resume")
		}
	}
}

// While the target is alive, a quiet client keeps its stream.
func TestCloseEndWaitKeepsLiveFlow(t *testing.T) {
	old := closeEndWait.Swap(int64(100 * time.Millisecond))
	t.Cleanup(func() { closeEndWait.Store(old) })

	for _, resumable := range []bool{false, true} {
		addr, conn := resumeTarget(t)
		srv := &Server{AllowPrivate: true, ResumeGrace: time.Minute}
		st := openStream(func(up io.Reader, down io.Writer) {
			if resumable {
				srv.tcpSession(context.Background(), addr, sessKey{"k", testSID}, up, down, nil)
			} else {
				srv.tcp(context.Background(), addr, up, down, nil)
			}
		})
		tc := conn()
		select {
		case <-st.done:
			t.Fatalf("resumable=%v: a live flow was cut", resumable)
		case <-time.After(500 * time.Millisecond):
		}
		tc.Close()
		st.kill()
	}
}
