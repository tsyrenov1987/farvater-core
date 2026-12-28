package kilvater

import (
	"bytes"
	"context"
	"io"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// KO: the stream a flow was resumed from has sent its CLOSE into a dead path.
// Its wait for the client's end must not end the flow the new stream carries.
func TestKOStaleCutSparesResumedFlow(t *testing.T) {
	old := closeEndWait.Load()
	closeEndWait.Store(int64(600 * time.Millisecond))
	defer closeEndWait.Store(old)

	addr, conn := resumeTarget(t)
	srv := &Server{AllowPrivate: true, ResumeGrace: time.Minute}
	a := openStream(func(up io.Reader, down io.Writer) {
		srv.tcpSession(context.Background(), addr, sessKey{"k", testSID}, up, down, nil)
	})
	tc := conn()
	want := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB: within the window
	go func() { tc.Write(want); tc.Close() }()
	// Stream a takes everything and the CLOSE (into the socket's buffer of a dead path).
	for {
		typ, _ := a.next(t)
		if typ == FrameClose {
			break
		}
	}
	// The client had 1000 bytes; it is back on b and reads slowly.
	bUpR, bUpW := io.Pipe()
	bDownR, bDownW := io.Pipe()
	done := make(chan struct{})
	go func() {
		srv.resume(context.Background(), AppendResume(nil, testSID, 1000)[1:], "k", bUpR, bDownW, nil)
		bDownW.Close()
		close(done)
	}()
	defer bUpW.Close()
	got := append([]byte(nil), want[:1000]...)
	type res struct {
		closed bool
		err    error
	}
	ch := make(chan res, 1)
	go func() {
		for {
			typ, body, err := ReadFrame(bDownR, nil)
			if err != nil {
				ch <- res{false, err}
				return
			}
			switch typ {
			case FrameData:
				got = append(got, body...)
				time.Sleep(time.Duration(len(body)) * 2 * time.Second / (1 << 20)) // 512 KB/s
			case FrameClose:
				ch <- res{true, nil}
				return
			}
		}
	}()
	select {
	case r := <-ch:
		if !r.closed || !bytes.Equal(got, want) {
			t.Fatalf("resumed flow: got %d of %d bytes, close=%v err=%v", len(got), len(want), r.closed, r.err)
		}
	case <-time.After(6 * time.Second):
		t.Fatalf("resumed flow stalls with no CLOSE: the client has some of %d bytes and waits", len(want))
	}
}

// KO: a target that answers and resets while the client still uploads: the
// client has to be told of the end, and of the answer.
func TestKOTargetResetDuringUpload(t *testing.T) {
	hang, short := 0, 0
	const runs = 20
	for i := 0; i < runs; i++ {
		addr, conn := resumeTarget(t)
		srv := &Server{AllowPrivate: true, ResumeGrace: time.Minute}
		a := openStream(func(up io.Reader, down io.Writer) {
			srv.tcpSession(context.Background(), addr, sessKey{"k", testSID}, up, down, nil)
		})
		tc := conn().(*net.TCPConn)
		tc.SetReadBuffer(4096)
		ans := bytes.Repeat([]byte("A"), 20000)
		go func() {
			io.ReadFull(tc, make([]byte, 100))
			tc.Write(ans)
			tc.SetLinger(0)
			time.Sleep(20 * time.Millisecond)
			tc.Close()
		}()
		go func() { // 900 KB of upload: less than the client's window, then it waits for the answer
			for n := 0; n < 900<<10; n += 16 << 10 {
				if WriteFrame(a.upW, FrameData, make([]byte, 16<<10)) != nil {
					return
				}
			}
		}()
		got, end := 0, ""
		to := time.After(1500 * time.Millisecond)
	read:
		for {
			select {
			case f, ok := <-a.frames:
				if !ok {
					end = "stream ended"
					break read
				}
				if f.typ == FrameData {
					got += len(f.body)
				}
				if f.typ == FrameClose {
					end = "CLOSE"
					break read
				}
			case <-to:
				end = "HANG"
				break read
			}
		}
		if end == "HANG" {
			hang++
		}
		if got < len(ans) {
			short++
		}
		a.upW.Close()
		a.downR.Close()
	}
	t.Logf("of %d: %d hang with no CLOSE, %d lost part of the answer", runs, hang, short)
	if hang > 0 {
		t.Fail()
	}
}

// KO: the target has answered in full and closed; the client, reading the
// answer slowly, still sends. The write that meets the closed target must not
// take the rest of the answer with it.
func TestKOLateUploadSparesAnswer(t *testing.T) {
	for _, resumable := range []bool{true, false} {
		addr, conn := resumeTarget(t)
		srv := &Server{AllowPrivate: true, ResumeGrace: time.Minute}
		upR, upW := io.Pipe()
		downR, downW := io.Pipe()
		go func() {
			if resumable {
				srv.tcpSession(context.Background(), addr, sessKey{"k", testSID}, upR, downW, nil)
			} else {
				srv.tcp(context.Background(), addr, upR, downW, nil)
			}
			downW.Close()
		}()
		ans := bytes.Repeat([]byte("A"), 1<<20)
		got := 0
		ch := make(chan string, 1)
		go func() {
			for {
				typ, body, err := ReadFrame(downR, nil)
				if err != nil {
					ch <- "stream ended: " + err.Error()
					return
				}
				if typ == FrameData {
					got += len(body)
					time.Sleep(time.Duration(len(body)) * 2 * time.Second / (1 << 20))
				}
				if typ == FrameClose {
					ch <- "CLOSE" + string('0'+body[0])
					return
				}
			}
		}()
		tc := conn()
		go func() { tc.Write(ans); tc.Close() }()
		go func() {
			for i := 0; i < 20; i++ {
				time.Sleep(50 * time.Millisecond)
				if WriteFrame(upW, FrameData, []byte("more of the request")) != nil {
					return
				}
			}
		}()
		end := "HANG"
		select {
		case end = <-ch:
		case <-time.After(5 * time.Second):
		}
		upW.Close()
		downR.Close()
		t.Logf("resumable=%v: %d of %d bytes, %s", resumable, got, len(ans), end)
		// Without the session's window the server reads no faster than the
		// client, and the reset takes what the target had not sent yet.
		if resumable && (got != len(ans) || !wholeEnd(end)) {
			t.Fail()
		}
	}
}

// wholeEnd: how a whole answer ends. Only Linux tells it from a cut one once a
// write has failed (afterFin).
func wholeEnd(end string) bool {
	return end == "CLOSE0" || runtime.GOOS != "linux" && end == "CLOSE4"
}

// failTarget is a target whose writes fail with err; the first says so on met.
type failTarget struct {
	net.Conn
	err error
	met chan struct{}
}

func (c failTarget) Write([]byte) (int, error) {
	select {
	case c.met <- struct{}{}:
	default:
	}
	return 0, c.err
}

// runFail puts a client that takes got's worth of answer, then stops for pause,
// on a flow whose target answers ans and closes while its writes fail with err.
func runFail(t *testing.T, resumable bool, err error, ans []byte, pause time.Duration) (got int, end string) {
	t.Helper()
	addr, conn := resumeTarget(t)
	srv := &Server{AllowPrivate: true, ResumeGrace: time.Minute}
	met := make(chan struct{}, 1)
	srv.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, derr := net.Dial(network, addr)
		return failTarget{c, err, met}, derr
	}
	upR, upW := io.Pipe()
	downR, downW := io.Pipe()
	defer upW.Close()
	defer downR.Close()
	go func() {
		if resumable {
			srv.tcpSession(context.Background(), addr, sessKey{"k", testSID}, upR, downW, nil)
		} else {
			srv.tcp(context.Background(), addr, upR, downW, nil)
		}
		downW.Close()
	}()
	ch := make(chan string, 1)
	go func() {
		slept := false
		for {
			typ, body, err := ReadFrame(downR, nil)
			if err != nil {
				ch <- "stream ended: " + err.Error()
				return
			}
			if typ == FrameClose {
				ch <- "CLOSE" + string('0'+body[0])
				return
			}
			if typ != FrameData {
				continue
			}
			got += len(body)
			if resumable && got%(256<<10) < len(body) {
				go WriteFrame(upW, FrameFlowAck, AckBody(uint64(got)))
			}
			if !slept {
				slept = true
				time.Sleep(pause)
			}
		}
	}()
	tc := conn() // the server writes to the client before it dials: the reader is there first
	go func() {  // the target ends once the write has failed: the other way round there is no failure to tell of
		tc.Write(ans)
		<-met
		time.Sleep(50 * time.Millisecond)
		tc.(*net.TCPConn).CloseWrite()
	}()
	go WriteFrame(upW, FrameData, []byte("late"))
	select {
	case end = <-ch:
	case <-time.After(10 * time.Second):
		end = "HANG"
	}
	return got, end
}

// KO: a client that takes the answer slower than drainWait still gets all of
// it, more than its window too: the wait is for one read, not for the answer.
func TestKOSlowClientKeepsAnswerAfterBreak(t *testing.T) {
	old := drainWait.Load()
	drainWait.Store(int64(300 * time.Millisecond))
	defer drainWait.Store(old)
	ans := bytes.Repeat([]byte("A"), 5<<19)
	for _, resumable := range []bool{true, false} {
		got, end := runFail(t, resumable, syscall.EPIPE, ans, 700*time.Millisecond)
		t.Logf("resumable=%v: %d of %d bytes, %s", resumable, got, len(ans), end)
		if got != len(ans) || !wholeEnd(end) {
			t.Fail()
		}
	}
}

// KO: a write that met a reset took it: the read beside it sees a plain end,
// and the client must still be told the answer was cut.
func TestKOResetTakenByWriteIsTold(t *testing.T) {
	for _, resumable := range []bool{true, false} {
		if got, end := runFail(t, resumable, syscall.ECONNRESET, []byte("half an answer"), 0); got != 14 || end != "CLOSE4" {
			t.Errorf("resumable=%v: %d bytes, %s; want 14, CLOSE4", resumable, got, end)
		}
	}
}
