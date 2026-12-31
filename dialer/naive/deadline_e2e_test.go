package naive_test

import (
	"errors"
	"os"
	"testing"
	"time"
)

// TestE2ENaiveConnHonoursStreamDeadlines pins the net.Conn contract the fork
// requires: an armed read deadline must fail a blocked Read with
// os.ErrDeadlineExceeded (dae's half-close and nudge paths rely on it), and
// an already expired write deadline must fail Write. The stream is reset on
// expiry, which both deadline behaviors declare.
func TestE2ENaiveConnHonoursStreamDeadlines(t *testing.T) {
	echoAddr := loopbackEchoTarget(t)
	srv := startNaiveH2Server(t, naiveServerOptions{padding: true})
	d := newNaiveClientDialer(t, srv.ln.Addr().String(), "", "")

	ctx := deadlineCtx(t)
	c, err := d.DialContext(ctx, "tcp", echoAddr.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	// Nothing is pending from the echo target, so Read blocks until the
	// deadline resets the response stream.
	if err := c.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	started := time.Now()
	buf := make([]byte, 16)
	if _, rerr := c.Read(buf); !errors.Is(rerr, os.ErrDeadlineExceeded) {
		t.Fatalf("Read after the read deadline = %v, want os.ErrDeadlineExceeded", rerr)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("Read returned after %v; the deadline did not interrupt it promptly", elapsed)
	}
	// The reset is sticky for this stream: later reads fail at once.
	if _, rerr := c.Read(buf); !errors.Is(rerr, os.ErrDeadlineExceeded) {
		t.Fatalf("Read after the reset = %v, want os.ErrDeadlineExceeded", rerr)
	}

	c2, err := d.DialContext(deadlineCtx(t), "tcp", echoAddr.String())
	if err != nil {
		t.Fatalf("second dial: %v", err)
	}
	t.Cleanup(func() { _ = c2.Close() })
	if err := c2.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	if _, werr := c2.Write([]byte("hello")); !errors.Is(werr, os.ErrDeadlineExceeded) {
		t.Fatalf("Write after an expired write deadline = %v, want os.ErrDeadlineExceeded", werr)
	}
}
