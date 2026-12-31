package http

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func newPlainForwardConn(dialer *recordingDialer) *Conn {
	return NewConn(context.Background(), dialer, &HttpProxy{Addr: "proxy.example:8080"}, "example.com:80", "tcp")
}

// TestConnForwardsSplitPostBody covers a POST whose head and body arrive in
// separate writes. The forward-proxy request must carry the absolute-form
// line and the whole body; failing the exchange with unexpected EOF here
// dropped every split POST.
func TestConnForwardsSplitPostBody(t *testing.T) {
	dialer := &recordingDialer{conn: &recordingConn{}}
	conn := newPlainForwardConn(dialer)

	head := "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\nContent-Type: text/plain\r\n\r\n"
	if n, err := conn.Write([]byte(head)); err != nil || n != len(head) {
		t.Fatalf("head write = (%d, %v), want (%d, nil)", n, err, len(head))
	}
	if dialer.calls != 0 {
		t.Fatalf("dialed the proxy before the body arrived")
	}

	body := "hello world"
	if n, err := conn.Write([]byte(body)); err != nil || n != len(body) {
		t.Fatalf("body write = (%d, %v), want (%d, nil)", n, err, len(body))
	}
	if dialer.calls != 1 {
		t.Fatalf("dialer calls = %d, want 1", dialer.calls)
	}

	got := dialer.conn.(*recordingConn).writes.String()
	if !strings.HasPrefix(got, "POST http://example.com/upload HTTP/1.1\r\n") {
		t.Fatalf("proxy request missing absolute-form request line: %q", got)
	}
	if !strings.Contains(got, "Content-Length: 11\r\n") || !strings.HasSuffix(got, body) {
		t.Fatalf("proxy request lost the body: %q", got)
	}
}

// TestConnForwardsSplitChunkedPostBody re-encodes a complete chunked body
// that arrived without its terminal chunk in the first write.
func TestConnForwardsSplitChunkedPostBody(t *testing.T) {
	dialer := &recordingDialer{conn: &recordingConn{}}
	conn := newPlainForwardConn(dialer)

	head := "POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"
	if n, err := conn.Write([]byte(head)); err != nil || n != len(head) {
		t.Fatalf("head write = (%d, %v)", n, err)
	}
	if dialer.calls != 0 {
		t.Fatalf("dialed the proxy before the chunked body was complete")
	}
	if n, err := conn.Write([]byte("0\r\n\r\n")); err != nil || n != 5 {
		t.Fatalf("terminal chunk write = (%d, %v)", n, err)
	}

	got := dialer.conn.(*recordingConn).writes.String()
	if !strings.Contains(got, "Transfer-Encoding: chunked\r\n") {
		t.Fatalf("proxy request lost the chunked framing: %q", got)
	}
	if !strings.Contains(got, "5\r\nhello\r\n0\r\n\r\n") {
		t.Fatalf("proxy request lost the chunked body: %q", got)
	}
}

// TestConnTunnelsPostBodyAboveSniffBudget covers a body too large to hold:
// the conn must fall back to a CONNECT tunnel that carries the buffered
// origin-form request verbatim instead of failing the exchange.
func TestConnTunnelsPostBodyAboveSniffBudget(t *testing.T) {
	dialer := &recordingDialer{conn: &recordingConnWithRead{read: bytes.NewBufferString("HTTP/1.1 200 Connection Established\r\n\r\n")}}
	conn := newPlainForwardConn(dialer)

	head := "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 200000\r\n\r\n"
	if n, err := conn.Write([]byte(head)); err != nil || n != len(head) {
		t.Fatalf("head write = (%d, %v)", n, err)
	}
	big := bytes.Repeat([]byte("x"), maxPendingFirstWriteSize)
	if n, err := conn.Write(big); err != nil || n != len(big) {
		t.Fatalf("body write = (%d, %v), want (%d, nil)", n, err, len(big))
	}
	if dialer.calls != 1 {
		t.Fatalf("dialer calls = %d, want 1", dialer.calls)
	}

	got := dialer.conn.(*recordingConnWithRead).writes.String()
	if !strings.HasPrefix(got, "CONNECT example.com:80 HTTP/1.1\r\n") {
		t.Fatalf("oversized body did not fall back to a CONNECT tunnel: %q", firstLine(got))
	}
	if !strings.Contains(got, head) || !strings.HasSuffix(got, string(big)) {
		t.Fatalf("tunnel lost the buffered request bytes")
	}
}

// TestConnTunnelsExpect100ContinueWithPendingBody: a client that waits for
// 100 Continue never sends the body before the interim response, so the
// request must be tunneled for the origin to answer.
func TestConnTunnelsExpect100ContinueWithPendingBody(t *testing.T) {
	dialer := &recordingDialer{conn: &recordingConnWithRead{read: bytes.NewBufferString("HTTP/1.1 200 Connection Established\r\n\r\n")}}
	conn := newPlainForwardConn(dialer)

	head := "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\nExpect: 100-continue\r\n\r\n"
	if n, err := conn.Write([]byte(head)); err != nil || n != len(head) {
		t.Fatalf("head write = (%d, %v)", n, err)
	}
	got := dialer.conn.(*recordingConnWithRead).writes.String()
	if !strings.HasPrefix(got, "CONNECT example.com:80 HTTP/1.1\r\n") {
		t.Fatalf("Expect: 100-continue request was not tunneled: %q", firstLine(got))
	}
	if !strings.HasSuffix(got, head) {
		t.Fatalf("tunnel lost the buffered request head")
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i+1]
	}
	return s
}
