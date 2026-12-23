package vmess

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
)

// A datagram that cannot be encoded in the 16-bit chunk length field must be
// reported with the typed datagram-dropped error on the batched path too, so
// the UDP endpoint drops only that datagram instead of retiring the session.
func TestWriteBatchOversizedDatagramUsesTypedDrop(t *testing.T) {
	c := newWriteBatchTestConn(&wbRecConn{}, false)
	n, err := c.WriteBatch([]netproxy.BatchItem{{
		Data: bytes.Repeat([]byte{0xAA}, 70_000),
		Addr: "203.0.113.10:443",
	}})
	if err == nil {
		t.Fatal("WriteBatch accepted an oversized datagram")
	}
	if n != 0 {
		t.Fatalf("WriteBatch accepted %d datagrams, want 0", n)
	}
	var dropped *netproxy.ErrDatagramDropped
	if !errors.As(err, &dropped) {
		t.Fatalf("error is not the typed datagram-dropped contract: %v", err)
	}
	if !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("datagram-dropped error does not unwrap to io.ErrShortBuffer: %v", err)
	}
}
