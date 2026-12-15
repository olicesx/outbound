package client

import (
	"testing"

	"github.com/daeuniverse/outbound/protocol/hysteria2/internal/utils"
	"github.com/olicesx/quic-go"
)

// rbStream exposes a fixed buffered hint from the QUIC receive path; only
// whether the hysteria conn forwards it matters here.
type rbStream struct {
	quic.Stream
	hint int
}

func (s *rbStream) ReadBuffered() int { return s.hint }

func TestTcpConnReadBufferedWaitsForFastOpenResponse(t *testing.T) {
	fastOpen := &tcpConn{Orig: &utils.QStream{Stream: &rbStream{hint: 9}}}
	if got := fastOpen.ReadBuffered(); got != 0 {
		t.Fatalf("fast-open ReadBuffered() before the response = %d, want 0", got)
	}
	fastOpen.handshakeDone.Store(true)
	if got := fastOpen.ReadBuffered(); got != 9 {
		t.Fatalf("fast-open ReadBuffered() after the response = %d, want 9", got)
	}

	established := &tcpConn{
		Orig:        &utils.QStream{Stream: &rbStream{hint: 11}},
		Established: true,
	}
	if got := established.ReadBuffered(); got != 11 {
		t.Fatalf("established ReadBuffered() = %d, want 11", got)
	}
}
