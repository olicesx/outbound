package juicity

import (
	"testing"

	"github.com/daeuniverse/outbound/protocol/trojanc"
	"github.com/olicesx/quic-go"
)

// rbStream exposes a fixed buffered hint from the QUIC receive path; only
// whether the juicity conn forwards it matters here.
type rbStream struct {
	quic.Stream
	hint int
}

func (s *rbStream) ReadBuffered() int { return s.hint }

func TestConnReadBufferedWaitsForRequestHeader(t *testing.T) {
	server := &Conn{Stream: &rbStream{hint: 5}, Metadata: &trojanc.Metadata{}}
	if got := server.ReadBuffered(); got != 0 {
		t.Fatalf("server ReadBuffered() before the request header = %d, want 0", got)
	}
	server.readHeaderDone.Store(true)
	if got := server.ReadBuffered(); got != 5 {
		t.Fatalf("server ReadBuffered() after the request header = %d, want 5", got)
	}

	client := &Conn{Stream: &rbStream{hint: 7}, Metadata: &trojanc.Metadata{}}
	client.Metadata.IsClient = true
	if got := client.ReadBuffered(); got != 7 {
		t.Fatalf("client ReadBuffered() = %d, want 7", got)
	}
}
