package trojanc

import (
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol"
)

// rbHintConn exposes a fixed buffered hint from the layer below the trojan
// conn; only whether that hint is forwarded matters here.
type rbHintConn struct {
	netproxy.Conn
	hint int
}

func (c *rbHintConn) ReadBuffered() int { return c.hint }

func TestConnReadBufferedWaitsForHeader(t *testing.T) {
	server := &Conn{Conn: &rbHintConn{hint: 4096}, metadata: Metadata{}}
	if got := server.ReadBuffered(); got != 0 {
		t.Fatalf("server ReadBuffered() before the request header = %d, want 0", got)
	}
	if got := netproxy.ReadBuffered(server); got != 0 {
		t.Fatalf("netproxy.ReadBuffered(server) before the request header = %d, want 0", got)
	}
	server.readHeaderDone.Store(true)
	if got := server.ReadBuffered(); got != 4096 {
		t.Fatalf("server ReadBuffered() after the request header = %d, want 4096", got)
	}

	client := &Conn{
		Conn: &rbHintConn{hint: 2048},
		metadata: Metadata{
			Metadata: protocol.Metadata{IsClient: true},
			Network:  "tcp",
		},
	}
	if got := client.ReadBuffered(); got != 0 {
		t.Fatalf("TCP client ReadBuffered() before the request header write = %d, want 0", got)
	}
	client.onceWrite.Store(true)
	if got := client.ReadBuffered(); got != 2048 {
		t.Fatalf("TCP client ReadBuffered() after the request header write = %d, want 2048", got)
	}
	if got := netproxy.ReadBuffered(client); got != 2048 {
		t.Fatalf("netproxy.ReadBuffered(client) after the request header write = %d, want 2048", got)
	}
}
