package ws

import (
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
)

// TestConnIsNotTransparentTCP pins the contract dae relies on to keep a
// WebSocket hop out of unwrapRelayTransparentTCPConn: the conn must answer
// ReadBuffered (with zero buffered bytes), so a "framing-aware" check that
// strips every conn lacking a ReadBufferer cannot expose the raw socket and
// lose the ws framing.
func TestConnIsNotTransparentTCP(t *testing.T) {
	c, _, closePair := newWSPair(t)
	defer closePair()

	rb, ok := any(c).(netproxy.ReadBufferer)
	if !ok {
		t.Fatal("ws conn does not implement netproxy.ReadBufferer; a framing-unaware unwrap would strip it to raw TCP")
	}
	if got := rb.ReadBuffered(); got != 0 {
		t.Fatalf("ReadBuffered() = %d, want 0: ws keeps no user payload outside its frame reader", got)
	}
}
