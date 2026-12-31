package socks5

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/daeuniverse/outbound/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParseSocksUdpPayloadResolvesDomainReplyViaDatathResolver covers a
// SOCKS5 server that answers with a domain-typed source: the reply must be
// resolved through the datapath resolver (bounded, cached per connection),
// never through the process resolver that this process itself serves.
func TestParseSocksUdpPayloadResolvesDomainReplyViaDatapathResolver(t *testing.T) {
	var calls atomic.Int32
	protocol.SetDatapathResolver(func(_ context.Context, host string) (netip.Addr, error) {
		calls.Add(1)
		return netip.MustParseAddr("203.0.113.5"), nil
	})
	t.Cleanup(func() { protocol.SetDatapathResolver(nil) })

	host := "reply.example.com"
	dgram := append([]byte{0, 0, 0, 0x03, byte(len(host))}, host...)
	dgram = append(dgram, 0x01, 0xbb)
	dgram = append(dgram, "payload"...)

	var cache sync.Map
	payload, from, err := parseSocksUdpPayload(dgram, &cache)
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddrPort("203.0.113.5:443"), from)
	assert.Equal(t, "payload", string(payload))

	_, _, err = parseSocksUdpPayload(dgram, &cache)
	require.NoError(t, err)
	assert.Equal(t, int32(1), calls.Load(), "the second reply must be served from the per-connection cache")
}
