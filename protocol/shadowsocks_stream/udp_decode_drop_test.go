package shadowsocks_stream

import (
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestUdpConnUndecodableReplyIsDroppedNotFailed pins the typed contract for
// a reply whose address part is invalid: the datagram was already consumed,
// so the error must be a per-datagram drop (dae keeps the session) rather
// than an untyped error that retires the whole UDP endpoint.
func TestUdpConnUndecodableReplyIsDroppedNotFailed(t *testing.T) {
	cipher := newTestStreamCipher(t)
	ivLen := cipher.InfoIVLen()

	// Encrypt a plaintext whose ATYP (7) is not a SOCKS address type.
	plain := append([]byte{7, 0x01, 0xbb}, []byte("payload")...)
	wire := make([]byte, ivLen+len(plain))
	dec, err := cipher.NewDecryptor(wire[:ivLen])
	require.NoError(t, err)
	dec.XORKeyStream(wire[ivLen:], plain)

	from, _ := netip.ParseAddrPort("192.0.2.10:443")
	conn := NewUdpConn(&datagramQueueConn{queue: []queuedDatagram{{data: wire, from: from}}}, cipher, nil, "192.0.2.10:443")
	_, _, err = conn.ReadFrom(make([]byte, 1500))
	require.Error(t, err)
	var dropped *netproxy.ErrDatagramDropped
	assert.ErrorAs(t, err, &dropped, "an undecodable reply must be typed as a datagram drop")
}
