package netproxy

// ReadBufferer is an optional capability for wrapped conns: it reports how
// many plaintext bytes are already buffered in userspace such that the next
// Read returns at least one byte without waiting for the network.
//
// Copy loops above the transport stack use it to decide whether another
// read completes immediately (write batching) without arming deadlines or
// issuing speculative reads, either of which can permanently poison
// record-framed streams such as TLS.
//
// The count is layer-local: an implementation reports only bytes its own
// next Read can return from its own buffers (decrypted payload or control
// bytes), never bytes merely visible through a lower conn. A framing layer
// (AEAD chunks, length-prefixed records, protocol frames) must not add a
// lower BufferedReaderConn's count: those bytes can be a partial next frame
// and the next Read would still block waiting for the rest. Only transparent
// layers whose next Read forwards directly to the lower conn, with no
// handshake or framing state pending, may delegate with
// netproxy.ReadBuffered(c.Conn).
//
// Implementations must be observational and non-blocking: no reads may be
// issued and no stream state may be modified. State guarded by a read lock
// is probed with TryLock and reported as zero while a Read is in flight.
//
// The generic walker ReadBuffered stops at the first implementation hit and
// does not sum layers, so the result describes the outermost ReadBufferer.
// Callers that need a plaintext guarantee for a wrapped conn should look at
// that outer layer rather than walking down through framing implementations.
type ReadBufferer interface {
	ReadBuffered() int
}

const readBufferedMaxDepth = 8

// ReadBuffered reports how many plaintext bytes are immediately readable
// from userspace buffers on conn's outermost ReadBufferer (zero when
// unknown). Layers that implement ReadBufferer are not walked past, so a
// framing layer's own count is never mixed with the raw bytes buffered
// below it. It is observational only: no reads are issued and no stream
// state is modified.
func ReadBuffered(conn any) int {
	for depth := 0; depth < readBufferedMaxDepth; depth++ {
		switch c := conn.(type) {
		case nil:
			return 0
		case ReadBufferer:
			return c.ReadBuffered()
		case UnderlyingConnProvider:
			conn = c.UnderlyingConn()
		default:
			return 0
		}
	}
	return 0
}
