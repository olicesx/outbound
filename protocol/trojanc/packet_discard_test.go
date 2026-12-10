package trojanc

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/protocol"
)

// errTrojanStream stands in for a read failure inside the payload.
var errTrojanStream = errors.New("scripted stream failure")

// scriptedStream serves wire and then fails every Read with err. Write
// appends to wire, so one value can encode a datagram for another.
type scriptedStream struct {
	wire bytes.Buffer
	err  error
}

func (s *scriptedStream) Read(p []byte) (int, error) {
	if s.wire.Len() == 0 {
		return 0, s.err
	}
	return s.wire.Read(p)
}
func (s *scriptedStream) Write(p []byte) (int, error)      { return s.wire.Write(p) }
func (s *scriptedStream) Close() error                     { return nil }
func (s *scriptedStream) LocalAddr() net.Addr              { return nil }
func (s *scriptedStream) RemoteAddr() net.Addr             { return nil }
func (s *scriptedStream) SetDeadline(time.Time) error      { return nil }
func (s *scriptedStream) SetReadDeadline(time.Time) error  { return nil }
func (s *scriptedStream) SetWriteDeadline(time.Time) error { return nil }

// TestPacketConnReadFromReportsFailedDiscard covers the drop contract for an
// oversized datagram when the remainder cannot be discarded, because the
// stream ends or fails inside the payload. The stream is then not at a frame
// boundary, so the next ReadFrom would parse payload as metadata: the read
// error is returned instead of the drop.
func TestPacketConnReadFromReportsFailedDiscard(t *testing.T) {
	const (
		target = "192.0.2.8:53"
		prefix = 4
	)
	payload := []byte("ABCDEF")

	// Encode the datagram with the writer.
	md := Metadata{Metadata: protocol.Metadata{IsClient: true}, Network: "udp"}
	writer := &Conn{Conn: &scriptedStream{}, metadata: md}
	writer.onceWrite.Store(true)
	if _, err := (&PacketConn{Conn: writer}).WriteTo(payload, target); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	frame := bytes.Clone(writer.Conn.(*scriptedStream).wire.Bytes())
	// Keep the frame up to the prefix: the rest of the payload never arrives.
	frame = frame[:len(frame)-len(payload)+prefix]

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"stream ends inside the payload", io.EOF},
		{"stream fails inside the payload", errTrojanStream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := &scriptedStream{err: tc.err}
			stream.wire.Write(frame)
			pc := &PacketConn{Conn: &Conn{Conn: stream, metadata: md}}

			buf := make([]byte, prefix)
			n, _, err := pc.ReadFrom(buf)
			if !errors.Is(err, tc.err) || n != 0 {
				t.Fatalf("ReadFrom = %d, %v, want 0 and the discard's error %v", n, err, tc.err)
			}
		})
	}
}
