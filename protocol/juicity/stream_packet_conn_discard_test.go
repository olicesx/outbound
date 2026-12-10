package juicity

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"testing"

	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/trojanc"
)

// errJuicityStream stands in for a read failure inside the payload.
var errJuicityStream = errors.New("scripted stream failure")

// failingJuicityStream serves its wire and then fails every Read with err,
// as a stream does whose read deadline expired or whose peer broke it.
type failingJuicityStream struct {
	scriptedJuicityStream
	err error
}

func (s *failingJuicityStream) Read(p []byte) (int, error) {
	if s.wire.Len() == 0 {
		return 0, s.err
	}
	return s.wire.Read(p)
}

// TestPacketConnReadFromReportsFailedDiscard covers the drop contract for an
// oversized datagram when the remainder cannot be discarded, because the
// stream ends or fails inside the payload. The stream is then not at a frame
// boundary, and this conn multiplexes over a stream shared with the flow's
// other traffic: reporting a drop would leave payload waiting to be parsed
// as metadata. The read error is returned instead.
func TestPacketConnReadFromReportsFailedDiscard(t *testing.T) {
	md := trojanc.Metadata{
		Metadata: protocol.Metadata{
			Type:     protocol.MetadataTypeIPv4,
			Hostname: "192.0.2.8",
			Port:     53,
			IP:       netip.MustParseAddr("192.0.2.8"),
		},
		Network: "udp",
	}
	// Keep the frame up to the prefix: the rest of the payload never arrives.
	const prefix = 4
	frame := juicityUDPFrame(md, []byte("dropped-payload"))[:md.Len()+2+prefix]

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"stream ends inside the payload", io.EOF},
		{"stream fails inside the payload", errJuicityStream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := &bytes.Buffer{}
			wire.Write(frame)
			pc := &PacketConn{Conn: NewConn(
				&failingJuicityStream{scriptedJuicityStream{wire: wire}, tc.err},
				&trojanc.Metadata{Metadata: protocol.Metadata{IsClient: true}, Network: "udp"},
				nil,
				nil,
			)}

			buf := make([]byte, prefix)
			n, _, err := pc.ReadFrom(buf)
			if !errors.Is(err, tc.err) || n != 0 {
				t.Fatalf("ReadFrom = %d, %v, want 0 and the discard's error %v", n, err, tc.err)
			}
		})
	}
}
