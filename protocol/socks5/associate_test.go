package socks5

import (
	"bytes"
	"context"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/infra/socks"
)

// associateRecorder scripts the server side of the SOCKS5 handshake and
// records every frame the client writes, so the request on the wire can be
// asserted byte for byte.
type associateRecorder struct {
	*scriptedCtrlConn
	reply  bytes.Reader
	writes [][]byte
}

func (c *associateRecorder) Read(p []byte) (int, error) {
	if c.reply.Len() > 0 {
		return c.reply.Read(p)
	}
	return c.scriptedCtrlConn.Read(p)
}

func (c *associateRecorder) Write(p []byte) (int, error) {
	c.writes = append(c.writes, append([]byte(nil), p...))
	return len(p), nil
}

// associateDialer hands the client the scripted control connection and
// records the network and address of the relay dial without opening a socket.
type associateDialer struct {
	control *associateRecorder
	network string
	addr    string
}

func (d *associateDialer) DialContext(_ context.Context, network, addr string) (netproxy.Conn, error) {
	mn, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		return nil, err
	}
	if mn.Network == "tcp" {
		return d.control, nil
	}
	d.network, d.addr = network, addr
	return &recordingPacketConn{}, nil
}

// TestUDPAssociateDeclaresNoSource: RFC 1928 section 7 makes DST.ADDR/DST.PORT
// of a UDP ASSOCIATE the address the client will send datagrams from, and a
// client that does not know it must send zeros. The client cannot know it: the
// relay endpoint comes back in this very reply and NAT may translate the
// source, so the request on the wire must carry the unspecified address.
func TestUDPAssociateDeclaresNoSource(t *testing.T) {
	bnd, err := socks.ParseAddr("127.0.0.1:9000")
	if err != nil {
		t.Fatal(err)
	}
	rec := &associateRecorder{
		scriptedCtrlConn: newScriptedCtrlConn(),
		reply:            *bytes.NewReader(append([]byte{5, 0, 5, 0, 0}, bnd...)),
	}
	d := &associateDialer{control: rec}
	s := &Socks5{dialer: d, addr: "127.0.0.1:1080"}

	c, err := s.DialContext(t.Context(), "udp", "192.0.2.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// One greeting and one request: a second request would mean the client
	// also tried to CONNECT to the target.
	if len(rec.writes) != 2 {
		t.Fatalf("client wrote %d frames, want greeting and request", len(rec.writes))
	}
	want := []byte{5, socks.CmdUDPAssociate, 0, socks.ATypIP4, 0, 0, 0, 0, 0, 0}
	if !bytes.Equal(rec.writes[1], want) {
		t.Fatalf("UDP ASSOCIATE request = % x, want % x", rec.writes[1], want)
	}
	if d.addr != "127.0.0.1:9000" {
		t.Fatalf("relay dial = %q, want the server's BND.ADDR", d.addr)
	}
}
