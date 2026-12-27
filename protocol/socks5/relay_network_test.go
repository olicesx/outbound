package socks5

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/infra/socks"
)

// relayDialer serves the control connection from a script and records the
// relay dial; with udp set it performs the relay dial for real.
type relayDialer struct {
	control *associateRecorder
	udp     netproxy.Dialer
	network netproxy.MagicNetwork
	addr    string
}

func (d *relayDialer) DialContext(ctx context.Context, network, addr string) (netproxy.Conn, error) {
	mn, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		return nil, err
	}
	if mn.Network == "tcp" {
		return d.control, nil
	}
	d.network, d.addr = *mn, addr
	if d.udp != nil {
		return d.udp.DialContext(ctx, network, addr)
	}
	return &recordingPacketConn{}, nil
}

// newRelayDialer scripts a proxy that binds its UDP relay at bind.
func newRelayDialer(t *testing.T, bind string) *relayDialer {
	t.Helper()
	bnd, err := socks.ParseAddr(bind)
	if err != nil {
		t.Fatal(err)
	}
	return &relayDialer{control: &associateRecorder{
		scriptedCtrlConn: newScriptedCtrlConn(),
		reply:            *bytes.NewReader(append([]byte{5, 0, 5, 0, 0}, bnd...)),
	}}
}

// TestUDPRelayNetwork: the relay socket follows the relay address. The IP
// version of the proxied flow describes its target, which travels inside the
// datagrams, so it must not reach the socket; the socket options must.
func TestUDPRelayNetwork(t *testing.T) {
	for _, tc := range []struct{ hint, bind, server, wantAddr string }{
		{"6", "127.0.0.1:9000", "proxy.test:1080", "127.0.0.1:9000"},
		{"6", "[::1]:9000", "proxy.test:1080", "[::1]:9000"},
		{"6", "0.0.0.0:9000", "[::1]:1080", "[::1]:9000"},
		{"6", "[::]:9000", "127.0.0.1:1080", "127.0.0.1:9000"},
		{"6", "[::]:9000", "proxy.test:1080", "proxy.test:9000"},
		{"6", "relay.test:9000", "127.0.0.1:1080", "relay.test:9000"},
		{"", "127.0.0.1:9000", "proxy.test:1080", "127.0.0.1:9000"},
	} {
		t.Run("hint="+tc.hint+"/"+tc.bind+"/"+tc.server, func(t *testing.T) {
			d := newRelayDialer(t, tc.bind)
			s := &Socks5{dialer: d, addr: tc.server}
			flow := netproxy.MagicNetwork{Network: "udp", IPVersion: tc.hint, Mark: 42, Mptcp: true}
			c, err := s.DialContext(t.Context(), flow.Encode(), "[2001:db8::1]:53")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			want := netproxy.MagicNetwork{Network: "udp", Mark: 42, Mptcp: true}
			if d.addr != tc.wantAddr || d.network != want {
				t.Fatalf("relay dial = %s %+v, want %s %+v", d.addr, d.network, tc.wantAddr, want)
			}
		})
	}
}

// TestUDPRelayInvalidBind: a relay with no host or no port names no relay at
// all. The dial must fail and the control connection must be closed.
func TestUDPRelayInvalidBind(t *testing.T) {
	for _, bind := range []string{":9000", "127.0.0.1:0", "[::]:0"} {
		t.Run(bind, func(t *testing.T) {
			d := newRelayDialer(t, bind)
			s := &Socks5{dialer: d, addr: "127.0.0.1:1080"}
			if c, err := s.DialContext(t.Context(), "udp", "192.0.2.1:53"); err == nil {
				c.Close()
				t.Fatal("accepted an invalid relay")
			}
			select {
			case <-d.control.closeCh:
			default:
				t.Fatal("control connection not closed")
			}
		})
	}
}

// TestUDPRelayCrossFamily: a flow pinned to one family reaches a relay on the
// other one, and the datagram still carries the flow's own target. The relay
// here echoes the framed datagram back, so the client must decode the target
// it addressed from its own frame.
func TestUDPRelayCrossFamily(t *testing.T) {
	for _, tc := range []struct{ relay, hint, target string }{
		{"127.0.0.1:0", "6", "[2001:db8::1]:53"},
		{"[::1]:0", "4", "192.0.2.1:53"},
	} {
		t.Run(tc.relay, func(t *testing.T) {
			relay, err := net.ListenPacket("udp", tc.relay)
			if err != nil {
				if strings.Contains(tc.relay, "::") {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer relay.Close()
			d := newRelayDialer(t, relay.LocalAddr().String())
			d.udp = direct.NewDirectDialers("").Symmetric
			s := &Socks5{dialer: d, addr: "proxy.test:1080"}
			flow := netproxy.MagicNetwork{Network: "udp", IPVersion: tc.hint}
			c, err := s.DialContext(t.Context(), flow.Encode(), tc.target)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			deadline := time.Now().Add(3 * time.Second)
			if err := relay.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if err := c.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Write([]byte("echo")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 128)
			n, peer, err := relay.ReadFrom(buf)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := relay.WriteTo(buf[:n], peer); err != nil {
				t.Fatal(err)
			}
			n, from, err := c.(netproxy.PacketConn).ReadFrom(buf)
			if err != nil {
				t.Fatal(err)
			}
			if from.String() != tc.target || string(buf[:n]) != "echo" {
				t.Fatalf("got %q from %v, want echo from %s", buf[:n], from, tc.target)
			}
		})
	}
}
