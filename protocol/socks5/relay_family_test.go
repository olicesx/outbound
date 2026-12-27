package socks5

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/infra/socks"
)

// Script only the TCP replies. The relay dial can use a real connected UDP
// socket without needing a proxy server or access to either target.
type relayControl struct {
	*scriptedCtrlConn
	reply *bytes.Reader
}

func (c *relayControl) Read(p []byte) (int, error) {
	if c.reply.Len() > 0 {
		return c.reply.Read(p)
	}
	return c.scriptedCtrlConn.Read(p)
}

type relayDialer struct {
	control *relayControl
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

func newRelayDialer(t *testing.T, bind string) *relayDialer {
	t.Helper()
	bnd, err := socks.ParseAddr(bind)
	if err != nil {
		t.Fatal(err)
	}
	reply := append([]byte{5, 0, 5, 0, 0}, bnd...)
	return &relayDialer{control: &relayControl{newScriptedCtrlConn(), bytes.NewReader(reply)}}
}

func TestUDPRelayNetwork(t *testing.T) {
	for _, tc := range []struct {
		hint, bind, server, wantAddr, wantFamily string
	}{
		{"6", "127.0.0.1:9000", "proxy.test:1080", "127.0.0.1:9000", "4"},
		{"6", "[::1]:9000", "proxy.test:1080", "[::1]:9000", "6"},
		{"6", "0.0.0.0:9000", "[::1]:1080", "[::1]:9000", "6"},
		{"6", "[::]:9000", "127.0.0.1:1080", "127.0.0.1:9000", "4"},
		{"6", "[::]:9000", "proxy.test:1080", "proxy.test:9000", ""},
		{"6", "relay.test:9000", "127.0.0.1:1080", "relay.test:9000", ""},
		{"6", "0.0.0.0:9000", "[::ffff:127.0.0.1]:1080", "127.0.0.1:9000", "4"},
		{"", "127.0.0.1:9000", "proxy.test:1080", "127.0.0.1:9000", ""},
	} {
		t.Run("hint="+tc.hint+"/"+tc.bind+"/"+tc.server, func(t *testing.T) {
			d := newRelayDialer(t, tc.bind)
			s := &Socks5{dialer: d, addr: tc.server}
			mn := netproxy.MagicNetwork{Network: "udp", IPVersion: tc.hint, Mark: 42, Mptcp: true}
			c, err := s.DialContext(t.Context(), mn.Encode(), "[2001:db8::1]:53")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			mn.IPVersion = tc.wantFamily
			if d.addr != tc.wantAddr || d.network != mn {
				t.Fatalf("relay dial = %s %+v, want %s %+v", d.addr, d.network, tc.wantAddr, mn)
			}
		})
	}
}

func TestUDPRelayInvalidBind(t *testing.T) {
	for _, bind := range []string{":9000", "127.0.0.1:0"} {
		t.Run(bind, func(t *testing.T) {
			d := newRelayDialer(t, bind)
			s := &Socks5{dialer: d, addr: "127.0.0.1:1080"}
			if c, err := s.DialContext(t.Context(), "udp", "192.0.2.1:53"); err == nil {
				c.Close()
				t.Fatal("accepted invalid relay")
			}
			select {
			case <-d.control.closeCh:
			default:
				t.Fatal("control connection not closed")
			}
		})
	}
}

func TestUDPRelayCrossFamily(t *testing.T) {
	for _, tc := range []struct{ relay, family, target string }{
		{"127.0.0.1:0", "6", "[2001:db8::1]:53"},
		{"[::1]:0", "4", "192.0.2.1:53"},
	} {
		t.Run(tc.relay, func(t *testing.T) {
			relay, err := net.ListenPacket("udp", tc.relay)
			if err != nil {
				if tc.family == "4" {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer relay.Close()
			d := newRelayDialer(t, relay.LocalAddr().String())
			d.udp = direct.NewDirectDialers("").Symmetric
			s := &Socks5{dialer: d, addr: "proxy.test:1080"}
			mn := netproxy.MagicNetwork{Network: "udp", IPVersion: tc.family}
			c, err := s.DialContext(t.Context(), mn.Encode(), tc.target)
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
