package dialer_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/dialer/anytls"
	httplink "github.com/daeuniverse/outbound/dialer/http"
	"github.com/daeuniverse/outbound/dialer/juicity"
	"github.com/daeuniverse/outbound/dialer/shadowsocks"
	"github.com/daeuniverse/outbound/dialer/socks"
	"github.com/daeuniverse/outbound/dialer/trojan"
	"github.com/daeuniverse/outbound/dialer/tuic"
	"github.com/daeuniverse/outbound/dialer/v2ray"
	"github.com/daeuniverse/outbound/netproxy"
	_ "github.com/daeuniverse/outbound/protocol/anytls"
	_ "github.com/daeuniverse/outbound/protocol/juicity"
	_ "github.com/daeuniverse/outbound/protocol/shadowsocks"
	_ "github.com/daeuniverse/outbound/protocol/shadowsocks_2022"
	_ "github.com/daeuniverse/outbound/protocol/trojanc"
	_ "github.com/daeuniverse/outbound/protocol/tuic"
	_ "github.com/daeuniverse/outbound/protocol/vless"
	_ "github.com/daeuniverse/outbound/protocol/vmess"
)

var errHopRecorded = errors.New("server hop recorded")

type serverHop struct {
	network netproxy.MagicNetwork
	addr    string
}

// hopRecorder is the dialer under a proxy: it records the network and address
// of every server-hop dial and fails it, so no network I/O happens.
type hopRecorder struct{ hops []serverHop }

func (r *hopRecorder) DialContext(_ context.Context, network, addr string) (netproxy.Conn, error) {
	mn, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		return nil, err
	}
	r.hops = append(r.hops, serverHop{network: *mn, addr: addr})
	return nil, errHopRecorded
}

// TestServerHopIgnoresFlowIPVersion drives every link scheme a proxy node can
// be built from with a flow whose IP version is pinned and whose target is on
// the other family. The IP version of a flow constrains how its target name
// is resolved; it says nothing about the hop to the proxy server, whose family
// follows its own address. A protocol that forwards it makes the underlying
// dial fail with "no suitable address found" before any packet leaves.
//
// A new protocol belongs in this table; the failure names the protocol.
func TestServerHopIgnoresFlowIPVersion(t *testing.T) {
	const uuid = "2e6b6b3a-0a3e-4b1f-8b3e-3e6b3a0a3e6b"
	vmessLink := "vmess://" + base64.StdEncoding.EncodeToString([]byte(
		`{"ps":"hop","add":"127.0.0.1","port":"443","id":"`+uuid+`","aid":"0","net":"tcp","tls":""}`))
	ss2022Key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16))
	ss2022Link := "ss://" + base64.RawURLEncoding.EncodeToString(
		[]byte("2022-blake3-aes-128-gcm:"+ss2022Key)) + "@127.0.0.1:8388"
	protocols := []struct {
		name string
		ctor dialer.FromLinkCreator
		link string
	}{
		{"socks5", socks.NewSocks, "socks5://127.0.0.1:1080"},
		{"http", httplink.NewHTTP, "http://127.0.0.1:8080"},
		{"shadowsocks", shadowsocks.NewShadowsocksFromLink, "ss://YWVzLTI1Ni1nY206dGVzdA==@127.0.0.1:8388"},
		{"shadowsocks_2022", shadowsocks.NewShadowsocksFromLink, ss2022Link},
		{"tuic", tuic.NewTuic, "tuic://" + uuid + ":pw@127.0.0.1:443?congestion_control=bbr&alpn=h3"},
		{"juicity", juicity.NewJuicity, "juicity://" + uuid + ":pw@127.0.0.1:443?congestion_control=bbr"},
		{"vless", v2ray.NewV2Ray, "vless://" + uuid + "@127.0.0.1:443?encryption=none&security=tcp&type=tcp"},
		{"vmess", v2ray.NewV2Ray, vmessLink},
		{"trojan", trojan.NewTrojan, "trojan://pw@127.0.0.1:443?allowInsecure=1"},
		{"anytls", anytls.NewAnytls, "anytls://pw@127.0.0.1:443?insecure=1"},
	}
	flows := []netproxy.MagicNetwork{
		{Network: "udp", IPVersion: "6", Mark: 42},
		{Network: "tcp", IPVersion: "6", Mark: 42},
	}
	for _, p := range protocols {
		for _, flow := range flows {
			t.Run(p.name+"/"+flow.Network, func(t *testing.T) {
				rec := &hopRecorder{}
				d, _, err := p.ctor(&dialer.ExtraOption{}, rec, p.link)
				if err != nil {
					t.Fatalf("construct from link: %v", err)
				}
				c, err := d.DialContext(context.Background(), flow.Encode(), "192.0.2.1:53")
				if errors.Is(err, netproxy.UnsupportedTunnelTypeError) {
					t.Skipf("%s does not carry %s flows", p.name, flow.Network)
				}
				if err == nil {
					// Some protocols dial the server lazily, on first use.
					_, _ = c.Write([]byte("x"))
					_ = c.Close()
				}
				if len(rec.hops) == 0 {
					t.Fatalf("no server-hop dial reached the underlying dialer (dial error: %v)", err)
				}
				for _, hop := range rec.hops {
					if hop.network.IPVersion != "" {
						t.Fatalf("server hop %s %q carries the flow's IP version %q", hop.network.Network, hop.addr, hop.network.IPVersion)
					}
					if hop.network.Mark != flow.Mark {
						t.Fatalf("server hop %s %q lost the flow's mark: %d", hop.network.Network, hop.addr, hop.network.Mark)
					}
				}
			})
		}
	}
}
