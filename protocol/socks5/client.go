// Modified from https://github.com/nadoo/glider/tree/v0.16.2

package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/daeuniverse/outbound/netproxy"

	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/infra/socks"
)

// NewSocks5Dialer returns a socks5 proxy netproxy.
func NewSocks5Dialer(s string, d netproxy.Dialer) (netproxy.Dialer, error) {
	return NewSocks5(s, d)
}

func (s *Socks5) DialContext(ctx context.Context, network, addr string) (netproxy.Conn, error) {
	magicNetwork, err := netproxy.ParseMagicNetwork(network)
	if err != nil {
		return nil, err
	}
	switch magicNetwork.Network {
	case "tcp":
		c, err := s.dialer.DialContext(ctx, magicNetwork.ServerNetwork("tcp"), s.addr)
		if err != nil {
			return nil, fmt.Errorf("[socks5]: dial to %s error: %w", s.addr, err)
		}
		tgt, err := socks.ParseAddr(addr)
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		if _, err = s.connect(ctx, c, tgt, socks.CmdConnect); err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	case "udp":
		c, err := s.dialer.DialContext(ctx, magicNetwork.ServerNetwork("tcp"), s.addr)
		if err != nil {
			return nil, fmt.Errorf("[socks5]: dial to %s error: %w", s.addr, err)
		}

		// DST.ADDR/DST.PORT of a UDP ASSOCIATE request name the address the
		// client will send datagrams from, and the server may drop datagrams
		// from any other source (RFC 1928 section 7). The client cannot know
		// that address yet: the relay endpoint comes back in this reply and
		// NAT may translate the source on the way, so it declares none.
		var uAddr socks.Addr
		if uAddr, err = s.connect(ctx, c, socks.AnyAddr, socks.CmdUDPAssociate); err != nil {
			_ = c.Close()
			return nil, err
		}

		uAddress, err := s.udpRelay(uAddr)
		if err != nil {
			_ = c.Close()
			return nil, err
		}

		// The socket goes to the relay, whose family follows its own address.
		// The IP version of the proxied flow describes its target, which
		// travels inside every datagram, not this hop.
		conn, err := s.dialer.DialContext(ctx, magicNetwork.ServerNetwork("udp"), uAddress)
		if err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("[socks5] dialudp to %s error: %w", uAddress, err)
		}
		pc, ok := conn.(netproxy.PacketConn)
		if !ok {
			_ = conn.Close()
			_ = c.Close()
			return nil, fmt.Errorf("[socks5] forwarder is not transport.PacketConn")
		}

		return NewPktConn(pc, uAddress, addr, c), nil
	default:
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}
}

// udpRelay returns the address to send datagrams to for the association the
// server bound at bind. A wildcard BND.ADDR means the relay listens on the
// proxy host itself; an empty host or a zero port names no relay at all.
func (s *Socks5) udpRelay(bind socks.Addr) (string, error) {
	host, port, err := net.SplitHostPort(bind.String())
	if err != nil || host == "" || port == "0" {
		return "", fmt.Errorf("[socks5] invalid UDP relay address %q", bind.String())
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsUnspecified() {
		host, _, err = net.SplitHostPort(s.addr)
		if err != nil || host == "" {
			return "", fmt.Errorf("[socks5] invalid proxy address %q for the UDP relay", s.addr)
		}
	}
	return net.JoinHostPort(host, port), nil
}

// connect takes an existing connection to a socks5 proxy server and
// commands the server to extend that connection to tgt, a canonical SOCKS
// address: the target for CmdConnect, socks.AnyAddr for CmdUDPAssociate.
func (s *Socks5) connect(ctx context.Context, conn netproxy.Conn, tgt socks.Addr, cmd byte) (addr socks.Addr, err error) {
	// The handshake below is 3-4 blocking round trips; apply the dial
	// context's deadline to the conn so a stalling server fails the dial
	// instead of hanging it past ctx cancellation (http got the same
	// treatment; without it a socks5 greeting stall wedged DialContext).
	restoreDeadline, err := netproxy.ApplyConnDeadlineFromContext(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer restoreDeadline()

	// the size here is just an estimate
	buf := pool.Get(socks.MaxAddrLen)
	defer pool.Put(buf)

	buf = append(buf[:0], Version)
	if len(s.user) > 0 && len(s.user) < 256 && len(s.password) < 256 {
		buf = append(buf, 2 /* num auth methods */, socks.AuthNone, socks.AuthPassword)
	} else {
		buf = append(buf, 1 /* num auth methods */, socks.AuthNone)
	}

	if _, err := conn.Write(buf); err != nil {
		return addr, errors.New("proxy: failed to write greeting to SOCKS5 proxy at " + s.addr + ": " + err.Error())
	}

	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return addr, errors.New("proxy: failed to read greeting from SOCKS5 proxy at " + s.addr + ": " + err.Error())
	}
	if buf[0] != Version {
		return addr, errors.New("proxy: SOCKS5 proxy at " + s.addr + " has unexpected version " + strconv.Itoa(int(buf[0])))
	}
	if buf[1] == 0xff {
		return addr, errors.New("proxy: SOCKS5 proxy at " + s.addr + " requires authentication")
	}
	// The server must choose a method we actually offered. Accepting anything
	// else (e.g. GSSAPI) would silently proceed without the auth the server
	// expects.
	offeredPassword := len(s.user) > 0 && len(s.user) < 256 && len(s.password) < 256
	methodUnoffered := false
	switch buf[1] {
	case socks.AuthNone:
	case socks.AuthPassword:
		methodUnoffered = !offeredPassword
	default:
		methodUnoffered = true
	}
	if methodUnoffered {
		return addr, errors.New("proxy: SOCKS5 proxy at " + s.addr + " selected an unoffered auth method " + strconv.Itoa(int(buf[1])))
	}

	if buf[1] == socks.AuthPassword {
		buf = buf[:0]
		buf = append(buf, 1 /* password protocol version */)
		buf = append(buf, uint8(len(s.user)))
		buf = append(buf, s.user...)
		buf = append(buf, uint8(len(s.password)))
		buf = append(buf, s.password...)

		if _, err := conn.Write(buf); err != nil {
			return addr, errors.New("proxy: failed to write authentication request to SOCKS5 proxy at " + s.addr + ": " + err.Error())
		}

		if _, err := io.ReadFull(conn, buf[:2]); err != nil {
			return addr, errors.New("proxy: failed to read authentication reply from SOCKS5 proxy at " + s.addr + ": " + err.Error())
		}

		if buf[1] != 0 {
			return addr, errors.New("proxy: SOCKS5 proxy at " + s.addr + " rejected username/password")
		}
	}

	buf = buf[:0]
	buf = append(buf, Version, cmd, 0 /* reserved */)
	buf = append(buf, tgt...)

	if _, err := conn.Write(buf); err != nil {
		return addr, errors.New("proxy: failed to write connect request to SOCKS5 proxy at " + s.addr + ": " + err.Error())
	}

	// read VER REP RSV
	if _, err := io.ReadFull(conn, buf[:3]); err != nil {
		return addr, errors.New("proxy: failed to read connect reply from SOCKS5 proxy at " + s.addr + ": " + err.Error())
	}

	if buf[1] != socks.Success {
		failure := "unknown error"
		if int(buf[1]) < len(socks.Errors) {
			failure = socks.Errors[buf[1]].Error()
			if strings.Contains(failure, "command not supported") {
				failure += " by socks5 server: " + socks.Command[cmd]
			}
		}
		return addr, errors.New("proxy: SOCKS5 proxy at " + s.addr + " failed to connect: " + failure)
	}

	return socks.ReadAddr(conn)
}
