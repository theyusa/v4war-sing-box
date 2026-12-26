package direct

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

type resolvedPacketTestConn struct {
	net.PacketConn
	closed bool
}

func (c *resolvedPacketTestConn) Close() error {
	c.closed = true
	return nil
}

type resolvedPacketTestDialer struct {
	parallelResolveDialer
	conn    *resolvedPacketTestConn
	address netip.Addr
}

func (d *resolvedPacketTestDialer) ListenPacketWithDestination(_ context.Context, _ M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	return d.conn, d.address, nil
}

func (d *resolvedPacketTestDialer) ListenSerialNetworkPacket(_ context.Context, _ M.Socksaddr, _ []netip.Addr, _ *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	return d.conn, d.address, nil
}

func TestDirectUDPRejectsResolvedTUNDestination(t *testing.T) {
	for name, listen := range map[string]func(h *Outbound, ctx context.Context, dst M.Socksaddr) (net.PacketConn, error){
		"packet": (*Outbound).ListenPacket,
		"packet with destination": func(h *Outbound, ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
			conn, _, err := h.ListenPacketWithDestination(ctx, dst)
			return conn, err
		},
		"serial network packet": func(h *Outbound, ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
			conn, _, err := h.ListenSerialNetworkPacket(ctx, dst, nil, nil)
			return conn, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, test := range []struct {
				name        string
				ip          string
				wantBlocked bool
			}{
				{"TUN IPv4", "172.19.0.2", true},
				{"TUN IPv6", "fd00:53::2", true},
				{"allowed IPv4", "192.0.2.1", false},
				{"allowed IPv6", "2001:db8::1", false},
			} {
				t.Run(test.name, func(t *testing.T) {
					p := new(resolvedPacketTestConn)
					h := &Outbound{
						logger: log.NewNOPFactory().Logger(),
						dialer: &resolvedPacketTestDialer{conn: p, address: netip.MustParseAddr(test.ip)},
					}
					h.myAddresses.Store([]netip.Prefix{netip.MustParsePrefix("172.19.0.1/24"), netip.MustParsePrefix("fd00:53::1/64")})
					conn, err := listen(h, t.Context(), M.Socksaddr{Fqdn: "example.org", Port: 443})
					if test.wantBlocked {
						require.ErrorContains(t, err, "loopback connection to TUN range")
						require.Nil(t, conn)
						require.True(t, p.closed)
					} else {
						require.NoError(t, err)
						require.NotNil(t, conn)
						require.False(t, p.closed)
						require.NoError(t, conn.Close())
						require.True(t, p.closed)
					}
				})
			}
		})
	}
}

func TestDirectUDPPreservesResolvedDestinationRoundTrip(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer server.Close()
	require.NoError(t, server.SetDeadline(time.Now().Add(3*time.Second)))

	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer socket.Close()
	endpoint := server.LocalAddr().(*net.UDPAddr).AddrPort()
	h := &Outbound{
		logger: log.NewNOPFactory().Logger(),
		dialer: &resolvedPacketTestDialer{
			conn:    &resolvedPacketTestConn{PacketConn: socket},
			address: endpoint.Addr(),
		},
	}
	domain := M.Socksaddr{Fqdn: "example.org", Port: endpoint.Port()}
	conn, err := h.ListenPacket(t.Context(), domain)
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = conn.WriteTo([]byte("request"), domain)
	require.NoError(t, err)
	packet := make([]byte, 32)
	n, peer, err := server.ReadFromUDP(packet)
	require.NoError(t, err)
	require.Equal(t, "request", string(packet[:n]))
	_, err = server.WriteToUDP([]byte("reply"), peer)
	require.NoError(t, err)
	reply := buf.NewPacket()
	defer reply.Release()
	source, err := bufio.NewPacketConn(conn).ReadPacket(reply)
	require.NoError(t, err)
	require.Equal(t, domain, source)
	require.Equal(t, "reply", string(reply.Bytes()))
}
