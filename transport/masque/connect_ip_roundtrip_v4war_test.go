//go:build with_quic

package masque

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

// Exercise both directions over actual QUIC sockets, with no external account.
func TestConnectIPDatagramRoundTrip(t *testing.T) {
	source := netip.MustParseAddr("172.16.0.2")
	peer := netip.MustParseAddr("192.0.2.1")
	outbound, inbound := testIPv4Packet(source, peer), testIPv4Packet(peer, source)
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	cert.Close()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	server := &http3.Server{TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: cert.TLS.Certificates}), EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.ProtoMajor != 3 {
				w.WriteHeader(400)
				return
			}
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			stream := w.(http3.HTTPStreamer).HTTPStream()
			for {
				d, err := stream.ReceiveDatagram(r.Context())
				if err != nil {
					return
				}
				if !bytes.Equal(d, append([]byte{0}, outbound...)) {
					t.Error("unexpected CONNECT-IP datagram")
					return
				}
				if err = stream.SendDatagram(append([]byte{0}, inbound...)); err != nil {
					return
				}
			}
		})}
	go server.Serve(socket)
	defer server.Close()
	addr := M.ParseSocksaddr(socket.LocalAddr().String())
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	hc, err := transportHTTP.NewClientWithTLS(ctx, log.NewNOPFactory().Logger(), N.SystemDialer, option.ServerOptions{Server: addr.AddrString(), ServerPort: addr.Port}, option.OutboundTLSOptions{Enabled: true, ServerName: "example.com", Insecure: true}, nil, transportHTTP.ClientOptions{Version: 3})
	require.NoError(t, err)
	handler := newTestClientHandler()
	client, err := NewClient(ClientOptions{Context: ctx, Logger: logger.NOP(), HTTPClient: hc, Path: "/", Address: []netip.Prefix{netip.PrefixFrom(source, 32)}, Handler: handler})
	require.NoError(t, err)
	client.Start()
	defer client.Close()
	require.NoError(t, client.WaitReady(ctx))
	for range 3 {
		packet := buf.NewSize(PacketHeadroom + len(outbound))
		packet.Resize(PacketHeadroom, 0)
		_, _ = packet.Write(outbound)
		require.NoError(t, client.WritePacketBuffers([]*buf.Buffer{packet}, false))
		select {
		case got := <-handler.packets:
			require.Equal(t, inbound, got)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}
