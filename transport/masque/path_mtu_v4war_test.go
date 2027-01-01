package masque

import (
	"context"
	"net/netip"
	"testing"

	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/stretchr/testify/require"
)

type narrowDatagramStreamV4War struct {
	testStream
	sent int
}

func (s *narrowDatagramStreamV4War) SendDatagram(data []byte) error {
	if len(data) > 1101 {
		return &transportHTTP.DatagramTooLargeError{MaxPayloadSize: 1101}
	}
	s.sent++
	return nil
}

func (s *narrowDatagramStreamV4War) ReceiveDatagram(context.Context) ([]byte, error) {
	panic("unused")
}

type mtuFeedbackV4War struct {
	testSessionHandler
	mtus []int
}

func (h *mtuFeedbackV4War) handlePacketTooBig(buffer *buf.Buffer, mtu int) {
	h.mtus = append(h.mtus, mtu)
	buffer.Release()
}

func TestNarrowIPv4PathKeepsMASQUESessionV4War(t *testing.T) {
	stream := &narrowDatagramStreamV4War{}
	handler := &mtuFeedbackV4War{}
	s := newSession(t.Context(), stream, handler, func() int { return 0 })
	defer s.cancel(nil)
	defer s.stopClose()
	small := testIPv4Packet(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"))
	large := make([]byte, 1300)
	copy(large, small)
	ih := header.IPv4(large)
	ih.SetTotalLength(uint16(len(large)))
	ih.SetChecksum(0)
	ih.SetChecksum(^ih.CalculateChecksum())
	require.NoError(t, s.writePackets([]*buf.Buffer{buf.As(large), buf.As(small)}))
	require.Equal(t, []int{1100}, handler.mtus)
	require.Equal(t, 1, stream.sent)
}
