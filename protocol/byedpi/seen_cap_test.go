package byedpi

import (
	"fmt"
	"net"
	"testing"
	"time"
)

type noopPacketConn struct{}

func (noopPacketConn) ReadFrom([]byte) (int, net.Addr, error)  { return 0, nil, nil }
func (noopPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (noopPacketConn) Close() error                            { return nil }
func (noopPacketConn) LocalAddr() net.Addr                     { return &net.UDPAddr{} }
func (noopPacketConn) SetDeadline(time.Time) error             { return nil }
func (noopPacketConn) SetReadDeadline(time.Time) error         { return nil }
func (noopPacketConn) SetWriteDeadline(time.Time) error        { return nil }

func TestDesyncPacketConnCapsSeenPeers(t *testing.T) {
	wrapped := wrapPacketConn(noopPacketConn{}, &Strategy{UDPFake: 1})
	dpc, ok := wrapped.(*desyncPacketConn)
	if !ok {
		t.Fatalf("expected *desyncPacketConn, got %T", wrapped)
	}
	for i := 0; i < maxSeenUDPPeers+50; i++ {
		addr := &net.UDPAddr{IP: net.ParseIP(fmt.Sprintf("198.18.%d.%d", i/250, i%250)), Port: 443}
		if _, err := dpc.WriteTo([]byte("x"), addr); err != nil {
			t.Fatalf("WriteTo failed: %v", err)
		}
	}
	dpc.mu.Lock()
	gotSeen := len(dpc.seen)
	gotOrder := len(dpc.order)
	dpc.mu.Unlock()
	if gotSeen > maxSeenUDPPeers {
		t.Fatalf("seen exceeded cap: got %d, want <= %d", gotSeen, maxSeenUDPPeers)
	}
	if gotOrder != gotSeen {
		t.Fatalf("order/seen length mismatch: order=%d seen=%d", gotOrder, gotSeen)
	}
}
