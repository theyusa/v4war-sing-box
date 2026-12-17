package ikev2

import (
	"net/netip"
	"testing"
)

func TestHeaderCompatIPv4AndIPv6(t *testing.T) {
	// Minimal IPv4 packet: version=4, IHL=5 (0x45), totalLength=28, src=10.0.0.1, dst=10.0.0.2
	pkt4 := make([]byte, 28)
	pkt4[0] = 0x45
	pkt4[2] = 0x00
	pkt4[3] = 28
	copy(pkt4[12:16], []byte{10, 0, 0, 1})
	copy(pkt4[16:20], []byte{10, 0, 0, 2})

	if got := ipEncapsulationProtocol(pkt4); got != 4 {
		t.Fatalf("ipEncapsulationProtocol(ipv4) = %d, want 4", got)
	}
	if got := ipPacketLength(pkt4); got != 28 {
		t.Fatalf("ipPacketLength(ipv4) = %d, want 28", got)
	}
	src4, dst4 := ipAddresses(pkt4)
	if src4 != netip.MustParseAddr("10.0.0.1") || dst4 != netip.MustParseAddr("10.0.0.2") {
		t.Fatalf("ipAddresses(ipv4) = (%v, %v)", src4, dst4)
	}

	// Minimal IPv6 packet: version=6 (0x60), payloadLength=8 -> total 48
	pkt6 := make([]byte, 48)
	pkt6[0] = 0x60
	pkt6[4] = 0x00
	pkt6[5] = 8
	pkt6[23] = 1
	pkt6[39] = 2
	if got := ipEncapsulationProtocol(pkt6); got != 41 {
		t.Fatalf("ipEncapsulationProtocol(ipv6) = %d, want 41", got)
	}
	if got := ipPacketLength(pkt6); got != 48 {
		t.Fatalf("ipPacketLength(ipv6) = %d, want 48", got)
	}
	src6, dst6 := ipAddresses(pkt6)
	if src6 != netip.MustParseAddr("::1") || dst6 != netip.MustParseAddr("::2") {
		t.Fatalf("ipAddresses(ipv6) = (%v, %v)", src6, dst6)
	}

	// Truncated packet returns zero/invalid
	if got := ipPacketLength([]byte{0x45, 0x00}); got != 0 {
		t.Fatalf("ipPacketLength(short) = %d, want 0", got)
	}
	if got := ipEncapsulationProtocol(nil); got != 0 {
		t.Fatalf("ipEncapsulationProtocol(nil) = %d, want 0", got)
	}
}
