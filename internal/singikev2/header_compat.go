package ikev2

import (
	"net/netip"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

// Local equivalents of helpers that upstream sing-tun adds to gtcpip/header
// but the pinned sing-tun-lx fork does not carry yet.

const (
	ipv4EncapsulationProtocolNumber = 4  // IPPROTO_IPIP
	ipv6EncapsulationProtocolNumber = 41 // IPPROTO_IPV6
)

func ipPacketLength(packet []byte) int {
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		if ip := header.IPv4(packet); ip.IsValid(len(packet)) {
			return int(ip.TotalLength())
		}
	case header.IPv6Version:
		if ip := header.IPv6(packet); ip.IsValid(len(packet)) {
			return header.IPv6MinimumSize + int(ip.PayloadLength())
		}
	}
	return 0
}

func ipEncapsulationProtocol(packet []byte) uint8 {
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		return ipv4EncapsulationProtocolNumber
	case header.IPv6Version:
		return ipv6EncapsulationProtocolNumber
	default:
		return 0
	}
}

func ipAddresses(packet []byte) (netip.Addr, netip.Addr) {
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		if len(packet) >= header.IPv4MinimumSize {
			ip := header.IPv4(packet)
			return ip.SourceAddr(), ip.DestinationAddr()
		}
	case header.IPv6Version:
		if len(packet) >= header.IPv6MinimumSize {
			ip := header.IPv6(packet)
			return ip.SourceAddr(), ip.DestinationAddr()
		}
	}
	return netip.Addr{}, netip.Addr{}
}
