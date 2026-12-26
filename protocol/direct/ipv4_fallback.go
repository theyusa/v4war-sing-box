package direct

import (
	"context"
	"errors"
	mdns "github.com/miekg/dns"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type ipv4FallbackContextKey struct{}

var publicIPv6Prefix = netip.MustParsePrefix("2000::/3")
var documentationIPv6Prefix = netip.MustParsePrefix("2001:db8::/32")

var nonPublicFallbackIPv4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func publicFallbackAddress(address netip.Addr) bool {
	if !address.Is4() || !address.IsGlobalUnicast() || !N.IsPublicAddr(address) {
		return false
	}
	for _, prefix := range nonPublicFallbackIPv4 {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

func (h *Outbound) fallbackNetworkGeneration() uint64 {
	if source, ok := h.network.(interface{ NetworkGeneration() uint64 }); ok {
		return source.NetworkGeneration()
	}
	return 0
}

func (h *Outbound) retryIPv4(ctx context.Context, generation uint64, network string, destination M.Socksaddr, addresses []netip.Addr, conn net.Conn, originalErr error) (net.Conn, error) {
	if conn != nil || h.fallbackNetworkGeneration() != generation || !h.canRetryIPv4(ctx, network, destination, addresses, originalErr) {
		return conn, originalErr
	}
	metadata := adapter.ContextFrom(ctx)
	originalNetwork := h.network.DefaultNetworkInterface()
	dnsRouter := service.FromContext[adapter.DNSRouter](h.ctx)
	if dnsRouter == nil {
		return nil, originalErr
	}
	ctx, cancel := context.WithTimeout(context.WithValue(ctx, ipv4FallbackContextKey{}, true), 5*time.Second)
	defer cancel()
	// Preserve the DNS rule and AdBlock path; only configured direct transports may be queried.
	options := adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv6Only, DisableOptimisticCache: true, AllowedTransportTags: h.adaptiveIPv4FallbackServers}
	v6, err := dnsRouter.Lookup(ctx, metadata.SniffedDomain, options)
	if err != nil || !slices.Contains(v6, destination.Addr) {
		return nil, originalErr
	}
	options.Strategy = C.DomainStrategyIPv4Only
	v4, err := dnsRouter.Lookup(ctx, metadata.SniffedDomain, options)
	if err != nil {
		return nil, originalErr
	}
	if ctx.Err() != nil || !h.physicalIPv4FallbackAvailable() || !reflect.DeepEqual(originalNetwork, h.network.DefaultNetworkInterface()) || h.fallbackNetworkGeneration() != generation {
		return nil, originalErr
	}
	for _, address := range v4 {
		if !publicFallbackAddress(address) || h.isMyLoopbackAddress(address) {
			continue
		}
		// A single attempt, via the same direct dialer. Keep the original TLS/HTTP payload.
		if h.fallbackNetworkGeneration() != generation {
			return nil, originalErr
		}
		retryConn, retryErr := h.dialer.DialContext(ctx, N.NetworkTCP, M.SocksaddrFrom(address, destination.Port))
		if h.fallbackNetworkGeneration() != generation || ctx.Err() != nil || !reflect.DeepEqual(originalNetwork, h.network.DefaultNetworkInterface()) {
			if retryConn != nil {
				_ = retryConn.Close()
			}
			return nil, originalErr
		}
		if retryErr != nil {
			return retryConn, errors.Join(originalErr, retryErr)
		}
		return retryConn, nil
	}
	return nil, originalErr
}

func (h *Outbound) physicalIPv4FallbackAvailable() bool {
	if h.network == nil {
		return false
	}
	current := h.network.DefaultNetworkInterface()
	return current != nil && current.PhysicalIPv4 == adapter.PhysicalIPConfigured &&
		current.PhysicalIPv6 != adapter.PhysicalIPUnknown
}

func (h *Outbound) canRetryIPv4(ctx context.Context, network string, destination M.Socksaddr, addresses []netip.Addr, err error) bool {
	if len(h.adaptiveIPv4FallbackServers) == 0 || network != N.NetworkTCP || ctx.Err() != nil ||
		ctx.Value(ipv4FallbackContextKey{}) != nil || len(addresses) != 0 ||
		h.domainStrategy != C.DomainStrategyAsIS || !publicIPv6Prefix.Contains(destination.Addr) || documentationIPv6Prefix.Contains(destination.Addr) ||
		!N.IsPublicAddr(destination.Addr) || !(errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH)) ||
		!h.physicalIPv4FallbackAvailable() {
		return false
	}
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil || metadata.InboundType != C.TypeTun || metadata.RouteOutbound != h.Tag() ||
		metadata.FakeIP || metadata.RouteOriginalDestination.IsValid() || metadata.DestinationAddressesRouteOnly ||
		metadata.SniffError != nil || (metadata.Protocol != C.ProtocolTLS && metadata.Protocol != C.ProtocolHTTP) {
		return false
	}
	domain := strings.ToLower(strings.TrimSuffix(metadata.SniffedDomain, "."))
	_, validDomain := mdns.IsDomainName(domain)
	if !validDomain || strings.HasSuffix(domain, ".local") || strings.HasSuffix(domain, ".home.arpa") || strings.HasSuffix(domain, ".onion") {
		return false
	}
	return domain != "" && strings.Contains(domain, ".") && strings.EqualFold(domain, strings.TrimSuffix(metadata.Domain, ".")) &&
		net.ParseIP(domain) == nil
}
