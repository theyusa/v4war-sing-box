package direct

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
	"time"
)

type fallbackTestNetwork struct {
	adapter.NetworkManager
	current    *adapter.NetworkInterface
	generation uint64
}

func (n *fallbackTestNetwork) DefaultNetworkInterface() *adapter.NetworkInterface { return n.current }

func (n *fallbackTestNetwork) NetworkGeneration() uint64 { return n.generation }

type fallbackTestDNS struct {
	adapter.DNSRouter
	calls    []C.DomainStrategy
	onLookup func()
	v6, v4   []netip.Addr
}

func (d *fallbackTestDNS) Lookup(ctx context.Context, domain string, opts adapter.DNSQueryOptions) ([]netip.Addr, error) {
	d.calls = append(d.calls, opts.Strategy)
	if d.onLookup != nil {
		d.onLookup()
	}
	if domain != "example.org" || len(opts.AllowedTransportTags) != 1 || opts.AllowedTransportTags[0] != "direct-dns" {
		return nil, errors.New("unexpected DNS policy")
	}
	if opts.Strategy == C.DomainStrategyIPv6Only {
		return d.v6, nil
	}
	return d.v4, nil
}

type fallbackTestDialer struct {
	parallelResolveDialer
	targets []M.Socksaddr
	onDial  func()
	err     error
}

func (d *fallbackTestDialer) DialContext(_ context.Context, _ string, address M.Socksaddr) (net.Conn, error) {
	d.targets = append(d.targets, address)
	if d.onDial != nil {
		d.onDial()
	}
	if d.err != nil {
		return nil, d.err
	}
	a, b := net.Pipe()
	b.Close()
	return a, nil
}

func TestControlledIPv4Fallback(t *testing.T) {
	v6 := netip.MustParseAddr("2606:4700::1111")
	v4 := netip.MustParseAddr("1.1.1.1")
	target := M.SocksaddrFrom(v6, 443)
	for _, tc := range []struct {
		name           string
		mutate         func(*Outbound, *adapter.InboundContext, *fallbackTestNetwork, *fallbackTestDNS, *fallbackTestDialer)
		network        string
		original       error
		lookups, dials int
		success        bool
	}{
		{"eligible", nil, N.NetworkTCP, syscall.ENETUNREACH, 2, 1, true},
		{"network ABA during DNS", func(_ *Outbound, _ *adapter.InboundContext, n *fallbackTestNetwork, d *fallbackTestDNS, _ *fallbackTestDialer) {
			d.onLookup = func() {
				if len(d.calls) == 1 {
					a := n.current
					n.current = nil
					n.generation++
					n.current = a
					n.generation++
				}
			}
		}, N.NetworkTCP, syscall.ENETUNREACH, 2, 0, false},
		{"host unreachable", nil, N.NetworkTCP, syscall.EHOSTUNREACH, 2, 1, true},
		{"refused", nil, N.NetworkTCP, syscall.ECONNREFUSED, 0, 0, false},
		{"udp", nil, N.NetworkUDP, syscall.ENETUNREACH, 0, 0, false},
		{"no original DNS answer", func(_ *Outbound, _ *adapter.InboundContext, _ *fallbackTestNetwork, d *fallbackTestDNS, _ *fallbackTestDialer) {
			d.v6 = nil
		}, N.NetworkTCP, syscall.ENETUNREACH, 1, 0, false},
		{"private IPv4", func(_ *Outbound, _ *adapter.InboundContext, _ *fallbackTestNetwork, d *fallbackTestDNS, _ *fallbackTestDialer) {
			d.v4 = []netip.Addr{netip.MustParseAddr("192.168.1.1")}
		}, N.NetworkTCP, syscall.ENETUNREACH, 2, 0, false},
		{"IPv6-only NAT64", func(_ *Outbound, _ *adapter.InboundContext, n *fallbackTestNetwork, _ *fallbackTestDNS, _ *fallbackTestDialer) {
			n.current.PhysicalIPv4 = adapter.PhysicalIPUnavailable
		}, N.NetworkTCP, syscall.ENETUNREACH, 0, 0, false},
		{"IP-only route", func(_ *Outbound, m *adapter.InboundContext, _ *fallbackTestNetwork, _ *fallbackTestDNS, _ *fallbackTestDialer) {
			m.SniffedDomain = ""
		}, N.NetworkTCP, syscall.ENETUNREACH, 0, 0, false},
		{"explicit IPv6", func(h *Outbound, _ *adapter.InboundContext, _ *fallbackTestNetwork, _ *fallbackTestDNS, _ *fallbackTestDialer) {
			h.domainStrategy = C.DomainStrategyIPv6Only
		}, N.NetworkTCP, syscall.ENETUNREACH, 0, 0, false},
		{"override destination", func(_ *Outbound, m *adapter.InboundContext, _ *fallbackTestNetwork, _ *fallbackTestDNS, _ *fallbackTestDialer) {
			m.RouteOriginalDestination = target
		}, N.NetworkTCP, syscall.ENETUNREACH, 0, 0, false},
		{"unknown IPv6", func(_ *Outbound, _ *adapter.InboundContext, n *fallbackTestNetwork, _ *fallbackTestDNS, _ *fallbackTestDialer) {
			n.current.PhysicalIPv6 = adapter.PhysicalIPUnknown
		}, N.NetworkTCP, syscall.ENETUNREACH, 0, 0, false},
		{"spoofed domain", func(_ *Outbound, m *adapter.InboundContext, _ *fallbackTestNetwork, _ *fallbackTestDNS, _ *fallbackTestDialer) {
			m.Domain = "other.example"
		}, N.NetworkTCP, syscall.ENETUNREACH, 0, 0, false},
		{"CGNAT", func(_ *Outbound, _ *adapter.InboundContext, _ *fallbackTestNetwork, d *fallbackTestDNS, _ *fallbackTestDialer) {
			d.v4 = []netip.Addr{netip.MustParseAddr("100.64.1.1")}
		}, N.NetworkTCP, syscall.ENETUNREACH, 2, 0, false},
		{"fallback failure", func(_ *Outbound, _ *adapter.InboundContext, _ *fallbackTestNetwork, _ *fallbackTestDNS, d *fallbackTestDialer) {
			d.err = syscall.ECONNREFUSED
		}, N.NetworkTCP, syscall.ENETUNREACH, 2, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := &fallbackTestNetwork{current: &adapter.NetworkInterface{PhysicalIPv4: adapter.PhysicalIPConfigured, PhysicalIPv6: adapter.PhysicalIPUnavailable}}
			d := &fallbackTestDNS{v6: []netip.Addr{v6}, v4: []netip.Addr{v4}}
			dial := &fallbackTestDialer{}
			h := &Outbound{Adapter: outbound.NewAdapter(C.TypeDirect, "direct", []string{N.NetworkTCP}, nil), ctx: service.ContextWith[adapter.DNSRouter](t.Context(), d), network: n, dialer: dial, adaptiveIPv4FallbackServers: []string{"direct-dns"}}
			metadata := &adapter.InboundContext{InboundType: C.TypeTun, RouteOutbound: "direct", Protocol: C.ProtocolTLS, Domain: "example.org", SniffedDomain: "example.org"}
			if tc.mutate != nil {
				tc.mutate(h, metadata, n, d, dial)
			}
			ctx := adapter.WithContext(t.Context(), metadata)
			conn, err := h.retryIPv4(ctx, h.fallbackNetworkGeneration(), tc.network, target, nil, nil, tc.original)
			if tc.success {
				require.NoError(t, err)
				require.NotNil(t, conn)
				conn.Close()
			} else {
				require.ErrorIs(t, err, tc.original)
			}
			require.Len(t, d.calls, tc.lookups)
			require.Len(t, dial.targets, tc.dials)
			if tc.dials > 0 {
				require.Equal(t, M.SocksaddrFrom(v4, 443), dial.targets[0])
			}
		})
	}
}

func (d *fallbackTestDialer) DialParallelNetwork(_ context.Context, _ string, address M.Socksaddr, _ []netip.Addr, _ *C.NetworkStrategy, _ time.Duration) (net.Conn, error) {
	d.targets = append(d.targets, address)
	if d.onDial != nil {
		d.onDial()
	}
	return nil, syscall.ENETUNREACH
}

func TestFallbackThroughDirectParallelDial(t *testing.T) {
	v6 := netip.MustParseAddr("2606:4700::1111")
	v4 := netip.MustParseAddr("1.1.1.1")
	n := &fallbackTestNetwork{current: &adapter.NetworkInterface{PhysicalIPv4: adapter.PhysicalIPConfigured, PhysicalIPv6: adapter.PhysicalIPUnavailable}}
	dns := &fallbackTestDNS{v6: []netip.Addr{v6}, v4: []netip.Addr{v4}}
	d := &fallbackTestDialer{}
	h := &Outbound{Adapter: outbound.NewAdapter(C.TypeDirect, "direct", []string{N.NetworkTCP}, nil), ctx: service.ContextWith[adapter.DNSRouter](t.Context(), dns), logger: log.NewNOPFactory().Logger(), network: n, dialer: d, adaptiveIPv4FallbackServers: []string{"direct-dns"}}
	metadata := &adapter.InboundContext{InboundType: C.TypeTun, RouteOutbound: "direct", Protocol: C.ProtocolTLS, Domain: "example.org", SniffedDomain: "example.org"}
	target := M.SocksaddrFrom(v6, 443)
	ctx := adapter.WithContext(t.Context(), metadata)
	conn, err := h.DialParallelNetwork(ctx, N.NetworkTCP, target, nil, nil, 0)
	require.NoError(t, err)
	require.NotNil(t, conn)
	conn.Close()
	require.Equal(t, []M.Socksaddr{target, M.SocksaddrFrom(v4, 443)}, d.targets)
	require.Len(t, dns.calls, 2)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	conn, err = h.DialParallelNetwork(canceled, N.NetworkTCP, target, nil, nil, 0)
	require.ErrorIs(t, err, syscall.ENETUNREACH)
	require.Nil(t, conn)
	require.Len(t, dns.calls, 2)
}

func TestFallbackRejectsNetworkChangeDuringOriginalDial(t *testing.T) {
	v6 := netip.MustParseAddr("2606:4700::1111")
	n := &fallbackTestNetwork{current: &adapter.NetworkInterface{PhysicalIPv4: adapter.PhysicalIPConfigured, PhysicalIPv6: adapter.PhysicalIPUnavailable}}
	dns := &fallbackTestDNS{v6: []netip.Addr{v6}, v4: []netip.Addr{netip.MustParseAddr("1.1.1.1")}}
	d := &fallbackTestDialer{onDial: func() { n.generation += 2 }}
	h := &Outbound{Adapter: outbound.NewAdapter(C.TypeDirect, "direct", []string{N.NetworkTCP}, nil), ctx: service.ContextWith[adapter.DNSRouter](t.Context(), dns), logger: log.NewNOPFactory().Logger(), network: n, dialer: d, adaptiveIPv4FallbackServers: []string{"direct-dns"}}
	ctx := adapter.WithContext(t.Context(), &adapter.InboundContext{InboundType: C.TypeTun, RouteOutbound: "direct", Protocol: C.ProtocolTLS, Domain: "example.org", SniffedDomain: "example.org"})
	conn, err := h.DialParallelNetwork(ctx, N.NetworkTCP, M.SocksaddrFrom(v6, 443), nil, nil, 0)
	if conn != nil {
		conn.Close()
	}
	require.ErrorIs(t, err, syscall.ENETUNREACH)
	require.Nil(t, conn)
	require.Empty(t, dns.calls)
	require.Len(t, d.targets, 1)
}

func TestFallbackRejectsNetworkChangeDuringRetryDial(t *testing.T) {
	v6 := netip.MustParseAddr("2606:4700::1111")
	n := &fallbackTestNetwork{current: &adapter.NetworkInterface{PhysicalIPv4: adapter.PhysicalIPConfigured, PhysicalIPv6: adapter.PhysicalIPUnavailable}}
	dns := &fallbackTestDNS{v6: []netip.Addr{v6}, v4: []netip.Addr{netip.MustParseAddr("1.1.1.1")}}
	d := &fallbackTestDialer{}
	d.onDial = func() {
		if len(d.targets) == 2 {
			n.generation += 2
		}
	}
	h := &Outbound{Adapter: outbound.NewAdapter(C.TypeDirect, "direct", []string{N.NetworkTCP}, nil), ctx: service.ContextWith[adapter.DNSRouter](t.Context(), dns), logger: log.NewNOPFactory().Logger(), network: n, dialer: d, adaptiveIPv4FallbackServers: []string{"direct-dns"}}
	ctx := adapter.WithContext(t.Context(), &adapter.InboundContext{InboundType: C.TypeTun, RouteOutbound: "direct", Protocol: C.ProtocolTLS, Domain: "example.org", SniffedDomain: "example.org"})
	conn, err := h.DialParallelNetwork(ctx, N.NetworkTCP, M.SocksaddrFrom(v6, 443), nil, nil, 0)
	if conn != nil {
		conn.Close()
	}
	require.ErrorIs(t, err, syscall.ENETUNREACH)
	require.Nil(t, conn)
	require.Len(t, dns.calls, 2)
	require.Len(t, d.targets, 2)
}
