package dns

import (
	"context"
	"net/netip"
	"testing"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/stretchr/testify/require"
)

type adaptiveDirectTestNetwork struct {
	adapter.NetworkManager
	current *adapter.NetworkInterface
}

func (n *adaptiveDirectTestNetwork) DefaultNetworkInterface() *adapter.NetworkInterface {
	return n.current
}

type adaptiveFakeIPTransport struct{ fakeDNSTransport }

func (*adaptiveFakeIPTransport) Type() string { return C.DNSTypeFakeIP }

func TestAdaptiveDirectAAAAPolicy(t *testing.T) {
	n := &adaptiveDirectTestNetwork{current: &adapter.NetworkInterface{PhysicalIPv4: adapter.PhysicalIPConfigured, PhysicalIPv6: adapter.PhysicalIPUnavailable}}
	client := NewClient(ClientOptions{Context: context.Background(), Logger: log.NewNOPFactory().Logger(), AdaptiveDirectServers: []string{"direct-a"}})
	client.networkManager = n
	direct := &fakeDNSTransport{tag: "direct-a", address: netip.MustParseAddr("2001:db8::1")}
	remote := &fakeDNSTransport{tag: "remote", address: netip.MustParseAddr("2001:db8::1")}
	query := func(transport adapter.DNSTransport, name string, strategy C.DomainStrategy, dnssec, async bool, wantEmpty bool) {
		t.Helper()
		msg := new(mdns.Msg).SetQuestion(name, mdns.TypeAAAA)
		if dnssec {
			msg.SetEdns0(1232, true)
		}
		opts := adapter.DNSQueryOptions{Strategy: strategy, DisableCache: true}
		var response *mdns.Msg
		var err error
		if async {
			done := make(chan struct{})
			client.ExchangeAsync(t.Context(), transport, msg, opts, nil, func(r *mdns.Msg, e error) { response, err = r, e; close(done) })
			<-done
		} else {
			response, err = client.Exchange(t.Context(), transport, msg, opts, nil)
		}
		require.NoError(t, err)
		require.Equal(t, wantEmpty, len(response.Answer) == 0)
	}
	query(direct, "public.example.", C.DomainStrategyAsIS, false, false, true)
	query(direct, "public.example.", C.DomainStrategyAsIS, false, true, true)
	require.Zero(t, direct.queryCount.Load())
	fake := &adaptiveFakeIPTransport{fakeDNSTransport: fakeDNSTransport{tag: "direct-a", address: netip.MustParseAddr("2001:db8::1")}}
	query(fake, "public.example.", C.DomainStrategyAsIS, false, false, false)
	a := &fakeDNSTransport{tag: "direct-a", address: netip.MustParseAddr("192.0.2.1")}
	response, err := client.Exchange(t.Context(), a, new(mdns.Msg).SetQuestion("public.example.", mdns.TypeA), adapter.DNSQueryOptions{DisableCache: true}, nil)
	require.NoError(t, err)
	require.Len(t, response.Answer, 1)
	query(remote, "public.example.", C.DomainStrategyAsIS, false, false, false)
	query(direct, "public.example.", C.DomainStrategyIPv6Only, false, false, false)
	query(direct, "public.example.", C.DomainStrategyAsIS, true, false, false)
	query(direct, "printer.local.", C.DomainStrategyAsIS, false, false, false)
	n.current.PhysicalIPv6 = adapter.PhysicalIPUnknown
	query(direct, "public.example.", C.DomainStrategyAsIS, false, false, false)
	n.current.PhysicalIPv6 = adapter.PhysicalIPConfigured
	query(direct, "public.example.", C.DomainStrategyAsIS, false, true, false)
	n.current.PhysicalIPv4 = adapter.PhysicalIPUnavailable
	query(direct, "public.example.", C.DomainStrategyAsIS, false, false, false)
	n.current = nil
	query(direct, "public.example.", C.DomainStrategyAsIS, false, false, false)
}

func TestFallbackDNSRejectsNonDirectTransport(t *testing.T) {
	remote := &fakeDNSTransport{tag: "final", address: netip.MustParseAddr("192.0.2.8")}
	router := raceTestRouter(t, remote)
	opts := adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only, AllowedTransportTags: []string{"direct"}}
	_, err := router.Lookup(t.Context(), "example.org", opts)
	require.Error(t, err)
	require.Zero(t, remote.queryCount.Load())
	opts.AllowedTransportTags = []string{"final"}
	addresses, err := router.Lookup(t.Context(), "example.org", opts)
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{remote.address}, addresses)
	require.EqualValues(t, 1, remote.queryCount.Load())
}

func TestWarmLookupRejectsExcludedTransport(t *testing.T) {
	client := NewClient(ClientOptions{Context: t.Context(), Logger: log.NewNOPFactory().Logger()})
	remote := &fakeDNSTransport{tag: "final", address: netip.MustParseAddr("192.0.2.8")}
	opts := adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}
	addresses, err := client.Lookup(t.Context(), remote, "example.org", opts, nil)
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{remote.address}, addresses)
	opts.AllowedTransportTags = []string{"direct"}
	addresses, err = client.Lookup(t.Context(), remote, "example.org", opts, nil)
	require.Error(t, err)
	require.Empty(t, addresses)
	require.EqualValues(t, 1, remote.queryCount.Load())
}

func TestAdaptiveDirectWarmAAAAAfterIPv6Loss(t *testing.T) {
	network := &adaptiveDirectTestNetwork{current: &adapter.NetworkInterface{
		PhysicalIPv4: adapter.PhysicalIPConfigured,
		PhysicalIPv6: adapter.PhysicalIPConfigured,
	}}
	client := NewClient(ClientOptions{Context: t.Context(), Logger: log.NewNOPFactory().Logger(), AdaptiveDirectServers: []string{"direct-a"}})
	client.networkManager = network
	transport := &fakeDNSTransport{tag: "direct-a", address: netip.MustParseAddr("2001:db8::1")}
	lookup := func() ([]netip.Addr, error) {
		return client.lookupToExchange(t.Context(), transport, "example.org.", mdns.TypeAAAA, adapter.DNSQueryOptions{}, nil)
	}
	addresses, err := lookup()
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{transport.address}, addresses)
	addresses, err = lookup()
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{transport.address}, addresses)
	require.EqualValues(t, 1, transport.queryCount.Load())

	network.current.PhysicalIPv6 = adapter.PhysicalIPUnavailable
	addresses, err = lookup()
	require.NoError(t, err)
	require.Empty(t, addresses)
	require.EqualValues(t, 1, transport.queryCount.Load())
}
