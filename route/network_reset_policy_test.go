package route

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

type networkResetPolicyTestPlatform struct {
	adapter.PlatformInterface
	fullReset bool
}

func (*networkResetPolicyTestPlatform) UsePlatformNetworkInterfaces() bool      { return false }
func (*networkResetPolicyTestPlatform) UsePlatformWIFIMonitor() bool            { return false }
func (p *networkResetPolicyTestPlatform) ResetConnectionsOnNetworkChange() bool { return p.fullReset }

type networkResetPolicyTestRouter struct {
	adapter.Router
	resets int
}

func (r *networkResetPolicyTestRouter) ResetNetwork() { r.resets++ }

type networkResetPolicyTestDNS struct {
	adapter.DNSRouter
	clears int
}

func (r *networkResetPolicyTestDNS) ClearCache() { r.clears++ }

type networkResetPolicyTestEndpoint struct {
	adapter.Endpoint
	updates int
}

func (e *networkResetPolicyTestEndpoint) InterfaceUpdated(context.Context) { e.updates++ }

type networkResetPolicyTestEndpoints struct {
	adapter.EndpointManager
	items []adapter.Endpoint
}

func (m *networkResetPolicyTestEndpoints) Endpoints() []adapter.Endpoint { return m.items }

type networkResetPolicyTestInbounds struct{ adapter.InboundManager }

func (*networkResetPolicyTestInbounds) Inbounds() []adapter.Inbound { return nil }

type networkResetPolicyTestOutbounds struct{ adapter.OutboundManager }

func (*networkResetPolicyTestOutbounds) Outbounds() []adapter.Outbound { return nil }

func TestDefaultInterfaceUpdateHonorsConnectionResetPolicy(t *testing.T) {
	router := new(networkResetPolicyTestRouter)
	dns := new(networkResetPolicyTestDNS)
	ctx := service.ContextWith[adapter.DNSRouter](t.Context(), dns)
	platform := new(networkResetPolicyTestPlatform)
	endpoint := new(networkResetPolicyTestEndpoint)
	connections := new(countingConnectionManager)
	nm := &NetworkManager{
		ctx: ctx, logger: log.NewNOPFactory().Logger(), router: router, platformInterface: platform, connectionManager: connections,
		endpoint: &networkResetPolicyTestEndpoints{items: []adapter.Endpoint{endpoint}},
		inbound:  &networkResetPolicyTestInbounds{}, outbound: &networkResetPolicyTestOutbounds{},
	}
	iface := &control.Interface{Name: "wlan0", Index: 12}
	update := func() {
		nm.networkResetPending = true
		nm.updateInterface(ctx, iface)
	}
	update()
	require.Zero(t, connections.closeAllCalls)
	require.Zero(t, endpoint.updates)
	require.Equal(t, 1, router.resets)
	require.Equal(t, 1, dns.clears)

	platform.fullReset = true
	update()
	require.Equal(t, 1, connections.closeAllCalls)
	require.Equal(t, 1, endpoint.updates)
	require.Equal(t, 2, router.resets)

	platform.fullReset = false
	nm.ResetNetwork(ctx)
	require.Equal(t, 2, connections.closeAllCalls)
	require.Equal(t, 2, endpoint.updates)
	require.Equal(t, 3, router.resets)
	require.Equal(t, 1, dns.clears)

	// Platforms that do not provide a reset policy retain the full reset default.
	nm.platformInterface = struct{ adapter.PlatformInterface }{platform}
	update()
	require.Equal(t, 3, connections.closeAllCalls)
	require.Equal(t, 3, endpoint.updates)
	require.Equal(t, 4, router.resets)
	require.Equal(t, 1, dns.clears)
}
