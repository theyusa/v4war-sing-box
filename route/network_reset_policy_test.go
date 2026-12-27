package route

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/stretchr/testify/require"
	"testing/synctest"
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

type resetPolicyDefaultMonitor struct {
	tun.DefaultInterfaceMonitor
	iface *control.Interface
}

func (m *resetPolicyDefaultMonitor) DefaultInterface() *control.Interface { return m.iface }

func TestNetworkLossCancelsStaleUpdateAndRecoversWithPolicyDisabled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := pause.WithDefaultManager(t.Context())
		dns := new(networkResetPolicyTestDNS)
		ctx = service.ContextWith[adapter.DNSRouter](ctx, dns)
		router := new(networkResetPolicyTestRouter)
		connections := new(countingConnectionManager)
		iface := &control.Interface{Name: "wlan0", Index: 12}
		monitor := &resetPolicyDefaultMonitor{iface: iface}
		nm := &NetworkManager{
			ctx: ctx, startedCtx: ctx, logger: log.NewNOPFactory().Logger(), router: router,
			platformInterface: new(networkResetPolicyTestPlatform), connectionManager: connections,
			endpoint: &networkResetPolicyTestEndpoints{}, inbound: &networkResetPolicyTestInbounds{}, outbound: &networkResetPolicyTestOutbounds{},
			interfaceMonitor: monitor, pauseManager: service.FromContext[pause.Manager](ctx),
		}
		nm.resetRunAccess.Lock()
		nm.notifyInterfaceUpdate(iface, 0)
		monitor.iface = nil
		nm.notifyInterfaceUpdate(nil, 0)
		require.True(t, nm.pauseManager.IsNetworkPaused())
		nm.resetRunAccess.Unlock()
		synctest.Wait()
		require.Zero(t, router.resets, "an obsolete online update must not reset pools while offline")
		require.True(t, nm.networkResetPending)
		monitor.iface = iface
		nm.notifyInterfaceUpdate(iface, 0)
		synctest.Wait()
		require.False(t, nm.pauseManager.IsNetworkPaused())
		require.Equal(t, 1, router.resets)
		require.Equal(t, 1, dns.clears)
		require.Zero(t, connections.closeAllCalls)
		require.False(t, nm.networkResetPending)
	})
}

type blockingResetPolicyPlatform struct {
	networkResetPolicyTestPlatform
	entered chan struct{}
	release chan struct{}
}

func (p *blockingResetPolicyPlatform) ResetConnectionsOnNetworkChange() bool {
	p.entered <- struct{}{}
	<-p.release
	return p.fullReset
}

func TestNetworkLossDuringResetPolicyLookup(t *testing.T) {
	for _, fullReset := range []bool{false, true} {
		name := "preserve"
		if fullReset {
			name = "full"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := pause.WithDefaultManager(t.Context())
				dns := new(networkResetPolicyTestDNS)
				ctx = service.ContextWith[adapter.DNSRouter](ctx, dns)
				router := new(networkResetPolicyTestRouter)
				connections := new(countingConnectionManager)
				iface := &control.Interface{Name: "wlan0", Index: 12}
				monitor := &resetPolicyDefaultMonitor{iface: iface}
				platform := &blockingResetPolicyPlatform{networkResetPolicyTestPlatform: networkResetPolicyTestPlatform{fullReset: fullReset}, entered: make(chan struct{}), release: make(chan struct{})}
				nm := &NetworkManager{ctx: ctx, startedCtx: ctx, logger: log.NewNOPFactory().Logger(), router: router, platformInterface: platform, connectionManager: connections, endpoint: &networkResetPolicyTestEndpoints{}, inbound: &networkResetPolicyTestInbounds{}, outbound: &networkResetPolicyTestOutbounds{}, interfaceMonitor: monitor, pauseManager: service.FromContext[pause.Manager](ctx)}
				nm.notifyInterfaceUpdate(iface, 0)
				<-platform.entered
				monitor.iface = nil
				nm.notifyInterfaceUpdate(nil, 0)
				close(platform.release)
				synctest.Wait()
				require.Zero(t, router.resets)
				require.Zero(t, connections.closeAllCalls)
				require.Zero(t, dns.clears)
				require.True(t, nm.networkResetPending)
				monitor.iface = iface
				nm.notifyInterfaceUpdate(iface, 0)
				<-platform.entered
				synctest.Wait()
				require.Equal(t, 1, router.resets)
				if fullReset {
					require.Equal(t, 1, connections.closeAllCalls)
				} else {
					require.Zero(t, connections.closeAllCalls)
					require.Equal(t, 1, dns.clears)
				}
				require.False(t, nm.networkResetPending)
			})
		})
	}
}

func TestRapidInterfaceABAOnlyResetsLatestGeneration(t *testing.T) {
	for _, fullReset := range []bool{false, true} {
		name := "preserve"
		if fullReset {
			name = "full"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := pause.WithDefaultManager(t.Context())
				dns := new(networkResetPolicyTestDNS)
				ctx = service.ContextWith[adapter.DNSRouter](ctx, dns)
				router := new(networkResetPolicyTestRouter)
				connections := new(countingConnectionManager)
				a := &control.Interface{Name: "wlan0", Index: 12}
				b := &control.Interface{Name: "rmnet0", Index: 13}
				monitor := &resetPolicyDefaultMonitor{iface: a}
				platform := &blockingResetPolicyPlatform{networkResetPolicyTestPlatform: networkResetPolicyTestPlatform{fullReset: fullReset}, entered: make(chan struct{}), release: make(chan struct{})}
				nm := &NetworkManager{ctx: ctx, startedCtx: ctx, logger: log.NewNOPFactory().Logger(), router: router, platformInterface: platform, connectionManager: connections, endpoint: &networkResetPolicyTestEndpoints{}, inbound: &networkResetPolicyTestInbounds{}, outbound: &networkResetPolicyTestOutbounds{}, interfaceMonitor: monitor, pauseManager: service.FromContext[pause.Manager](ctx)}
				nm.notifyInterfaceUpdate(a, 0)
				<-platform.entered
				monitor.iface = b
				nm.notifyInterfaceUpdate(b, 0)
				monitor.iface = a
				nm.notifyInterfaceUpdate(a, 0)
				platform.release <- struct{}{}
				<-platform.entered
				require.Zero(t, router.resets, "obsolete A generation must not reset the latest A")
				require.Equal(t, uint64(3), nm.NetworkGeneration())
				close(platform.release)
				synctest.Wait()
				require.Equal(t, 1, router.resets)
				require.False(t, nm.networkResetPending)
				if fullReset {
					require.Equal(t, 1, connections.closeAllCalls)
				} else {
					require.Zero(t, connections.closeAllCalls)
					require.Equal(t, 1, dns.clears)
				}
			})
		})
	}
}

type dnsSnapshotTestPlatform struct {
	networkResetPolicyTestPlatform
	interfaces []adapter.NetworkInterface
}

func (*dnsSnapshotTestPlatform) UsePlatformNetworkInterfaces() bool { return true }
func (p *dnsSnapshotTestPlatform) NetworkInterfaces() ([]adapter.NetworkInterface, error) {
	return p.interfaces, nil
}
func TestDefaultInterfaceDNSAndAddressFamilyChangesInvalidateCache(t *testing.T) {
	dns := new(networkResetPolicyTestDNS)
	ctx := service.ContextWith[adapter.DNSRouter](t.Context(), dns)
	iface := control.Interface{Name: "wlan0", Index: 12, Flags: net.FlagUp}
	old := adapter.NetworkInterface{Interface: iface, DNSServers: []string{"192.0.2.53"}}
	platform := &dnsSnapshotTestPlatform{interfaces: []adapter.NetworkInterface{old}}
	connections := new(countingConnectionManager)
	nm := &NetworkManager{ctx: ctx, logger: log.NewNOPFactory().Logger(), platformInterface: platform, interfaceFinder: control.NewDefaultInterfaceFinder(), interfaceMonitor: &resetPolicyDefaultMonitor{iface: &iface}, connectionManager: connections}
	nm.networkInterfaces.Store([]adapter.NetworkInterface{old})
	require.NoError(t, nm.UpdateInterfaces())
	require.Zero(t, dns.clears)
	changed := old
	changed.DNSServers = []string{"192.0.2.54"}
	platform.interfaces = []adapter.NetworkInterface{changed}
	require.NoError(t, nm.UpdateInterfaces())
	require.Equal(t, 1, dns.clears)
	require.Equal(t, uint64(1), nm.NetworkGeneration())
	require.Zero(t, connections.closeAllCalls)
	require.NoError(t, nm.UpdateInterfaces())
	require.Equal(t, 1, dns.clears)
	require.Equal(t, uint64(1), nm.NetworkGeneration())

	changed.PhysicalIPv6 = adapter.PhysicalIPUnavailable
	platform.interfaces = []adapter.NetworkInterface{changed}
	require.NoError(t, nm.UpdateInterfaces())
	require.Equal(t, 2, dns.clears)
	require.Equal(t, uint64(2), nm.NetworkGeneration())

	changed.PhysicalIPv6 = adapter.PhysicalIPUnknown
	platform.interfaces = []adapter.NetworkInterface{changed}
	require.NoError(t, nm.UpdateInterfaces())
	require.Equal(t, 3, dns.clears)
	require.Equal(t, uint64(3), nm.NetworkGeneration())

	changed.PhysicalIPv4 = adapter.PhysicalIPConfigured
	platform.interfaces = []adapter.NetworkInterface{changed}
	require.NoError(t, nm.UpdateInterfaces())
	require.Equal(t, 4, dns.clears)
	require.Equal(t, uint64(4), nm.NetworkGeneration())
	require.Zero(t, connections.closeAllCalls)
}
