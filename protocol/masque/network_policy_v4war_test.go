package masque

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestV4WarMASQUENetworkPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		list option.NetworkList
		want []string
	}{
		{"default", "", []string{"tcp", "udp", "icmp"}},
		{"tcp", "tcp", []string{"tcp"}},
		{"udp", "udp", []string{"udp"}},
		{"both", "tcp\nudp", []string{"tcp", "udp"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			networks := clientNetworks(tc.list)
			if !slices.Equal(networks, tc.want) {
				t.Fatalf("networks: %v, want %v", networks, tc.want)
			}
			c := &ClientEndpoint{endpointBase: endpointBase{Adapter: endpoint.NewAdapter("masque-client", "test", networks, nil)}}
			for _, network := range []string{"tcp", "udp", "icmp"} {
				want := adapter.PreMatchReject
				if slices.Contains(tc.want, network) {
					want = adapter.PreMatchFlow
				}
				if got := c.PreMatchFlow(network, netip.Addr{}); got != want {
					t.Fatalf("%s: got %v, want %v", network, got, want)
				}
				if want == adapter.PreMatchReject {
					if _, err := c.DialContext(context.Background(), network, M.Socksaddr{}); err == nil {
						t.Fatalf("%s dial accepted", network)
					}
					if c.PreferredAddress(&adapter.InboundContext{Network: network}, netip.Addr{}) {
						t.Fatalf("%s preferred", network)
					}
				}
			}
			if !slices.Contains(tc.want, "udp") {
				if _, _, err := c.ListenPacketWithDestination(context.Background(), M.Socksaddr{}); err == nil {
					t.Fatal("UDP listen accepted")
				}
			}
		})
	}
}
