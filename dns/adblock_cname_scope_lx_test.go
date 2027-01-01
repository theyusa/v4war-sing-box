package dns

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/stretchr/testify/require"
)

func TestAdblockNestedLookupScope(t *testing.T) {
	for _, mode := range []string{"explicit", "exempt"} {
		t.Run(mode, func(t *testing.T) {
			transport := &cnameTestTransport{fakeDNSTransport: fakeDNSTransport{tag: "final"}}
			hook := &cnameTestHook{enabled: true}
			router := raceTestRouter(t)
			router.transport = &fakeDNSTransportManager{defaultTransport: transport}
			router.ctx = ContextWithAdblockHook(context.Background(), hook)
			router.client = NewClient(ClientOptions{Context: context.Background(), Logger: log.NewNOPFactory().Logger()})
			outer := &cnameInspection{hook: hook, domain: "outer.example"}
			ctx := context.WithValue(context.Background(), cnameInspectionKey{}, outer)
			options := adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}
			if mode == "explicit" {
				options.Transport = transport
			} else {
				ctx = adapter.WithContext(ctx, &adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{"exempt"}}})
			}
			for range 2 {
				addresses, err := router.Lookup(ctx, "site.example", options)
				require.NoError(t, err)
				require.NotEmpty(t, addresses)
				require.Nil(t, outer.blocked.Load())
				require.Nil(t, outer.temporary.Load())
				require.Empty(t, hook.events)
			}
			require.Equal(t, int32(1), transport.queryCount.Load())
		})
	}
}
