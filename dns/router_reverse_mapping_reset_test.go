package dns

import (
	"context"
	"net/netip"
	"testing"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

type reverseMappingTestNetwork struct{ adapter.NetworkManager }

func (reverseMappingTestNetwork) FlushSystemDNSCache() {}

type resetDuringAnswer struct {
	fakeDNSTransport
	beforeReply func()
}

func (t *resetDuringAnswer) Exchange(ctx context.Context, msg *mDNS.Msg) (*mDNS.Msg, error) {
	if t.beforeReply != nil {
		t.beforeReply()
	}
	return t.fakeDNSTransport.Exchange(ctx, msg)
}

func (t *resetDuringAnswer) ExchangeAsync(ctx context.Context, msg *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	callback(t.Exchange(ctx, msg))
}

func TestReverseMappingAcrossReset(t *testing.T) {
	for _, mode := range []string{"sync", "async"} {
		t.Run(mode, func(t *testing.T) {
			ctx := service.ContextWith[adapter.NetworkManager](t.Context(), reverseMappingTestNetwork{})
			var options option.DNSOptions
			options.ReverseMapping = true
			router, err := NewRouter(ctx, log.NewNOPFactory(), options)
			require.NoError(t, err)
			addr := netip.MustParseAddr("192.0.2.7")
			transport := &resetDuringAnswer{fakeDNSTransport: fakeDNSTransport{tag: "direct", address: addr}}
			query := func(name string) {
				t.Helper()
				msg := new(mDNS.Msg).SetQuestion(name+".", mDNS.TypeA)
				opts := adapter.DNSQueryOptions{Transport: transport, DisableCache: true}
				var response *mDNS.Msg
				if mode == "async" {
					done := make(chan struct{})
					router.ExchangeAsync(ctx, msg, opts, func(resp *mDNS.Msg, e error) { response, err = resp, e; close(done) })
					<-done
				} else {
					response, err = router.Exchange(ctx, msg, opts)
				}
				require.NoError(t, err)
				require.Len(t, response.Answer, 1)
			}
			query("warm.example")
			name, found := router.LookupReverseMapping(addr)
			require.True(t, found)
			require.Equal(t, "warm.example", name)
			transport.beforeReply = router.ClearCache
			query("old.example")
			_, found = router.LookupReverseMapping(addr)
			require.False(t, found)
			transport.beforeReply = nil
			query("new.example")
			name, found = router.LookupReverseMapping(addr)
			require.True(t, found)
			require.Equal(t, "new.example", name)
		})
	}
}
