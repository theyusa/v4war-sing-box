package dns_test

import (
	"context"
	"testing"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/adblock"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

type preferredTestManager struct {
	adapter.DNSTransportManager
	tr adapter.DNSTransport
}

func (m *preferredTestManager) Transport(tag string) (adapter.DNSTransport, bool) { return m.tr, true }

type preferredTestHook struct{ *mockAdblockHook }

func (h *preferredTestHook) CheckDomainWithMetadata(domain string, meta *adapter.InboundContext) (dns.AdblockDecision, bool) {
	if meta != nil && meta.ProcessInfo != nil && len(meta.ProcessInfo.PackageNames) > 0 && meta.ProcessInfo.PackageNames[0] == "exempt" {
		return dns.AdblockDecision{}, false
	}
	if meta != nil && meta.Inbound == "temporary" {
		return dns.AdblockDecision{Reason: "temporary_allow"}, true
	}
	return h.CheckDomain(domain), true
}

func TestAdblockPreferredByRespectsScope(t *testing.T) {
	hook := &preferredTestHook{&mockAdblockHook{blocked: map[string]string{"ads.example.com": "ad"}}}
	ctx := dns.ContextWithAdblockHook(context.Background(), hook)
	tr, err := adblock.NewTransport(ctx, log.StdLogger(), "adblock", option.AdblockDNSServerOptions{})
	require.NoError(t, err)
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, &preferredTestManager{tr: tr})
	item := rule.NewPreferredByDNSItem(ctx, []string{"adblock"})
	require.NoError(t, item.Start())
	for _, app := range []string{"normal", "exempt", "temporary", "normal"} {
		meta := &adapter.InboundContext{Domain: "ads.example.com", Inbound: app, ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{app}}}
		require.Equal(t, app == "normal", item.Match(meta), app)
		before := len(hook.events)
		_, err = tr.Exchange(adapter.WithContext(ctx, meta), new(mDNS.Msg).SetQuestion("ads.example.com.", mDNS.TypeA))
		require.NoError(t, err)
		require.Equal(t, app == "normal", len(hook.events) > before, app)
	}
	// An explicitly disabled query must never fall back to the transport's hook.
	before := len(hook.events)
	_, err = tr.Exchange(dns.ContextWithoutAdblock(ctx), new(mDNS.Msg).SetQuestion("ads.example.com.", mDNS.TypeA))
	require.NoError(t, err)
	require.Len(t, hook.events, before)
}
