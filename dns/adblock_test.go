package dns_test

import (
	"context"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/adblock"
	"github.com/sagernet/sing-box/log"

	mDNS "github.com/miekg/dns"
)

type mockAdblockHook struct {
	mu      sync.Mutex
	blocked map[string]string
	events  []mockQueryEvent
}

type mockQueryEvent struct {
	domain  string
	blocked bool
	reason  string
}

func (m *mockAdblockHook) CheckDomain(domain string) dns.AdblockDecision {
	if reason, ok := m.blocked[domain]; ok {
		return dns.AdblockDecision{Blocked: true, Reason: reason}
	}
	return dns.AdblockDecision{}
}

func (m *mockAdblockHook) RecordQuery(domain string, blocked bool, reason string, timestampMs int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, mockQueryEvent{domain: domain, blocked: blocked, reason: reason})
}

func TestAdblockTransportAndHookContext(t *testing.T) {
	hook := &mockAdblockHook{
		blocked: map[string]string{"ads.example.com": "ad"},
	}

	ctx := dns.ContextWithAdblockHook(context.Background(), hook)
	if got := dns.AdblockHookFromContext(ctx); got == nil {
		t.Fatal("expected AdblockHookFromContext to return attached hook")
	}
	disabledCtx := dns.ContextWithoutAdblock(ctx)
	if got := dns.AdblockHookFromContext(disabledCtx); got != nil {
		t.Fatal("expected ContextWithoutAdblock to suppress hook")
	}

	registry := dns.NewTransportRegistry()
	adblock.RegisterTransport(registry)

	rawOpts, ok := registry.CreateOptions("adblock")
	if !ok {
		t.Fatal("expected adblock transport options to be registered")
	}
	tr, err := registry.CreateDNSTransport(ctx, log.StdLogger(), "adblock-dns", "adblock", rawOpts)
	if err != nil {
		t.Fatalf("CreateDNSTransport failed: %v", err)
	}

	pref, ok := tr.(adapter.DNSTransportWithPreferredDomain)
	if !ok {
		t.Fatal("expected Transport to implement DNSTransportWithPreferredDomain")
	}
	if !pref.PreferredDomain("ads.example.com.") {
		t.Fatal("expected ads.example.com to be preferred by adblock transport")
	}
	if pref.PreferredDomain("clean.example.com.") {
		t.Fatal("expected clean.example.com not to be preferred by adblock transport")
	}

	req := new(mDNS.Msg)
	req.SetQuestion("ads.example.com.", mDNS.TypeA)
	resp, err := tr.Exchange(ctx, req)
	if err != nil {
		t.Fatalf("Exchange failed: %v", err)
	}
	if resp.Rcode != mDNS.RcodeNameError {
		t.Fatalf("expected NXDOMAIN (%d), got %d", mDNS.RcodeNameError, resp.Rcode)
	}
	if len(hook.events) != 1 || !hook.events[0].blocked || hook.events[0].reason != "ad" {
		t.Fatalf("unexpected logged events: %+v", hook.events)
	}
}

func TestAdblockHookContextOverride(t *testing.T) {
	hook := &mockAdblockHook{}

	disabledThenHooked := dns.ContextWithAdblockHook(dns.ContextWithoutAdblock(context.Background()), hook)
	if got := dns.AdblockHookFromContext(disabledThenHooked); got != hook {
		t.Fatalf("expected ContextWithAdblockHook to override ContextWithoutAdblock, got %v", got)
	}

	hookedThenDisabled := dns.ContextWithoutAdblock(dns.ContextWithAdblockHook(context.Background(), hook))
	if got := dns.AdblockHookFromContext(hookedThenDisabled); got != nil {
		t.Fatalf("expected ContextWithoutAdblock to suppress prior hook, got %v", got)
	}
}
