//go:build with_lx_command

package dns

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/lxtrace"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/logger"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// lx: SPEC 139 §5.6 — fresh=true bypasses the DNS cache at every level: a
// nested lookup (the caller's options, not the test's) neither reads nor
// writes it. Without fresh, and without a trace, the cache works as before.

func freshTestClient() (*Client, *answerTransport) {
	client := NewClient(ClientOptions{Context: context.Background(), Logger: log.NewNOPFactory().NewLogger("dns")})
	transport := &answerTransport{TransportAdapter: NewTransportAdapter(C.DNSTypeUDP, "remote", nil)}
	return client, transport
}

var freshLookupOptions = adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}

func TestFreshLookupBypassesCacheRead_LX(t *testing.T) {
	client, transport := freshTestClient()
	_, err := client.Lookup(context.Background(), transport, "example.org", freshLookupOptions, nil)
	require.NoError(t, err)
	require.Equal(t, 1, transport.exchanges)

	trace := lxtrace.New(lxtrace.Options{Fresh: true, Probe: true})
	_, err = client.Lookup(lxtrace.With(context.Background(), trace), transport, "example.org", freshLookupOptions, nil)
	require.NoError(t, err)
	require.Equal(t, 2, transport.exchanges, "fresh asks the server despite a cached answer")
	summary := trace.Finish(nil)
	require.Len(t, summary.Stages, 1)
	require.Equal(t, lxtrace.OK, summary.Stages[0].Result)
	require.Empty(t, stageAttr(summary.Stages[0], "source"), "no REUSED cache stage")

	query := new(mDNS.Msg)
	query.SetQuestion("example.org.", mDNS.TypeA)
	trace = lxtrace.New(lxtrace.Options{Fresh: true, Probe: true})
	_, err = client.Exchange(lxtrace.With(context.Background(), trace), transport, query, adapter.DNSQueryOptions{}, nil)
	require.NoError(t, err)
	require.Equal(t, 3, transport.exchanges, "the Exchange path bypasses the cache too")
	trace.Finish(nil)
}

func TestFreshLookupBypassesCacheWrite_LX(t *testing.T) {
	client, transport := freshTestClient()
	trace := lxtrace.New(lxtrace.Options{Fresh: true, Probe: true})
	ctx := lxtrace.With(context.Background(), trace)
	_, err := client.Lookup(ctx, transport, "example.org", freshLookupOptions, nil)
	require.NoError(t, err)
	query := new(mDNS.Msg)
	query.SetQuestion("example.org.", mDNS.TypeA)
	_, err = client.Exchange(ctx, transport, query, adapter.DNSQueryOptions{}, nil)
	require.NoError(t, err)
	trace.Finish(nil)
	require.Equal(t, 2, transport.exchanges)

	_, err = client.Lookup(context.Background(), transport, "example.org", freshLookupOptions, nil)
	require.NoError(t, err)
	require.Equal(t, 3, transport.exchanges, "the test's answers were not cached")
}

func TestWarmLookupUsesCache_LX(t *testing.T) {
	client, transport := freshTestClient()
	_, err := client.Lookup(context.Background(), transport, "example.org", freshLookupOptions, nil)
	require.NoError(t, err)
	_, err = client.Lookup(context.Background(), transport, "example.org", freshLookupOptions, nil)
	require.NoError(t, err)
	require.Equal(t, 1, transport.exchanges, "no trace: the cache answers")

	trace := lxtrace.New(lxtrace.Options{Probe: true})
	_, err = client.Lookup(lxtrace.With(context.Background(), trace), transport, "example.org", freshLookupOptions, nil)
	require.NoError(t, err)
	require.Equal(t, 1, transport.exchanges, "fresh=false: the cache answers")
	summary := trace.Finish(nil)
	require.Len(t, summary.Stages, 1)
	require.Equal(t, lxtrace.Reused, summary.Stages[0].Result)
}

func TestTraceFreshOptionsNoTrace_LX(t *testing.T) {
	options := traceFreshOptions(context.Background(), adapter.DNSQueryOptions{})
	require.False(t, options.DisableCache)
	require.Zero(t, testing.AllocsPerRun(100, func() {
		traceFreshOptions(context.Background(), adapter.DNSQueryOptions{})
	}))
}

func TestClearCacheAcrossExchange(t *testing.T) {
	client, transport := freshTestClient()
	ctx := context.Background()
	lookup := func(domain string) {
		t.Helper()
		_, err := client.Lookup(ctx, transport, domain, freshLookupOptions, nil)
		require.NoError(t, err)
	}
	lookup("warm.example")
	lookup("warm.example")
	require.Equal(t, 1, transport.exchanges)

	query := new(mDNS.Msg).SetQuestion("pending.example.", mDNS.TypeA)
	op, _, status, err := client.beginExchange(ctx, transport, query, freshLookupOptions, nil, false)
	require.NoError(t, err)
	require.Equal(t, exchangeReady, status)
	defer op.release()
	response, err := transport.Exchange(ctx, query)
	require.NoError(t, err)
	client.ClearCache()
	lookup("warm.example")
	require.Equal(t, 3, transport.exchanges)

	_, err = client.finishExchange(transport, op, response)
	require.NoError(t, err)
	op.release()
	lookup("pending.example")
	require.Equal(t, 4, transport.exchanges, "discard pre-reset writes")
	lookup("pending.example")
	require.Equal(t, 4, transport.exchanges, "cache post-reset answers")
}

func TestOptimisticRefreshAcrossReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := NewClient(ClientOptions{Context: t.Context(), OptimisticTimeout: time.Hour, Logger: log.NewNOPFactory().Logger()})
		transport := &resetDuringAnswer{fakeDNSTransport: fakeDNSTransport{tag: "direct", address: netip.MustParseAddr("192.0.2.3")}}
		msg := new(mDNS.Msg).SetQuestion("refresh.example.", mDNS.TypeA)
		opts := adapter.DNSQueryOptions{}
		key := client.newCacheKey(transport, msg.Question[0], msg, opts)
		_, err := client.Exchange(t.Context(), transport, msg, opts, nil)
		require.NoError(t, err)
		time.Sleep(301 * time.Second)
		entered, release := make(chan struct{}), make(chan struct{})
		transport.beforeReply = func() { close(entered); <-release }
		cached, err := client.Exchange(t.Context(), transport, msg, opts, nil)
		require.NoError(t, err)
		require.Len(t, cached.Answer, 1)
		<-entered
		client.ClearCache()
		close(release)
		synctest.Wait()
		stale, _, _ := client.loadResponse(key)
		require.Nil(t, stale, "the old refresh must not even repopulate its retired key")
		transport.beforeReply = nil
		_, err = client.Exchange(t.Context(), transport, msg, opts, nil)
		require.NoError(t, err)
		require.EqualValues(t, 3, transport.queryCount.Load())
	})
}

type blockedPersistentCache struct {
	adapter.DNSCacheStore
	entered  chan struct{}
	release  chan struct{}
	message  []byte
	saves    int
	clearErr error
}

func (c *blockedPersistentCache) LoadDNSCache(string, string, uint16) ([]byte, time.Time, bool) {
	return c.message, time.Now().Add(time.Minute), c.message != nil
}

func (c *blockedPersistentCache) SaveDNSCacheAsync(_ string, _ string, _ uint16, msg []byte, _ time.Time, _ logger.Logger) {
	c.saves++
	c.message = msg
}

func (c *blockedPersistentCache) ClearDNSCache() error {
	if c.entered != nil {
		close(c.entered)
		<-c.release
	}
	if c.clearErr != nil {
		return c.clearErr
	}
	c.message = nil
	return nil
}

func TestPersistentCacheClearDoesNotBlockLookup(t *testing.T) {
	client, transport := freshTestClient()
	cache := &blockedPersistentCache{entered: make(chan struct{}), release: make(chan struct{})}
	client.dnsCache = cache
	lookup := func() error {
		_, err := client.Lookup(t.Context(), transport, "warm.example", freshLookupOptions, nil)
		return err
	}
	require.NoError(t, lookup())
	require.Equal(t, 1, cache.saves)
	clearDone := make(chan struct{})
	go func() {
		client.ClearCache()
		close(clearDone)
	}()
	<-cache.entered
	result := make(chan error, 1)
	go func() { result <- lookup() }()
	select {
	case err := <-result:
		close(cache.release)
		<-clearDone
		require.NoError(t, err)
	case <-time.After(time.Second):
		close(cache.release)
		<-clearDone
		<-result
		t.Fatal("lookup waited for a persistent cache clear")
	}
	require.Equal(t, 2, transport.exchanges, "the old cached answer must be bypassed")
	require.Equal(t, 1, cache.saves, "responses during the clear must not be persisted")
	require.NoError(t, lookup())
	require.NoError(t, lookup())
	require.Equal(t, 3, transport.exchanges, "the persistent cache must recover after the clear")
	require.Equal(t, 2, cache.saves)
}

func TestPersistentCacheBypassAfterClearFailure(t *testing.T) {
	client, transport := freshTestClient()
	cache := &blockedPersistentCache{clearErr: errors.New("disk unavailable")}
	client.dnsCache = cache
	lookup := func() {
		t.Helper()
		_, err := client.Lookup(t.Context(), transport, "warm.example", freshLookupOptions, nil)
		require.NoError(t, err)
	}
	lookup()
	client.ClearCache()
	lookup()
	require.Equal(t, 2, transport.exchanges, "old disk records must be bypassed after a failed clear")
	require.Equal(t, 1, cache.saves)
	cache.clearErr = nil
	client.ClearCache()
	lookup()
	lookup()
	require.Equal(t, 3, transport.exchanges)
	require.Equal(t, 2, cache.saves)
}
