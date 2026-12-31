package dns

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type routerAdblockTestHook struct {
	enabled bool
	exempt  bool
}

func (h *routerAdblockTestHook) CheckDomain(domain string) AdblockDecision {
	if h.enabled && domain == "ads.example.org" {
		return AdblockDecision{Blocked: true, Reason: "ad"}
	}
	return AdblockDecision{}
}

func (*routerAdblockTestHook) RecordQuery(string, bool, string, int64) {}

func (h *routerAdblockTestHook) IsPackageBypassed(packages []string) bool {
	if !h.exempt || len(packages) == 0 {
		return false
	}
	for _, pkg := range packages {
		if pkg != "com.example.exempt" {
			return false
		}
	}
	return true
}

type metadataRouterAdblockTestHook struct{ *routerAdblockTestHook }

func (h *metadataRouterAdblockTestHook) CheckDomain(string) AdblockDecision {
	panic("contextual adblock must not use the domain-only decision")
}

func (h *metadataRouterAdblockTestHook) CheckDomainWithMetadata(domain string, metadata *adapter.InboundContext) (AdblockDecision, bool) {
	if metadata.Inbound != "tun-in" {
		return AdblockDecision{}, false
	}
	if metadata.ProcessInfo != nil && h.IsPackageBypassed(metadata.ProcessInfo.PackageNames) {
		return AdblockDecision{}, false
	}
	return h.routerAdblockTestHook.CheckDomain(domain), h.enabled
}

func TestAdblockRouterPackageBypassAndCache(t *testing.T) {
	for _, contextual := range []bool{false, true} {
		for _, mode := range []string{"exchange", "async", "lookup"} {
			name := mode
			if contextual {
				name += "/contextual"
			}
			t.Run(name, func(t *testing.T) {
				address := netip.MustParseAddr("192.0.2.10")
				transport := &fakeDNSTransport{
					tag:       "final",
					address:   address,
					rcode:     mDNS.RcodeSuccess,
					immediate: true,
				}

				hook := &routerAdblockTestHook{
					enabled: true,
					exempt:  true,
				}

				router := raceTestRouter(t, transport)
				var activeHook AdblockHook = hook
				if contextual {
					activeHook = &metadataRouterAdblockTestHook{hook}
				}
				router.ctx = ContextWithAdblockHook(context.Background(), activeHook)
				router.client = NewClient(ClientOptions{
					Context: context.Background(),
					Logger:  log.NewNOPFactory().Logger(),
				})

				inbound := "tun-in"
				query := func(packages []string, blocked bool) {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()

					metadata := &adapter.InboundContext{Inbound: inbound}
					if packages != nil {
						metadata.ProcessInfo = &adapter.ConnectionOwner{
							PackageNames: packages,
						}
					}
					ctx = adapter.WithContext(ctx, metadata)

					options := adapter.DNSQueryOptions{
						Strategy: C.DomainStrategyIPv4Only,
					}

					if mode == "lookup" {
						addresses, err := router.Lookup(ctx, "ads.example.org", options)
						if blocked {
							require.Error(t, err)
							require.Empty(t, addresses)
						} else {
							require.NoError(t, err)
							require.Contains(t, addresses, address)
						}
						return
					}

					message := new(mDNS.Msg)
					message.SetQuestion("ads.example.org.", mDNS.TypeA)

					var response *mDNS.Msg
					var err error

					if mode == "async" {
						type result struct {
							response *mDNS.Msg
							err      error
						}
						done := make(chan result, 1)
						router.ExchangeAsync(ctx, message, options, func(resp *mDNS.Msg, e error) {
							done <- result{resp, e}
						})
						select {
						case got := <-done:
							response, err = got.response, got.err
						case <-ctx.Done():
							t.Fatal("async DNS query timed out")
						}
					} else {
						response, err = router.Exchange(ctx, message, options)
					}

					require.NoError(t, err)
					require.NotNil(t, response)

					if blocked {
						require.Equal(t, mDNS.RcodeNameError, response.Rcode)
						require.Empty(t, response.Answer)
					} else {
						require.Equal(t, mDNS.RcodeSuccess, response.Rcode)
						require.Equal(t, address, responseAddress(t, response))
					}
				}

				exempt := []string{"com.example.exempt"}
				normal := []string{"com.example.normal"}

				// Blocked responses must not reach the upstream transport.
				query(normal, true)
				require.Zero(t, transport.queryCount.Load())

				// Exempt applications can resolve and populate the cache.
				query(exempt, false)
				require.Equal(t, int32(1), transport.queryCount.Load())

				query(exempt, false)
				require.Equal(t, int32(1), transport.queryCount.Load())

				// Cached answers must not bypass the AdBlock policy.
				query(normal, true)
				query(nil, true)
				query([]string{"com.example.exempt", "com.example.normal"}, true)
				if contextual {
					inbound = "mixed-in"
					query(normal, false)
					inbound = "tun-in"
					query(normal, true)
				}
				require.Equal(t, int32(1), transport.queryCount.Load())

				// Removing the exemption takes effect without restarting.
				hook.exempt = false
				query(exempt, true)
				require.Equal(t, int32(1), transport.queryCount.Load())

				// Disabling AdBlock restores resolution.
				hook.enabled = false
				query(normal, false)
				require.Equal(t, int32(1), transport.queryCount.Load())

				// Re-enabling AdBlock protects against warm cache answers.
				hook.enabled = true
				query(normal, true)
				require.Equal(t, int32(1), transport.queryCount.Load())
			})
		}
	}
}
