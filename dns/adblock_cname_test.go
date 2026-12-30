package dns

import (
	"context"
	"fmt"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/stretchr/testify/require"
)

func cnameTestRecord(text string) mDNS.RR {
	rr, err := mDNS.NewRR(text)
	if err != nil {
		panic(err)
	}
	if a, ok := rr.(*mDNS.A); ok {
		a.A = a.A.To4()
	}
	return rr
}

type cnameTestTransport struct{ fakeDNSTransport }

func (t *cnameTestTransport) Exchange(_ context.Context, request *mDNS.Msg) (*mDNS.Msg, error) {
	t.queryCount.Add(1)
	response := new(mDNS.Msg).SetReply(request)
	response.Answer = []mDNS.RR{
		cnameTestRecord("unrelated.example. 300 IN CNAME ignored.example."),
		cnameTestRecord("tracker.example. 300 IN A 192.0.2.20"),
		cnameTestRecord("tracker.example. 300 IN AAAA 2001:db8::20"),
		cnameTestRecord("site.example. 300 IN CNAME bridge.example."),
		cnameTestRecord("bridge.example. 300 IN CNAME tracker.example."),
	}
	return response, nil
}

func (t *cnameTestTransport) ExchangeAsync(ctx context.Context, request *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	callback(t.Exchange(ctx, request))
}

type cnameTestHook struct {
	enabled   bool
	temporary bool
	events    []AdblockDecision
}

func (*cnameTestHook) CheckDomain(string) AdblockDecision { return AdblockDecision{} }
func (h *cnameTestHook) CNAMEEnabled() bool               { return h.enabled }
func (*cnameTestHook) CheckCNAME(_, target string) AdblockDecision {
	return AdblockDecision{Blocked: target == "tracker.example", Reason: "ad"}
}
func (h *cnameTestHook) CheckCNAMEWithMetadata(original, target string, metadata *adapter.InboundContext) AdblockDecision {
	if h.temporary && metadata != nil && metadata.ProcessInfo != nil && len(metadata.ProcessInfo.PackageNames) == 1 &&
		metadata.ProcessInfo.PackageNames[0] == "normal" && original == "site.example" && target == "tracker.example" {
		return AdblockDecision{Reason: "temporary_allow"}
	}
	decision := h.CheckCNAME(original, target)
	if !decision.Blocked {
		decision.Reason = ""
	}
	return decision
}

func (*cnameTestHook) IsPackageBypassed(packages []string) bool {
	return len(packages) == 1 && packages[0] == "exempt"
}
func (h *cnameTestHook) RecordQuery(_ string, blocked bool, reason string, _ int64) {
	h.events = append(h.events, AdblockDecision{Blocked: blocked, Reason: reason})
}

func TestAdblockCNAMECacheIsolation(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		for _, mode := range []string{"exchange", "async", "lookup4", "lookup6", "lookupDual"} {
			t.Run(fmt.Sprintf("%s/legacy=%v", mode, legacy), func(t *testing.T) {
				transport := &cnameTestTransport{fakeDNSTransport: fakeDNSTransport{tag: "final"}}
				hook := &cnameTestHook{enabled: true}
				router := raceTestRouter(t)
				router.legacyDNSMode = legacy
				router.transport = &fakeDNSTransportManager{defaultTransport: transport}
				router.ctx = ContextWithAdblockHook(context.Background(), hook)
				router.client = NewClient(ClientOptions{Context: context.Background(), Logger: log.NewNOPFactory().Logger()})
				query := func(app string, blocked bool) {
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					ctx = adapter.WithContext(ctx, &adapter.InboundContext{ProcessInfo: &adapter.ConnectionOwner{PackageNames: []string{app}}})
					options := adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only}
					if mode == "lookup6" {
						options.Strategy = C.DomainStrategyIPv6Only
					}
					if mode == "lookupDual" {
						options.Strategy = C.DomainStrategyPreferIPv6
					}
					before := len(hook.events)
					switch mode {
					case "lookup4", "lookup6", "lookupDual":
						addresses, err := router.Lookup(ctx, "site.example", options)
						if blocked {
							require.Error(t, err)
							require.Empty(t, addresses)
						} else {
							require.NoError(t, err)
							require.NotEmpty(t, addresses)
						}
					default:
						request := new(mDNS.Msg).SetQuestion("site.example.", mDNS.TypeA)
						var response *mDNS.Msg
						var err error
						if mode == "async" {
							done := make(chan struct{})
							router.ExchangeAsync(ctx, request, options, func(msg *mDNS.Msg, e error) { response, err = msg, e; close(done) })
							select {
							case <-done:
							case <-ctx.Done():
								t.Fatal(ctx.Err())
							}
						} else {
							response, err = router.Exchange(ctx, request, options)
						}
						require.NoError(t, err)
						if blocked {
							require.Equal(t, mDNS.RcodeNameError, response.Rcode)
						} else {
							require.Equal(t, mDNS.RcodeSuccess, response.Rcode)
							require.NotEmpty(t, response.Answer)
						}
					}
					if app == "exempt" {
						require.Len(t, hook.events, before)
						return
					}
					require.Len(t, hook.events, before+1)
					require.Equal(t, blocked, hook.events[before].Blocked)
					if blocked {
						require.Equal(t, "cname:ad:tracker.example", hook.events[before].Reason)
					}
				}
				query("normal", true) // Cold block populates the cache with the raw reply.
				count := transport.queryCount.Load()
				if mode == "lookupDual" {
					require.Equal(t, int32(2), count)
				} else {
					require.Equal(t, int32(1), count)
				}
				query("exempt", false)
				query("normal", true)
				hook.temporary = true
				query("normal", false)
				require.Equal(t, "cname:temporary_allow:tracker.example", hook.events[len(hook.events)-1].Reason)
				query("other", true)
				hook.temporary = false
				query("normal", true)
				hook.enabled = false
				query("normal", false)
				hook.enabled = true
				query("normal", true)
				require.Equal(t, count, transport.queryCount.Load())
				// Warm the cache while disabled, then enable without a cache reset.
				router.client.ClearCache()
				hook.enabled = false
				query("normal", false)
				count = transport.queryCount.Load()
				hook.enabled = true
				query("normal", true)
				require.Equal(t, count, transport.queryCount.Load())
			})
		}
	}
}

func TestAdblockCNAMEChainValidation(t *testing.T) {
	request := new(mDNS.Msg).SetQuestion("SiTe.ExAmPlE.", mDNS.TypeA)
	root := cnameTestRecord("site.example. 300 IN CNAME target.example.")
	terminal := cnameTestRecord("target.example. 300 IN A 192.0.2.20")
	extra := cnameTestRecord("unrelated.example. 300 IN CNAME tracker.example.")
	response := func(records ...mDNS.RR) *mDNS.Msg {
		msg := new(mDNS.Msg).SetReply(request)
		msg.Answer = records
		msg.Extra = []mDNS.RR{terminal, extra}
		return msg
	}
	require.Equal(t, []string{"target.example"}, cnameTargets(request, response(extra, terminal, root)))
	require.Empty(t, cnameTargets(request, response(extra, terminal)))
	require.Empty(t, cnameTargets(request, response(root))) // Target data in Additional is ignored.
	require.Empty(t, cnameTargets(request, response(root, terminal, cnameTestRecord("target.example. 300 IN CNAME site.example."))))
	require.Empty(t, cnameTargets(request, response(root, terminal, cnameTestRecord("site.example. 300 IN CNAME conflict.example."))))
	long := []mDNS.RR{cnameTestRecord("site.example. 300 IN CNAME n0.example.")}
	for index := 0; index < 16; index++ {
		long = append(long, cnameTestRecord(fmt.Sprintf("n%d.example. 300 IN CNAME n%d.example.", index, index+1)))
	}
	long = append(long, cnameTestRecord("n16.example. 300 IN A 192.0.2.20"))
	require.Empty(t, cnameTargets(request, response(long...)))
}

type cnameFakeIPTransport struct{ cnameTestTransport }

func (*cnameFakeIPTransport) Type() string { return C.DNSTypeFakeIP }

func TestAdblockCNAMESkipsFakeIP(t *testing.T) {
	request := new(mDNS.Msg).SetQuestion("site.example.", mDNS.TypeA)
	transport := new(cnameFakeIPTransport)
	response, err := transport.Exchange(context.Background(), request)
	require.NoError(t, err)
	inspection := &cnameInspection{hook: &cnameTestHook{enabled: true}, domain: "site.example"}
	require.False(t, inspection.inspect(transport, request, response))
	require.Nil(t, inspection.blocked.Load())
}
