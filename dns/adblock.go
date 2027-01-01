package dns

import (
	"context"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"

	mDNS "github.com/miekg/dns"
)

// AdblockDecision describes whether a domain is blocked by the shared Go adblock engine.
type AdblockDecision struct {
	Blocked bool
	Reason  string
}

// AdblockHook is implemented by the embedding host (e.g. V4WarLiteCore) to
// evaluate DNS queries in-process and record query log events.
type AdblockHook interface {
	CheckDomain(domain string) AdblockDecision
	RecordQuery(domain string, blocked bool, reason string, timestampMs int64)
}

// MetadataAdblockHook lets the embedding instance apply the same policy to DNS
// and connections. evaluated is false for traffic outside the adblock scope.
type MetadataAdblockHook interface {
	AdblockHook
	CheckDomainWithMetadata(domain string, metadata *adapter.InboundContext) (decision AdblockDecision, evaluated bool)
}

// EvaluateTransportAdblock uses the instance policy unless the query
// explicitly overrides or disables it. Preserve the caller's routing metadata.
func EvaluateTransportAdblock(instance, query context.Context, domain string, metadata *adapter.InboundContext) (AdblockHook, AdblockDecision, bool) {
	if query != nil && (query.Value(adblockHookKey{}) != nil || query.Value(adblockDisabledKey{}) != nil) {
		instance = query
	}
	if metadata == nil {
		metadata = &adapter.InboundContext{Domain: domain}
	} else if metadata.Domain != domain {
		copy := *metadata
		copy.Domain = domain
		metadata = &copy
	}
	return EvaluateAdblock(instance, metadata)
}

// EvaluateAdblock checks the query before the shared DNS cache is consulted.
// Policy-generated negative answers must never be inserted into the DNS cache.
func EvaluateAdblock(ctx context.Context, metadata *adapter.InboundContext) (AdblockHook, AdblockDecision, bool) {
	hook := AdblockHookFromContext(ctx)
	if hook == nil || metadata == nil || metadata.Domain == "" {
		return nil, AdblockDecision{}, false
	}
	if contextual, ok := hook.(MetadataAdblockHook); ok {
		decision, evaluated := contextual.CheckDomainWithMetadata(metadata.Domain, metadata)
		return hook, decision, evaluated
	}
	var packages []string
	if metadata.ProcessInfo != nil {
		packages = metadata.ProcessInfo.PackageNames
	}
	if hook = adblockHookForPackages(ctx, packages); hook == nil {
		return nil, AdblockDecision{}, false
	}
	return hook, hook.CheckDomain(metadata.Domain), true
}

type adblockHookPtr struct {
	hook AdblockHook
}

var globalAdblockHook atomic.Pointer[adblockHookPtr]

// SetAdblockHook registers the process-wide fallback AdblockHook.
func SetAdblockHook(hook AdblockHook) {
	if hook == nil {
		globalAdblockHook.Store(nil)
		return
	}
	globalAdblockHook.Store(&adblockHookPtr{hook: hook})
}

// GetAdblockHook returns the process-wide fallback AdblockHook, if any.
func GetAdblockHook() AdblockHook {
	if p := globalAdblockHook.Load(); p != nil {
		return p.hook
	}
	return nil
}

type (
	adblockHookKey     struct{}
	adblockDisabledKey struct{}
	adblockLoggedKey   struct{}
)

// ContextWithAdblockHook attaches an explicit AdblockHook to ctx and clears any prior disabled flag.
func ContextWithAdblockHook(ctx context.Context, hook AdblockHook) context.Context {
	ctx = context.WithValue(ctx, adblockDisabledKey{}, false)
	return context.WithValue(ctx, adblockHookKey{}, hook)
}

// ContextWithoutAdblock disables adblock evaluation and logging on ctx (e.g. for probe boxes).
func ContextWithoutAdblock(ctx context.Context) context.Context {
	return context.WithValue(ctx, adblockDisabledKey{}, true)
}

// AdblockHookFromContext returns the AdblockHook attached to ctx, or the global
// hook unless adblock was explicitly disabled on ctx.
func AdblockHookFromContext(ctx context.Context) AdblockHook {
	if ctx != nil {
		if disabled, _ := ctx.Value(adblockDisabledKey{}).(bool); disabled {
			return nil
		}
		if hook, ok := ctx.Value(adblockHookKey{}).(AdblockHook); ok {
			return hook
		}
	}
	return GetAdblockHook()
}

func contextWithAdblockLogged(ctx context.Context) context.Context {
	return context.WithValue(ctx, adblockLoggedKey{}, true)
}

func isAdblockLogged(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	logged, _ := ctx.Value(adblockLoggedKey{}).(bool)
	return logged
}

// NewAdblockBlockedResponse constructs a DNS response for a blocked query.
func NewAdblockBlockedResponse(message *mDNS.Msg, responseType string) *mDNS.Msg {
	rcode := mDNS.RcodeNameError
	if responseType == "refused" {
		rcode = mDNS.RcodeRefused
	}
	return &mDNS.Msg{
		MsgHdr: mDNS.MsgHdr{
			Id:                 message.Id,
			Response:           true,
			RecursionDesired:   message.RecursionDesired,
			RecursionAvailable: true,
			Rcode:              rcode,
		},
		Question: append([]mDNS.Question(nil), message.Question...),
	}
}

// adblockHookForPackages preserves compatibility with domain-only hooks
// while allowing the embedding engine to exempt identified applications.
func adblockHookForPackages(ctx context.Context, packages []string) AdblockHook {
	hook := AdblockHookFromContext(ctx)
	if policy, ok := hook.(interface {
		IsPackageBypassed([]string) bool
	}); ok && len(packages) > 0 && policy.IsPackageBypassed(packages) {
		return nil
	}
	return hook
}
