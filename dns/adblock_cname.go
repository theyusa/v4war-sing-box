package dns

import (
	"context"
	"strings"
	"sync/atomic"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"
)

// CNAMEAdblockHook evaluates aliases within the original query's filtering scope.
type CNAMEAdblockHook interface {
	AdblockHook
	CNAMEEnabled() bool
	CheckCNAME(original, target string) AdblockDecision
}

type cnameInspection struct {
	allowedReason string
	hook          CNAMEAdblockHook
	domain        string
	metadata      *adapter.InboundContext
	temporary     atomic.Pointer[AdblockDecision]
	blocked       atomic.Pointer[AdblockDecision] // Lookup can evaluate A and AAAA concurrently.
}

type cnameInspectionKey struct{}

func beginAdblockQuery(hookCtx context.Context, metadata *adapter.InboundContext) (AdblockDecision, *cnameInspection) {
	hook, decision, evaluated := EvaluateAdblock(hookCtx, metadata)
	if !evaluated {
		return decision, nil
	}
	if !decision.Blocked {
		if cname, ok := hook.(CNAMEAdblockHook); ok && cname.CNAMEEnabled() {
			return decision, &cnameInspection{hook: cname, domain: metadata.Domain, metadata: metadata, allowedReason: decision.Reason}
		}
	}
	hook.RecordQuery(metadata.Domain, decision.Blocked, decision.Reason, time.Now().UnixMilli())
	return decision, nil
}

func (i *cnameInspection) inspect(transport adapter.DNSTransport, request, response *mDNS.Msg) bool {
	if i == nil || (transport != nil && transport.Type() == C.DNSTypeFakeIP) {
		return false
	}
	for _, target := range cnameTargets(request, response) {
		var decision AdblockDecision
		if scoped, ok := i.hook.(interface {
			CheckCNAMEWithMetadata(string, string, *adapter.InboundContext) AdblockDecision
		}); ok {
			decision = scoped.CheckCNAMEWithMetadata(i.domain, target, i.metadata)
			if !decision.Blocked && decision.Reason != "" {
				decision.Reason = "cname:" + decision.Reason + ":" + target
				i.temporary.CompareAndSwap(nil, &AdblockDecision{Reason: decision.Reason})
			}
		} else {
			decision = i.hook.CheckCNAME(i.domain, target)
		}
		if decision.Blocked {
			decision.Reason = "cname:" + decision.Reason + ":" + target
			i.blocked.CompareAndSwap(nil, &decision)
			return true
		}
	}
	return false
}

func (i *cnameInspection) record() {
	if i == nil {
		return
	}
	decision := i.blocked.Load()
	if decision != nil {
		i.hook.RecordQuery(i.domain, true, decision.Reason, time.Now().UnixMilli())
	} else {
		reason := i.allowedReason
		if temporary := i.temporary.Load(); temporary != nil {
			reason = temporary.Reason
		}
		i.hook.RecordQuery(i.domain, false, reason, time.Now().UnixMilli())
	}
}

func inspectLookupCNAME(ctx context.Context, transport adapter.DNSTransport, request, response *mDNS.Msg) error {
	inspection, _ := ctx.Value(cnameInspectionKey{}).(*cnameInspection)
	if inspection.inspect(transport, request, response) {
		return &R.RejectedError{Cause: E.New("blocked by adblock CNAME policy")}
	}
	return nil
}

// cnameTargets follows one complete, unambiguous chain in Answer only.
// An unrelated owner, malformed chain or missing terminal answer cannot cause blocking.
func cnameTargets(request, response *mDNS.Msg) []string {
	if request == nil || len(request.Question) != 1 || response == nil || response.Rcode != mDNS.RcodeSuccess || response.Truncated {
		return nil
	}
	question := request.Question[0]
	if question.Qclass != mDNS.ClassINET {
		return nil
	}
	switch question.Qtype {
	case mDNS.TypeA, mDNS.TypeAAAA, mDNS.TypeHTTPS:
	default:
		return nil
	}
	const maxDepth = 16
	var targets []string
	origin := strings.ToLower(mDNS.Fqdn(question.Name))
	owner := origin
	for {
		var next string
		terminal := false
		for _, rr := range response.Answer {
			if rr == nil {
				continue
			}
			header := rr.Header()
			if header.Class != question.Qclass || !strings.EqualFold(header.Name, owner) {
				continue
			}
			if header.Rrtype == question.Qtype {
				terminal = true
			}
			alias, ok := rr.(*mDNS.CNAME)
			if !ok {
				continue
			}
			target := strings.ToLower(alias.Target)
			if _, valid := mDNS.IsDomainName(target); !valid || target == "." || !mDNS.IsFqdn(target) || (next != "" && next != target) {
				return nil
			}
			next = target
		}
		if next == "" {
			if terminal {
				return targets
			}
			return nil
		}
		if terminal || len(targets) == maxDepth || next == origin {
			return nil
		}
		target := strings.TrimSuffix(next, ".")
		for _, previous := range targets {
			if previous == target {
				return nil
			}
		}
		targets = append(targets, target)
		owner = next
	}
}
