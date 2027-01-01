package adblock

import (
	"context"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	mDNS "github.com/miekg/dns"
)

func RegisterTransport(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.AdblockDNSServerOptions](registry, C.DNSTypeAdblock, NewTransport)
}

var (
	_ adapter.DNSTransport                    = (*Transport)(nil)
	_ adapter.DNSTransportWithPreferredDomain = (*Transport)(nil)
)

// Transport is an in-process DNS transport backed by the shared Go adblock hook.
type Transport struct {
	dns.TransportAdapter
	ctx          context.Context
	responseType string
}

func NewTransport(ctx context.Context, logger log.ContextLogger, tag string, options option.AdblockDNSServerOptions) (adapter.DNSTransport, error) {
	return &Transport{
		TransportAdapter: dns.NewTransportAdapter(C.DNSTypeAdblock, tag, nil),
		ctx:              ctx,
		responseType:     options.ResponseType,
	}, nil
}

func (t *Transport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	return nil
}

func (t *Transport) Reset() {
}

func (t *Transport) PreferredDomain(domain string) bool {
	return t.PreferredDomainWithMetadata(domain, nil)
}

func (t *Transport) PreferredDomainWithMetadata(domain string, metadata *adapter.InboundContext) bool {
	_, decision, evaluated := dns.EvaluateTransportAdblock(t.ctx, nil, strings.TrimSuffix(domain, "."), metadata)
	return evaluated && decision.Blocked
}

func (t *Transport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	if len(message.Question) == 0 {
		return dns.NewAdblockBlockedResponse(message, t.responseType), nil
	}
	question := message.Question[0]
	domain := dns.FqdnToDomain(question.Name)
	hook, decision, evaluated := dns.EvaluateTransportAdblock(t.ctx, ctx, domain, adapter.ContextFrom(ctx))
	if evaluated && decision.Blocked {
		hook.RecordQuery(domain, true, decision.Reason, time.Now().UnixMilli())
		return dns.NewAdblockBlockedResponse(message, t.responseType), nil
	}
	return &mDNS.Msg{
		MsgHdr: mDNS.MsgHdr{
			Id:                 message.Id,
			Response:           true,
			RecursionDesired:   message.RecursionDesired,
			RecursionAvailable: true,
			Rcode:              mDNS.RcodeNameError,
		},
		Question: []mDNS.Question{question},
	}, nil
}

func (t *Transport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	callback(t.Exchange(ctx, message))
}
