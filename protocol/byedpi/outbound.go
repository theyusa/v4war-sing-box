package byedpi

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.ByeDPIOutboundOptions](registry, C.TypeByeDPI, NewOutbound)
}

var (
	_ N.Dialer         = (*Outbound)(nil)
	_ adapter.Outbound = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger   logger.ContextLogger
	dialer   N.Dialer
	strategy *Strategy
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.ByeDPIOutboundOptions) (adapter.Outbound, error) {
	strategy, err := ParseStrategy(options.Args)
	if err != nil {
		return nil, err
	}
	if strategy.TFO {
		options.DialerOptions.TCPFastOpen = true
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, true)
	if err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter:  outbound.NewAdapterWithDialerOptions(C.TypeByeDPI, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		logger:   logger,
		dialer:   outboundDialer,
		strategy: strategy,
	}, nil
}

func (o *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = o.Tag()
	metadata.Destination = destination
	o.logger.InfoContext(ctx, "outbound connection to ", destination)
	conn, err := o.dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		if !o.strategy.allows(destination.Port, conn.RemoteAddr()) {
			return conn, nil
		}
		return wrapConn(conn, o.strategy), nil
	default:
		return conn, nil
	}
}

func (o *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = o.Tag()
	metadata.Destination = destination
	o.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	pc, err := o.dialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return wrapPacketConn(pc, o.strategy), nil
}
