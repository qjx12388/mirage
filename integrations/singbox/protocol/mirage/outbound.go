package mirage

import (
	"context"
	"net"

	miragesb "github.com/mirage-protocol/mirage-go/adapters/singbox"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.MirageOutboundOptions](registry, C.TypeMirage, NewOutbound)
}

var (
	_ adapter.Outbound  = (*Outbound)(nil)
	_ adapter.Lifecycle = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger logger.ContextLogger
	client *miragesb.Outbound
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MirageOutboundOptions) (adapter.Outbound, error) {
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	client, err := miragesb.NewOutbound(tag, miragesb.Options{
		Server:         options.Server,
		ServerPort:     options.ServerPort,
		UDPPort:        options.UDPPort,
		MultiPort:      options.MultiPort,
		Ports:          options.Ports,
		HopInterval:    options.HopInterval,
		PSK:            options.PSK,
		Camouflage:     options.Camouflage,
		TLSSNI:         options.TLSSNI,
		UDPMode:        options.UDPMode,
		Transport:      options.Transport,
		UpMbps:         options.UpMbps,
		DownMbps:       options.DownMbps,
		FEC:            options.FEC,
		Shaping:        options.Shaping,
		PoolMinIdle:    options.PoolMinIdle,
		PoolIdleTTL:    options.PoolIdleTTL,
		MuxConns:       options.MuxConns,
		MuxMaxStreams:  options.MuxMaxStreams,
		MuxMaxLifetime: options.MuxMaxLifetime,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dest := M.ParseSocksaddr(addr)
			if !dest.IsValid() {
				return nil, E.New("mirage: invalid dial address: ", addr)
			}
			return outboundDialer.DialContext(ctx, network, dest)
		},
	})
	if err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeMirage, tag, options.Network.Build(), options.DialerOptions),
		logger:  logger,
		client:  client,
	}, nil
}

func (o *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(o.client.Close)
	return nil
}

func (o *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = o.Tag()
	metadata.Destination = destination
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		o.logger.InfoContext(ctx, "outbound connection to ", destination)
		return o.client.DialContext(ctx, network, destination.String())
	case N.NetworkUDP:
		o.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		pc, err := o.client.ListenPacket(ctx)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(pc, destination), nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (o *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = o.Tag()
	metadata.Destination = destination
	o.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	pc, err := o.client.ListenPacket(ctx)
	if err != nil {
		return nil, err
	}
	return bufio.NewPacketConn(pc), nil
}
