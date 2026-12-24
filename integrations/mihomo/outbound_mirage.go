package outbound

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	C "github.com/metacubex/mihomo/constant"
	mirageadapter "github.com/mirage-protocol/mirage-go/adapters/mihomo"
)

type Mirage struct {
	*Base
	adapter *mirageadapter.Adapter
	option  *MirageOption
}

type MirageOption struct {
	BasicOption
	mirageadapter.Option
}

func (m *Mirage) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	c, err := m.adapter.DialContext(ctx, metadata.RemoteAddress())
	if err != nil {
		return nil, fmt.Errorf("%s connect error: %w", m.addr, err)
	}
	return NewConn(c, m), nil
}

func (m *Mirage) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if err = m.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	pc, err := m.adapter.ListenPacketContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s udp connect error: %w", m.addr, err)
	}
	return NewPacketConn(pc, m), nil
}

// SupportUOT implements C.ProxyAdapter.
// Mirage handles UDP-over-TCP internally inside ListenPacketContext rather than
// sing-box's sp.udp-over-tcp.arpa protocol over DialContext.
func (m *Mirage) SupportUOT() bool {
	return false
}

// ProxyInfo implements C.ProxyAdapter
func (m *Mirage) ProxyInfo() C.ProxyInfo {
	info := m.Base.ProxyInfo()
	info.DialerProxy = m.option.DialerProxy
	return info
}

// Close implements C.ProxyAdapter
func (m *Mirage) Close() error {
	if m.adapter == nil {
		return nil
	}
	return m.adapter.Close()
}

func NewMirage(option MirageOption) (*Mirage, error) {
	if option.Name == "" {
		return nil, fmt.Errorf("mirage: missing name")
	}
	if option.Server == "" {
		return nil, fmt.Errorf("mirage %s: missing server", option.Name)
	}
	if option.Port == 0 {
		return nil, fmt.Errorf("mirage %s: port must be in 1..65535", option.Name)
	}

	addr := net.JoinHostPort(option.Server, strconv.Itoa(int(option.Port)))
	base := NewBase(BaseOption{
		Name:         option.Name,
		Addr:         addr,
		Type:         C.Mirage,
		ProviderName: option.ProviderName,
		UDP:          option.UDP,
		TFO:          option.TFO,
		MPTCP:        option.MPTCP,
		Interface:    option.Interface,
		RoutingMark:  option.RoutingMark,
		Prefer:       option.IPVersion,
	})

	tcpDialer := option.NewDialer(base.DialOptions())
	dialFn := tcpDialer.DialContext
	// mihomo's dialTFO wraps connections in a lazy TCP-only tfoConn whose Read blocks until Write.
	// Keep TFO enabled for TCP transport while dialing native UDP without TFO.
	if option.TFO && option.DialerForAPI == nil && option.DialerProxy == "" {
		udpBase := *base
		udpBase.tfo = false
		udpDialer := option.NewDialer(udpBase.DialOptions())
		dialFn = func(ctx context.Context, network, address string) (net.Conn, error) {
			if strings.HasPrefix(network, "udp") {
				return udpDialer.DialContext(ctx, network, address)
			}
			return tcpDialer.DialContext(ctx, network, address)
		}
	}

	adapterOpt := option.Option
	adapterOpt.DialContext = dialFn

	ad, err := mirageadapter.NewAdapter(adapterOpt)
	if err != nil {
		return nil, fmt.Errorf("mirage %s: %w", option.Name, err)
	}

	outbound := &Mirage{
		Base:    base,
		adapter: ad,
		option:  &option,
	}
	outbound.dialer = tcpDialer
	return outbound, nil
}
