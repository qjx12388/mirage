package mirage

import (
	"context"
	gonet "net"
	"strings"

	miragexray "github.com/mirage-protocol/mirage-go/adapters/xray"
	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/transport/internet"
)

// Client is a native Mirage v2 outbound proxy for Xray-core.
//
// Outbound sockets are dialed through Xray's FinalMask/DialSystem pipeline so
// sockopt, dialerProxy chaining, domainStrategy, and registered dialer
// controllers (e.g., Android VpnService.protect or fwmark) apply automatically.
type Client struct {
	parent        *proxyman.Handler
	adapter       *miragexray.Adapter
	policyManager *policy.Instance
}

// NewClient constructs a Mirage v2 outbound from protobuf configuration.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if config == nil {
		return nil, errors.New("mirage: nil client config")
	}
	if config.Address == "" {
		return nil, errors.New("mirage: missing address")
	}
	if config.Port == 0 || config.Port > 65535 {
		return nil, errors.New("mirage: invalid port ", config.Port)
	}
	if config.UdpPort > 65535 {
		return nil, errors.New("mirage: invalid udpPort ", config.UdpPort)
	}

	instance := runtime.MustFromContext(ctx)
	c := &Client{
		parent:        proxyman.FromContext(ctx),
		policyManager: instance.Policy,
	}

	udpPort := uint16(config.UdpPort)
	if udpPort == 0 {
		udpPort = uint16(config.Port)
	}
	adapter, err := miragexray.NewAdapter(miragexray.Settings{
		Address:        config.Address,
		Port:           uint16(config.Port),
		UDPPort:        udpPort,
		MultiPort:      config.MultiPort,
		Ports:          config.Ports,
		HopInterval:    int(config.HopInterval),
		PSK:            config.Psk,
		Camouflage:     config.Camouflage,
		SNI:            config.Sni,
		UDPMode:        config.UdpMode,
		Cipher:         config.Cipher,
		Shaping:        config.Shaping,
		PoolMinIdle:    int(config.PoolMinIdle),
		PoolIdleTTL:    int(config.PoolIdleTtl),
		MuxConns:       int(config.MuxConns),
		MuxMaxStreams:  int(config.MuxMaxStreams),
		MuxMaxLifetime: int(config.MuxMaxLifetime),
		DialContext:    c.dialSystem,
	})
	if err != nil {
		return nil, errors.New("mirage: failed to initialize adapter").Base(err)
	}
	c.adapter = adapter
	return c, nil
}

// Close releases any resources held by the underlying Mirage client.
func (c *Client) Close() error {
	if c.adapter == nil {
		return nil
	}
	return c.adapter.Close()
}

// dialSystem forwards Mirage's outer TCP/UDP transport sockets through Xray's
// FinalMask / internet.DialSystem stack so sockopt, dialerProxy, and external
// dialer controllers apply consistently.
func (c *Client) dialSystem(ctx context.Context, network, addr string) (gonet.Conn, error) {
	host, portStr, err := gonet.SplitHostPort(addr)
	if err != nil {
		return nil, errors.New("mirage: invalid dial address ", addr).Base(err)
	}
	port, err := net.PortFromString(portStr)
	if err != nil {
		return nil, errors.New("mirage: invalid dial port ", portStr).Base(err)
	}
	xnet := net.Network_TCP
	if strings.HasPrefix(network, "udp") {
		xnet = net.Network_UDP
	}
	dest := net.Destination{
		Address: net.ParseAddress(host),
		Port:    port,
		Network: xnet,
	}

	if c.parent != nil && c.parent.StreamSettings != nil {
		var conn gonet.Conn
		if xnet == net.Network_UDP {
			conn, err = c.parent.StreamSettings.FinalMask.DialUDP(ctx, dest)
		} else {
			conn, err = c.parent.StreamSettings.FinalMask.DialTCP(ctx, dest)
		}
		if err != nil {
			return nil, err
		}
		return c.parent.WrapStatConn(conn), nil
	}
	return internet.DialSystem(ctx, dest, nil)
}

// Process implements proxy.Outbound.
func (c *Client) Process(ctx context.Context, link *buf.Link) error {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return errors.New("mirage: missing outbound session")
	}
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("mirage: target not specified")
	}
	ob.Name = "mirage"
	ob.CanSpliceCopy = 3
	target := ob.Target

	sessionPolicy := c.policyManager.ForLevel(0)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)

	switch target.Network {
	case net.Network_TCP:
		return c.processTCP(ctx, link, target, sessionPolicy, timer)
	case net.Network_UDP:
		return c.processUDP(ctx, link, target, sessionPolicy, timer)
	default:
		return errors.New("mirage: unsupported network ", target.Network)
	}
}

func (c *Client) processTCP(ctx context.Context, link *buf.Link, target net.Destination, sessionPolicy policy.Session, timer *signal.ActivityTimer) error {
	conn, err := c.adapter.DialContext(ctx, "tcp", target.NetAddr())
	if err != nil {
		return errors.New("mirage: failed to dial TCP target ", target).Base(err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	errors.LogInfo(ctx, "tunneling TCP to ", target, " via mirage")

	requestDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
		if err := buf.Copy(link.Reader, buf.NewWriter(conn), buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to transport all TCP request").Base(err)
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			return cw.CloseWrite()
		}
		return nil
	}
	responseDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
		if err := buf.Copy(buf.NewReader(conn), link.Writer, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to transport all TCP response").Base(err)
		}
		return nil
	}

	responseDoneAndCloseWriter := task.OnSuccess(responseDone, task.Close(link.Writer))
	if err := task.Run(ctx, requestDone, responseDoneAndCloseWriter); err != nil {
		return errors.New("connection ends").Base(err)
	}
	return nil
}

func (c *Client) processUDP(ctx context.Context, link *buf.Link, target net.Destination, sessionPolicy policy.Session, timer *signal.ActivityTimer) error {
	pc, err := c.adapter.ListenPacketContext(ctx)
	if err != nil {
		return errors.New("mirage: failed to open UDP session for ", target).Base(err)
	}
	defer pc.Close()
	stop := context.AfterFunc(ctx, func() { _ = pc.Close() })
	defer stop()

	errors.LogInfo(ctx, "tunneling UDP to ", target, " via mirage")

	requestDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
		writer := &udpWriter{
			pc:          pc,
			defaultDest: target,
		}
		if err := buf.Copy(link.Reader, writer, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to transport all UDP request").Base(err)
		}
		return nil
	}
	responseDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
		reader := &udpReader{pc: pc}
		if err := buf.Copy(reader, link.Writer, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to transport all UDP response").Base(err)
		}
		return nil
	}

	responseDoneAndCloseWriter := task.OnSuccess(responseDone, task.Close(link.Writer))
	if err := task.Run(ctx, requestDone, responseDoneAndCloseWriter); err != nil {
		return errors.New("connection ends").Base(err)
	}
	return nil
}

// stringAddr preserves domain targets (e.g. SOCKS5/sniffed UDP destinations)
// so Mirage forwards them to the server instead of resolving locally.
type stringAddr struct {
	network string
	addr    string
}

func (a stringAddr) Network() string { return a.network }
func (a stringAddr) String() string  { return a.addr }

func destToAddr(dest net.Destination) gonet.Addr {
	if dest.Address.Family().IsIP() {
		return &gonet.UDPAddr{
			IP:   dest.Address.IP(),
			Port: int(dest.Port),
		}
	}
	return stringAddr{network: "udp", addr: dest.NetAddr()}
}

type udpWriter struct {
	pc          gonet.PacketConn
	defaultDest net.Destination
}

func (w *udpWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for i, b := range mb {
		if b == nil || b.Len() == 0 {
			if b != nil {
				b.Release()
			}
			continue
		}
		dest := w.defaultDest
		if b.UDP != nil && b.UDP.IsValid() {
			dest = *b.UDP
		}
		if _, err := w.pc.WriteTo(b.Bytes(), destToAddr(dest)); err != nil {
			buf.ReleaseMulti(mb[i:])
			return err
		}
		b.Release()
	}
	return nil
}

type udpReader struct {
	pc gonet.PacketConn
}

func (r *udpReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	b := buf.New()
	b.Resize(0, buf.Size)
	n, src, err := r.pc.ReadFrom(b.Bytes())
	if err != nil {
		b.Release()
		return nil, err
	}
	b.Resize(0, int32(n))
	if ua, ok := src.(*gonet.UDPAddr); ok && ua != nil {
		dest := net.UDPDestination(net.IPAddress(ua.IP), net.Port(ua.Port))
		b.UDP = &dest
	}
	return buf.MultiBuffer{b}, nil
}
