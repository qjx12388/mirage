package tailscale

import (
	"context"
	gonet "net"
	"sync"
	"time"

	"github.com/mirage-protocol/mirage-go/tailnet"
	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core/runtime"
)

var quad100IP = gonet.IPv4(100, 100, 100, 100)

// Client is a native Tailscale/Headscale outbound proxy for Xray-core backed by tsnet.
type Client struct {
	cfg           tailnet.Config
	policyManager *policy.Instance

	mu      sync.Mutex
	key     string
	node    *tailnet.Node
	closed  bool
}

// NewClient validates protobuf configuration and prepares a lazy Tailscale outbound.
// Starting the tsnet node lazily ensures `xray run -test` does not touch state or dial.
func NewClient(ctx context.Context, config *ClientConfig) (*Client, error) {
	if config == nil {
		return nil, errors.New("tailscale: nil client config")
	}
	allowPorts, err := convertAllowPorts(config.InboundAllowPorts)
	if err != nil {
		return nil, err
	}
	parent := proxyman.FromContext(ctx)
	cfg := tailnet.Config{
		Hostname:               config.Hostname,
		AuthKey:                config.AuthKey,
		ControlURL:             config.ControlUrl,
		StateDir:               config.StateDir,
		Ephemeral:              config.Ephemeral,
		AcceptRoutes:           config.AcceptRoutes,
		AdvertiseRoutes:        config.AdvertiseRoutes,
		ExitNode:               config.ExitNode,
		ExitNodeAllowLANAccess: config.ExitNodeAllowLanAccess,
		AdvertiseExitNode:      config.AdvertiseExitNode,
		AdvertiseTags:          config.AdvertiseTags,
		MagicDNS:               config.MagicDns,
		OutboundInterface:      config.OutboundInterface,
		InboundForwards:        convertForwards(config.InboundForwards),
		InboundAllowPorts:      allowPorts,
		SystemDial:             dialSystemForXray(parent),
	}
	if err := cfg.Validate(); err != nil {
		return nil, errors.New("tailscale: invalid client config").Base(err)
	}
	instance := runtime.MustFromContext(ctx)
	return &Client{
		cfg:           cfg,
		policyManager: instance.Policy,
	}, nil
}

func (c *Client) ensureNode(ctx context.Context) (*tailnet.Node, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errors.New("tailscale: client closed")
	}
	if c.node != nil {
		n := c.node
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()

	key, node, err := acquireSharedNode(ctx, c.cfg)
	if err != nil {
		return nil, errors.New("tailscale: failed to start node").Base(err)
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = releaseSharedNode(key)
		return nil, errors.New("tailscale: client closed")
	}
	if c.node != nil {
		existing := c.node
		c.mu.Unlock()
		_ = releaseSharedNode(key)
		return existing, nil
	}
	c.key = key
	c.node = node
	c.mu.Unlock()
	return node, nil
}

// Close releases the shared Tailnet node reference held by this outbound.
func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	key := c.key
	c.key = ""
	c.node = nil
	c.mu.Unlock()
	return releaseSharedNode(key)
}

// Process implements proxy.Outbound.
func (c *Client) Process(ctx context.Context, link *buf.Link) error {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return errors.New("tailscale: missing outbound session")
	}
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errors.New("tailscale: target not specified")
	}
	ob.Name = "tailscale"
	ob.CanSpliceCopy = 3
	target := ob.Target

	node, err := c.ensureNode(ctx)
	if err != nil {
		return err
	}

	sessionPolicy := c.policyManager.ForLevel(0)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)

	switch target.Network {
	case net.Network_TCP:
		return c.processTCP(ctx, node, link, target, sessionPolicy, timer)
	case net.Network_UDP:
		if c.cfg.MagicDNS && target.Port == 53 && target.Address.Family().IsIP() && target.Address.IP().Equal(quad100IP) {
			return c.processMagicDNS(ctx, node, link, target, timer)
		}
		return c.processUDP(ctx, node, link, target, sessionPolicy, timer)
	default:
		return errors.New("tailscale: unsupported network ", target.Network)
	}
}

func (c *Client) processTCP(ctx context.Context, node *tailnet.Node, link *buf.Link, target net.Destination, sessionPolicy policy.Session, timer *signal.ActivityTimer) error {
	conn, err := node.DialContext(ctx, "tcp", target.NetAddr())
	if err != nil {
		return errors.New("tailscale: dial TCP failed ", target).Base(err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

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
	return task.Run(ctx, requestDone, responseDoneAndCloseWriter)
}

func (c *Client) processMagicDNS(ctx context.Context, node *tailnet.Node, link *buf.Link, target net.Destination, timer *signal.ActivityTimer) error {
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		if err != nil {
			return nil
		}
		timer.Update()
		for _, b := range mb {
			if b == nil {
				continue
			}
			query := append([]byte(nil), b.Bytes()...)
			b.Release()
			if len(query) == 0 {
				continue
			}
			qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			ans, qerr := node.QueryDNS(qctx, query)
			cancel()
			if qerr != nil {
				continue
			}
			out := buf.New()
			if _, werr := out.Write(ans); werr != nil {
				out.Release()
				continue
			}
			dest := target
			out.UDP = &dest
			if werr := link.Writer.WriteMultiBuffer(buf.MultiBuffer{out}); werr != nil {
				out.Release()
				return werr
			}
		}
	}
}

func (c *Client) processUDP(ctx context.Context, node *tailnet.Node, link *buf.Link, target net.Destination, sessionPolicy policy.Session, timer *signal.ActivityTimer) error {
	conn, err := node.DialContext(ctx, "udp", target.NetAddr())
	if err != nil {
		return errors.New("tailscale: dial UDP failed ", target).Base(err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	requestDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, buf.NewWriter(conn), buf.UpdateActivity(timer))
	}
	responseDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
		reader := &udpDestReader{conn: conn, src: target}
		return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))
	}
	responseDoneAndCloseWriter := task.OnSuccess(responseDone, task.Close(link.Writer))
	return task.Run(ctx, requestDone, responseDoneAndCloseWriter)
}

type udpDestReader struct {
	conn gonet.Conn
	src  net.Destination
}

func (r *udpDestReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	b := buf.New()
	b.Resize(0, buf.Size)
	n, err := r.conn.Read(b.Bytes())
	if err != nil {
		b.Release()
		return nil, err
	}
	b.Resize(0, int32(n))
	src := r.src
	b.UDP = &src
	return buf.MultiBuffer{b}, nil
}
