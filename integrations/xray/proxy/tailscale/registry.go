package tailscale

import (
	"context"
	gonet "net"
	"strings"
	"sync"
	"time"

	"github.com/mirage-protocol/mirage-go/tailnet"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type sharedNodeEntry struct {
	node *tailnet.Node
	refs int
}

var (
	registryMu sync.Mutex
	registry   = make(map[string]*sharedNodeEntry)
)

func registryKey(cfg tailnet.Config) string {
	return cfg.StateDir + "\x00" + cfg.Hostname
}

// acquireSharedNode returns a refcounted *tailnet.Node keyed by stateDir+hostname
// so coexisting Xray tailscale outbound and inbound share one tsnet state cleanly.
func acquireSharedNode(ctx context.Context, cfg tailnet.Config) (string, *tailnet.Node, error) {
	if err := cfg.Validate(); err != nil {
		return "", nil, err
	}
	key := registryKey(cfg)

	registryMu.Lock()
	if existing, ok := registry[key]; ok {
		existing.refs++
		node := existing.node
		registryMu.Unlock()
		return key, node, nil
	}
	registryMu.Unlock()

	node, err := tailnet.New(cfg)
	if err != nil {
		return "", nil, err
	}
	startCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := node.Start(startCtx); err != nil {
		return "", nil, err
	}

	registryMu.Lock()
	if existing, ok := registry[key]; ok {
		existing.refs++
		chosen := existing.node
		registryMu.Unlock()
		_ = node.Close()
		return key, chosen, nil
	}
	registry[key] = &sharedNodeEntry{node: node, refs: 1}
	registryMu.Unlock()
	return key, node, nil
}

func releaseSharedNode(key string) error {
	if key == "" {
		return nil
	}
	registryMu.Lock()
	entry := registry[key]
	if entry == nil {
		registryMu.Unlock()
		return nil
	}
	entry.refs--
	var closeNode *tailnet.Node
	if entry.refs <= 0 {
		delete(registry, key)
		closeNode = entry.node
	}
	registryMu.Unlock()
	if closeNode != nil {
		return closeNode.Close()
	}
	return nil
}

func convertForwards(in []*InboundForward) []tailnet.InboundForward {
	if len(in) == 0 {
		return nil
	}
	out := make([]tailnet.InboundForward, 0, len(in))
	for _, fw := range in {
		if fw == nil {
			continue
		}
		out = append(out, tailnet.InboundForward{
			Network: fw.Network,
			Listen:  fw.Listen,
			Target:  fw.Target,
		})
	}
	return out
}

func convertAllowPorts(in []uint32) ([]uint16, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]uint16, 0, len(in))
	for _, p := range in {
		if p == 0 || p > 65535 {
			return nil, errors.New("tailscale: invalid inboundAllowPorts entry ", p)
		}
		out = append(out, uint16(p))
	}
	return out, nil
}

// dialSystemForXray routes tsnet's host control-plane sockets through Xray's
// FinalMask / internet.DialSystem stack so Android VpnService.protect, sockopt,
// and dialerProxy apply automatically.
func dialSystemForXray(parent *proxyman.Handler) func(ctx context.Context, network, addr string) (gonet.Conn, error) {
	return func(ctx context.Context, network, addr string) (gonet.Conn, error) {
		host, portStr, err := gonet.SplitHostPort(addr)
		if err != nil {
			return nil, errors.New("tailscale: invalid dial address ", addr).Base(err)
		}
		port, err := net.PortFromString(portStr)
		if err != nil {
			return nil, errors.New("tailscale: invalid dial port ", portStr).Base(err)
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
		if parent != nil && parent.StreamSettings != nil {
			var conn gonet.Conn
			if xnet == net.Network_UDP {
				conn, err = parent.StreamSettings.FinalMask.DialUDP(ctx, dest)
			} else {
				conn, err = parent.StreamSettings.FinalMask.DialTCP(ctx, dest)
			}
			if err != nil {
				return nil, err
			}
			return parent.WrapStatConn(conn), nil
		}
		return internet.DialSystem(ctx, dest, nil)
	}
}
