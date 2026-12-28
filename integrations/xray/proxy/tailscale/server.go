package tailscale

import (
	"context"
	"sync"

	"github.com/mirage-protocol/mirage-go/tailnet"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Server implements a deny-by-default two-way Tailscale/Headscale inbound mesh
// handler for Xray-core. It starts the shared tsnet node and exposes only
// configured inboundForwards / inboundAllowPorts.
type Server struct {
	cfg tailnet.Config

	mu      sync.Mutex
	key     string
	started bool
	closed  bool
}

// NewServer validates protobuf configuration for a Tailscale inbound handler.
func NewServer(_ context.Context, config *ServerConfig) (*Server, error) {
	if config == nil {
		return nil, errors.New("tailscale: nil server config")
	}
	allowPorts, err := convertAllowPorts(config.InboundAllowPorts)
	if err != nil {
		return nil, err
	}
	cfg := tailnet.Config{
		Hostname:          config.Hostname,
		AuthKey:           config.AuthKey,
		ControlURL:        config.ControlUrl,
		StateDir:          config.StateDir,
		Ephemeral:         config.Ephemeral,
		AcceptRoutes:      config.AcceptRoutes,
		AdvertiseRoutes:   config.AdvertiseRoutes,
		AdvertiseExitNode: config.AdvertiseExitNode,
		AdvertiseTags:     config.AdvertiseTags,
		MagicDNS:          true,
		InboundForwards:   convertForwards(config.InboundForwards),
		InboundAllowPorts: allowPorts,
		SystemDial:        dialSystemForXray(nil),
	}
	if err := cfg.Validate(); err != nil {
		return nil, errors.New("tailscale: invalid server config").Base(err)
	}
	return &Server{cfg: cfg}, nil
}

// Start implements common.Runnable.
func (s *Server) Start() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("tailscale: inbound closed")
	}
	if s.started {
		s.mu.Unlock()
		return nil
	}
	s.started = true
	s.mu.Unlock()

	key, _, err := acquireSharedNode(context.Background(), s.cfg)
	if err != nil {
		return errors.New("tailscale: failed to start inbound node").Base(err)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return releaseSharedNode(key)
	}
	s.key = key
	s.mu.Unlock()
	return nil
}

// Close implements common.Closable.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	key := s.key
	s.key = ""
	s.mu.Unlock()
	return releaseSharedNode(key)
}

// Network implements proxy.Inbound. Returning nil tells Xray not to open OS listeners.
func (s *Server) Network() []net.Network {
	return nil
}

// Process implements proxy.Inbound. Inbound listeners are managed directly by tsnet.
func (s *Server) Process(context.Context, net.Network, stat.Connection, routing.Dispatcher) error {
	return nil
}
