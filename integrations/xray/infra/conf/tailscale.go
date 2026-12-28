package conf

import (
	"github.com/xtls/xray-core/proxy/tailscale"
	"google.golang.org/protobuf/proto"
)

// TailscaleInboundForwardConfig exposes a local service to Tailnet peers.
type TailscaleInboundForwardConfig struct {
	Network string `json:"network"`
	Listen  string `json:"listen"`
	Target  string `json:"target"`
}

func buildTailscaleForwards(in []TailscaleInboundForwardConfig) []*tailscale.InboundForward {
	if len(in) == 0 {
		return nil
	}
	out := make([]*tailscale.InboundForward, 0, len(in))
	for _, fw := range in {
		out = append(out, &tailscale.InboundForward{
			Network: fw.Network,
			Listen:  fw.Listen,
			Target:  fw.Target,
		})
	}
	return out
}

// TailscaleClientConfig decodes the "settings" object of a "tailscale" outbound
// (matching `mirage export --format xray`).
type TailscaleClientConfig struct {
	Hostname               string                          `json:"hostname,omitempty"`
	AuthKey                string                          `json:"authKey,omitempty"`
	ControlURL             string                          `json:"controlUrl,omitempty"`
	StateDir               string                          `json:"stateDir,omitempty"`
	Ephemeral              bool                            `json:"ephemeral,omitempty"`
	AcceptRoutes           bool                            `json:"acceptRoutes,omitempty"`
	AdvertiseRoutes        []string                        `json:"advertiseRoutes,omitempty"`
	ExitNode               string                          `json:"exitNode,omitempty"`
	ExitNodeAllowLANAccess bool                            `json:"exitNodeAllowLanAccess,omitempty"`
	AdvertiseExitNode      bool                            `json:"advertiseExitNode,omitempty"`
	AdvertiseTags          []string                        `json:"advertiseTags,omitempty"`
	MagicDNS               *bool                           `json:"magicDns,omitempty"`
	OutboundInterface      string                          `json:"outboundInterface,omitempty"`
	InboundForwards        []TailscaleInboundForwardConfig `json:"inboundForwards,omitempty"`
	InboundAllowPorts      []uint32                        `json:"inboundAllowPorts,omitempty"`
}

// Build implements Buildable.
func (c *TailscaleClientConfig) Build() (proto.Message, error) {
	magicDNS := true
	if c.MagicDNS != nil {
		magicDNS = *c.MagicDNS
	}
	return &tailscale.ClientConfig{
		Hostname:               c.Hostname,
		AuthKey:                c.AuthKey,
		ControlUrl:             c.ControlURL,
		StateDir:               c.StateDir,
		Ephemeral:              c.Ephemeral,
		AcceptRoutes:           c.AcceptRoutes,
		AdvertiseRoutes:        c.AdvertiseRoutes,
		ExitNode:               c.ExitNode,
		ExitNodeAllowLanAccess: c.ExitNodeAllowLANAccess,
		AdvertiseExitNode:      c.AdvertiseExitNode,
		AdvertiseTags:          c.AdvertiseTags,
		MagicDns:               magicDNS,
		OutboundInterface:      c.OutboundInterface,
		InboundForwards:        buildTailscaleForwards(c.InboundForwards),
		InboundAllowPorts:      c.InboundAllowPorts,
	}, nil
}

// TailscaleServerConfig decodes the "settings" object of a "tailscale" inbound
// (matching `mirage export --format xray`).
type TailscaleServerConfig struct {
	Hostname          string                          `json:"hostname,omitempty"`
	AuthKey           string                          `json:"authKey,omitempty"`
	ControlURL        string                          `json:"controlUrl,omitempty"`
	StateDir          string                          `json:"stateDir,omitempty"`
	Ephemeral         bool                            `json:"ephemeral,omitempty"`
	AcceptRoutes      bool                            `json:"acceptRoutes,omitempty"`
	AdvertiseRoutes   []string                        `json:"advertiseRoutes,omitempty"`
	AdvertiseExitNode bool                            `json:"advertiseExitNode,omitempty"`
	AdvertiseTags     []string                        `json:"advertiseTags,omitempty"`
	InboundForwards   []TailscaleInboundForwardConfig `json:"inboundForwards,omitempty"`
	InboundAllowPorts []uint32                        `json:"inboundAllowPorts,omitempty"`
}

// Build implements Buildable.
func (c *TailscaleServerConfig) Build() (proto.Message, error) {
	return &tailscale.ServerConfig{
		Hostname:          c.Hostname,
		AuthKey:           c.AuthKey,
		ControlUrl:        c.ControlURL,
		StateDir:          c.StateDir,
		Ephemeral:         c.Ephemeral,
		AcceptRoutes:      c.AcceptRoutes,
		AdvertiseRoutes:   c.AdvertiseRoutes,
		AdvertiseExitNode: c.AdvertiseExitNode,
		AdvertiseTags:     c.AdvertiseTags,
		InboundForwards:   buildTailscaleForwards(c.InboundForwards),
		InboundAllowPorts: c.InboundAllowPorts,
	}, nil
}
