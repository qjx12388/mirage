package tailnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultControlURL is used when Config.ControlURL is empty.
const DefaultControlURL = "https://controlplane.tailscale.com"

// Quad100Addr is Tailscale's MagicDNS resolver address.
const Quad100Addr = "100.100.100.100:53"

var (
	tailnetCGNAT = netip.MustParsePrefix("100.64.0.0/10")
	tailnetULA   = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// InboundForward exposes a local service to peers on the tailnet.
// Inbound mesh access is deny-all unless explicitly listed here or in InboundAllowPorts.
type InboundForward struct {
	Network string `json:"network"` // "tcp" or "udp"
	Listen  string `json:"listen"`  // e.g. ":2222" or ":5353"
	Target  string `json:"target"`  // e.g. "127.0.0.1:22"
}

// Config configures a Tailscale/Headscale userspace node backed by tsnet.
type Config struct {
	Hostname               string           `json:"hostname"`
	AuthKey                string           `json:"auth_key,omitempty"`
	ControlURL             string           `json:"control_url,omitempty"`
	StateDir               string           `json:"state_dir"`
	Ephemeral              bool             `json:"ephemeral,omitempty"`
	AcceptRoutes           bool             `json:"accept_routes,omitempty"`
	AdvertiseRoutes        []string         `json:"advertise_routes,omitempty"`
	ExitNode               string           `json:"exit_node,omitempty"`
	ExitNodeAllowLANAccess bool             `json:"exit_node_allow_lan_access,omitempty"`
	AdvertiseExitNode      bool             `json:"advertise_exit_node,omitempty"`
	AdvertiseTags          []string         `json:"advertise_tags,omitempty"`
	MagicDNS               bool             `json:"magic_dns"`
	OutboundInterface      string           `json:"outbound_interface,omitempty"`
	InboundForwards        []InboundForward `json:"inbound_forwards,omitempty"`
	InboundAllowPorts      []uint16         `json:"inbound_allow_ports,omitempty"`
	DialViaMirage          bool             `json:"dial_via_mirage,omitempty"`

	// Optional Go-only hooks (omitted from JSON IPC payloads).
	ProtectFD  func(fd uintptr) error                                        `json:"-"`
	SystemDial func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
	Logf       func(format string, args ...any)                              `json:"-"`
	UserLogf   func(format string, args ...any)                              `json:"-"`
}

// PeerStatus describes one peer visible in the current tailnet netmap.
type PeerStatus struct {
	ID             string   `json:"id"`
	Hostname       string   `json:"hostname"`
	DNSName        string   `json:"dns_name"`
	TailscaleIPs   []string `json:"tailscale_ips"`
	Online         bool     `json:"online"`
	ExitNodeOption bool     `json:"exit_node_option"`
	ExitNode       bool     `json:"exit_node"`
	Relay          string   `json:"relay,omitempty"`
	CurAddr        string   `json:"cur_addr,omitempty"`
	Subnets        []string `json:"subnets,omitempty"`
}

// Status captures the live state of a Node.
type Status struct {
	BackendState    string       `json:"backend_state"`
	AuthURL         string       `json:"auth_url,omitempty"`
	SelfIPs         []string     `json:"self_ips,omitempty"`
	MagicDNSSuffix  string       `json:"magic_dns_suffix,omitempty"`
	AcceptedSubnets []string     `json:"accepted_subnets,omitempty"`
	ExitNodeID      string       `json:"exit_node_id,omitempty"`
	Peers           []PeerStatus `json:"peers,omitempty"`
}

// String redacts AuthKey so secrets never leak into logs.
func (c Config) String() string {
	ak := ""
	if c.AuthKey != "" {
		ak = "<redacted>"
	}
	return fmt.Sprintf("Config{hostname=%q control_url=%q state_dir=%q auth_key=%s accept_routes=%v advertise_routes=%v exit_node=%q advertise_exit_node=%v magic_dns=%v}",
		c.Hostname, c.ControlURL, c.StateDir, ak, c.AcceptRoutes, c.AdvertiseRoutes, c.ExitNode, c.AdvertiseExitNode, c.MagicDNS)
}

// Validate checks Config fields and expands a safe default StateDir if unset.
func (c *Config) Validate() error {
	if c.ControlURL != "" {
		u, err := url.Parse(c.ControlURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("tailnet: invalid control_url %q (expected http:// or https:// URL)", c.ControlURL)
		}
	}
	for _, raw := range c.AdvertiseRoutes {
		if _, err := netip.ParsePrefix(strings.TrimSpace(raw)); err != nil {
			return fmt.Errorf("tailnet: invalid advertise_routes CIDR %q: %w", raw, err)
		}
	}
	for i, fw := range c.InboundForwards {
		netName := strings.ToLower(strings.TrimSpace(fw.Network))
		if netName != "tcp" && netName != "udp" {
			return fmt.Errorf("tailnet: inbound_forwards[%d].network must be tcp or udp, got %q", i, fw.Network)
		}
		c.InboundForwards[i].Network = netName
		if _, _, err := net.SplitHostPort(fw.Listen); err != nil {
			return fmt.Errorf("tailnet: inbound_forwards[%d].listen invalid (%q): %w", i, fw.Listen, err)
		}
		if _, _, err := net.SplitHostPort(fw.Target); err != nil {
			return fmt.Errorf("tailnet: inbound_forwards[%d].target invalid (%q): %w", i, fw.Target, err)
		}
	}
	for _, p := range c.InboundAllowPorts {
		if p == 0 {
			return errors.New("tailnet: inbound_allow_ports entries must be in 1..65535")
		}
	}
	if strings.TrimSpace(c.StateDir) == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			base = os.TempDir()
		}
		c.StateDir = filepath.Join(base, "mirage", "tailscale")
	} else if strings.HasPrefix(c.StateDir, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			c.StateDir = filepath.Join(home, c.StateDir[2:])
		}
	}
	if c.Hostname == "" {
		c.Hostname = "mirage"
	}
	return nil
}

// EffectiveForwards returns explicit InboundForwards plus TCP localhost entries for InboundAllowPorts.
func (c *Config) EffectiveForwards() []InboundForward {
	out := make([]InboundForward, 0, len(c.InboundForwards)+len(c.InboundAllowPorts))
	out = append(out, c.InboundForwards...)
	for _, p := range c.InboundAllowPorts {
		ps := strconv.Itoa(int(p))
		out = append(out, InboundForward{
			Network: "tcp",
			Listen:  ":" + ps,
			Target:  "127.0.0.1:" + ps,
		})
	}
	return out
}

// IsTailnetIP reports whether ip belongs to Tailscale CGNAT (100.64.0.0/10) or IPv6 ULA (fd7a:115c:a1e0::/48).
func IsTailnetIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return tailnetCGNAT.Contains(ip) || tailnetULA.Contains(ip)
}
