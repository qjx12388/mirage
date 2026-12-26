package singbox

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/mirage-protocol/mirage-go/mirage"
)

const Type = "mirage"

// Options mirrors the JSON outbound emitted by `mirage export --format sing-box`.
type Options struct {
	Server         string                                                            `json:"server"`
	ServerPort     uint16                                                            `json:"server_port"`
	UDPPort        uint16                                                            `json:"udp_port,omitempty"`
	MultiPort      *bool                                                             `json:"multi_port,omitempty"`
	Ports          string                                                            `json:"ports,omitempty"`
	HopInterval    int                                                               `json:"hop_interval,omitempty"`
	PSK            string                                                            `json:"psk"`
	Camouflage     string                                                            `json:"camouflage,omitempty"`
	TLSSNI         string                                                            `json:"tls_sni,omitempty"`
	UDPMode        string                                                            `json:"udp_mode,omitempty"`
	Transport      string                                                            `json:"transport,omitempty"`
	UpMbps         int                                                               `json:"up_mbps,omitempty"`
	DownMbps       int                                                               `json:"down_mbps,omitempty"`
	FEC            string                                                            `json:"fec,omitempty"`
	Shaping        string                                                            `json:"shaping,omitempty"`
	PoolMinIdle    int                                                               `json:"pool_min_idle,omitempty"`
	PoolIdleTTL    int                                                               `json:"pool_idle_ttl,omitempty"`
	MuxConns       int                                                               `json:"mux_conns,omitempty"`
	MuxMaxStreams  int                                                               `json:"mux_max_streams,omitempty"`
	MuxMaxLifetime int                                                               `json:"mux_max_lifetime,omitempty"`
	DialContext    func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// Outbound is a native Mirage v2 outbound implementation for sing-box (no SOCKS5).
type Outbound struct {
	tag    string
	client *mirage.Client
}

func NewOutbound(tag string, opts Options) (*Outbound, error) {
	psk, err := mirage.DecodePSK(opts.PSK)
	if err != nil {
		return nil, err
	}
	udpPort := opts.UDPPort
	if udpPort == 0 {
		udpPort = opts.ServerPort
	}
	camo := mirage.ModeTLS
	if opts.Camouflage != "" {
		camo = mirage.CamouflageMode(strings.ToLower(strings.TrimSpace(opts.Camouflage)))
	}
	sni := opts.TLSSNI
	if sni == "" {
		sni = "www.example.com"
	}
	udpMode := mirage.UDPAuto
	if opts.UDPMode != "" {
		udpMode = mirage.UDPMode(strings.ToLower(strings.TrimSpace(opts.UDPMode)))
	}
	c, err := mirage.NewClient(&mirage.Config{
		ServerHost:     opts.Server,
		TCPPort:        opts.ServerPort,
		UDPPort:        udpPort,
		MultiPort:      opts.MultiPort,
		Ports:          opts.Ports,
		HopInterval:    time.Duration(opts.HopInterval) * time.Second,
		PSK:            psk,
		PSKBase64:      opts.PSK,
		Camouflage:     camo,
		TLSSNI:         sni,
		UDPMode:        udpMode,
		Transport:      mirage.TransportMode(strings.ToLower(strings.TrimSpace(opts.Transport))),
		UpMbps:         opts.UpMbps,
		DownMbps:       opts.DownMbps,
		FEC:            strings.ToLower(strings.TrimSpace(opts.FEC)),
		ShapingProfile: opts.Shaping,
		Pool: mirage.PoolConfig{
			MinIdle: opts.PoolMinIdle,
			IdleTTL: time.Duration(opts.PoolIdleTTL) * time.Second,
		},
		Mux: mirage.MuxConfig{
			MaxConns:    opts.MuxConns,
			MaxStreams:  opts.MuxMaxStreams,
			MaxLifetime: time.Duration(opts.MuxMaxLifetime) * time.Second,
		},
		DialContext: opts.DialContext,
	})
	if err != nil {
		return nil, err
	}
	return &Outbound{tag: tag, client: c}, nil
}

func (o *Outbound) Type() string { return Type }
func (o *Outbound) Tag() string  { return o.tag }

func (o *Outbound) DialContext(ctx context.Context, network, destination string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
		return o.client.DialTCP(ctx, destination)
	default:
		return nil, fmt.Errorf("mirage sing-box outbound: unsupported tcp network %q", network)
	}
}

func (o *Outbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return o.client.DialUDP(ctx)
}

func (o *Outbound) Close() error {
	if o.client == nil {
		return nil
	}
	return o.client.Close()
}
