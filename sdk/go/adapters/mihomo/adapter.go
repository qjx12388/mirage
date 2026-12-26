package mihomo

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/mirage-protocol/mirage-go/mirage"
)

const Type = "mirage"

// Option mirrors the YAML proxy block emitted by `mirage export --format mihomo`.
type Option struct {
	Name           string                                                            `proxy:"name"`
	Server         string                                                            `proxy:"server"`
	Port           uint16                                                            `proxy:"port"`
	UDPPort        uint16                                                            `proxy:"udp-port,omitempty"`
	MultiPort      *bool                                                             `proxy:"multi-port,omitempty" json:"multi-port,omitempty"`
	Ports          string                                                            `proxy:"ports,omitempty" json:"ports,omitempty"`
	HopInterval    int                                                               `proxy:"hop-interval,omitempty" json:"hop-interval,omitempty"`
	PSK            string                                                            `proxy:"psk"`
	Camouflage     string                                                            `proxy:"camouflage,omitempty"`
	SNI            string                                                            `proxy:"sni,omitempty"`
	UDPMode        string                                                            `proxy:"udp-mode,omitempty"`
	UDP            bool                                                              `proxy:"udp,omitempty"`
	Transport      string                                                            `proxy:"transport,omitempty" json:"transport,omitempty"`
	UpMbps         int                                                               `proxy:"up-mbps,omitempty" json:"up-mbps,omitempty"`
	DownMbps       int                                                               `proxy:"down-mbps,omitempty" json:"down-mbps,omitempty"`
	FEC            string                                                            `proxy:"fec,omitempty" json:"fec,omitempty"`
	Shaping        string                                                            `proxy:"shaping,omitempty"`
	PoolMinIdle    int                                                               `proxy:"pool-min-idle,omitempty"`
	PoolIdleTTL    int                                                               `proxy:"pool-idle-ttl,omitempty"`
	MuxConns       int                                                               `proxy:"mux-conns,omitempty"`
	MuxMaxStreams  int                                                               `proxy:"mux-max-streams,omitempty"`
	MuxMaxLifetime int                                                               `proxy:"mux-max-lifetime,omitempty"`
	DialContext    func(ctx context.Context, network, addr string) (net.Conn, error) `proxy:"-" json:"-"`
}

// Adapter is a native Mirage v2 proxy adapter for Mihomo (Clash.Meta), with zero SOCKS5.
type Adapter struct {
	name   string
	addr   string
	udp    bool
	client *mirage.Client
}

func NewAdapter(opt Option) (*Adapter, error) {
	psk, err := mirage.DecodePSK(opt.PSK)
	if err != nil {
		return nil, err
	}
	udpPort := opt.UDPPort
	if udpPort == 0 {
		udpPort = opt.Port
	}
	camo := mirage.ModeTLS
	if opt.Camouflage != "" {
		camo = mirage.CamouflageMode(strings.ToLower(strings.TrimSpace(opt.Camouflage)))
	}
	sni := opt.SNI
	if sni == "" {
		sni = "www.example.com"
	}
	udpMode := mirage.UDPAuto
	if opt.UDPMode != "" {
		udpMode = mirage.UDPMode(strings.ToLower(strings.TrimSpace(opt.UDPMode)))
	}
	cfg := &mirage.Config{
		ServerHost:     opt.Server,
		TCPPort:        opt.Port,
		UDPPort:        udpPort,
		MultiPort:      opt.MultiPort,
		Ports:          opt.Ports,
		HopInterval:    time.Duration(opt.HopInterval) * time.Second,
		PSK:            psk,
		PSKBase64:      opt.PSK,
		Camouflage:     camo,
		TLSSNI:         sni,
		UDPMode:        udpMode,
		Transport:      mirage.TransportMode(strings.ToLower(strings.TrimSpace(opt.Transport))),
		UpMbps:         opt.UpMbps,
		DownMbps:       opt.DownMbps,
		FEC:            strings.ToLower(strings.TrimSpace(opt.FEC)),
		ShapingProfile: opt.Shaping,
		Pool: mirage.PoolConfig{
			MinIdle: opt.PoolMinIdle,
			IdleTTL: time.Duration(opt.PoolIdleTTL) * time.Second,
		},
		Mux: mirage.MuxConfig{
			MaxConns:    opt.MuxConns,
			MaxStreams:  opt.MuxMaxStreams,
			MaxLifetime: time.Duration(opt.MuxMaxLifetime) * time.Second,
		},
		DialContext: opt.DialContext,
	}
	c, err := mirage.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	return &Adapter{
		name:   opt.Name,
		addr:   cfg.TCPAddr(),
		udp:    opt.UDP,
		client: c,
	}, nil
}

func (a *Adapter) Name() string     { return a.name }
func (a *Adapter) Type() string     { return Type }
func (a *Adapter) Addr() string     { return a.addr }
func (a *Adapter) SupportUDP() bool { return a.udp }

func (a *Adapter) DialContext(ctx context.Context, targetAddr string) (net.Conn, error) {
	return a.client.DialTCP(ctx, targetAddr)
}

func (a *Adapter) ListenPacketContext(ctx context.Context) (net.PacketConn, error) {
	return a.client.DialUDP(ctx)
}

func (a *Adapter) Close() error {
	if a.client == nil {
		return nil
	}
	return a.client.Close()
}
