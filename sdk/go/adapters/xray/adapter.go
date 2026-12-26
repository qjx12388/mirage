package xray

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/mirage-protocol/mirage-go/mirage"
)

const Protocol = "mirage"

// Settings mirrors the outbound settings JSON emitted by `mirage export --format xray`.
type Settings struct {
	Address        string                                                            `json:"address"`
	Port           uint16                                                            `json:"port"`
	UDPPort        uint16                                                            `json:"udpPort,omitempty"`
	MultiPort      *bool                                                             `json:"multiPort,omitempty"`
	Ports          string                                                            `json:"ports,omitempty"`
	HopInterval    int                                                               `json:"hopInterval,omitempty"`
	PSK            string                                                            `json:"psk"`
	Camouflage     string                                                            `json:"camouflage,omitempty"`
	SNI            string                                                            `json:"sni,omitempty"`
	UDPMode        string                                                            `json:"udpMode,omitempty"`
	Transport      string                                                            `json:"transport,omitempty"`
	UpMbps         int                                                               `json:"upMbps,omitempty"`
	DownMbps       int                                                               `json:"downMbps,omitempty"`
	FEC            string                                                            `json:"fec,omitempty"`
	Cipher         string                                                            `json:"cipher,omitempty"`
	Shaping        string                                                            `json:"shaping,omitempty"`
	PoolMinIdle    int                                                               `json:"poolMinIdle,omitempty"`
	PoolIdleTTL    int                                                               `json:"poolIdleTtl,omitempty"`
	MuxConns       int                                                               `json:"muxConns,omitempty"`
	MuxMaxStreams  int                                                               `json:"muxMaxStreams,omitempty"`
	MuxMaxLifetime int                                                               `json:"muxMaxLifetime,omitempty"`
	DialContext    func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// Adapter is a native Mirage v2 outbound adapter for Xray-core, with zero extra dependencies.
type Adapter struct {
	addr   string
	cfg    mirage.Config
	client *mirage.Client
}

func NewAdapter(s Settings) (*Adapter, error) {
	psk, err := mirage.DecodePSK(s.PSK)
	if err != nil {
		return nil, err
	}
	udpPort := s.UDPPort
	if udpPort == 0 {
		udpPort = s.Port
	}
	camo := mirage.ModeTLS
	if s.Camouflage != "" {
		camo = mirage.CamouflageMode(strings.ToLower(strings.TrimSpace(s.Camouflage)))
	}
	sni := s.SNI
	if sni == "" {
		sni = "www.example.com"
	}
	udpMode := mirage.UDPAuto
	if s.UDPMode != "" {
		udpMode = mirage.UDPMode(strings.ToLower(strings.TrimSpace(s.UDPMode)))
	}
	cipher := mirage.CipherAuto
	if s.Cipher != "" {
		cipher = mirage.CipherPreference(strings.ToLower(strings.TrimSpace(s.Cipher)))
	}
	cfg := mirage.Config{
		ServerHost:     s.Address,
		TCPPort:        s.Port,
		UDPPort:        udpPort,
		MultiPort:      s.MultiPort,
		Ports:          s.Ports,
		HopInterval:    time.Duration(s.HopInterval) * time.Second,
		PSK:            psk,
		PSKBase64:      s.PSK,
		Camouflage:     camo,
		TLSSNI:         sni,
		UDPMode:        udpMode,
		Transport:      mirage.TransportMode(strings.ToLower(strings.TrimSpace(s.Transport))),
		UpMbps:         s.UpMbps,
		DownMbps:       s.DownMbps,
		FEC:            strings.ToLower(strings.TrimSpace(s.FEC)),
		Cipher:         cipher,
		ShapingProfile: s.Shaping,
		Pool: mirage.PoolConfig{
			MinIdle: s.PoolMinIdle,
			IdleTTL: time.Duration(s.PoolIdleTTL) * time.Second,
		},
		Mux: mirage.MuxConfig{
			MaxConns:    s.MuxConns,
			MaxStreams:  s.MuxMaxStreams,
			MaxLifetime: time.Duration(s.MuxMaxLifetime) * time.Second,
		},
		DialContext: s.DialContext,
	}
	c, err := mirage.NewClient(&cfg)
	if err != nil {
		return nil, err
	}
	return &Adapter{
		addr:   cfg.TCPAddr(),
		cfg:    cfg,
		client: c,
	}, nil
}

// WithDialContext returns a lightweight Adapter clone using dialFn as its
// underlying TCP/UDP transport dialer (for Xray's per-call internet.Dialer)
// without mutating the receiver.
func (a *Adapter) WithDialContext(dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) (*Adapter, error) {
	cp := a.cfg
	cp.DialContext = dialFn
	c, err := mirage.NewClient(&cp)
	if err != nil {
		return nil, err
	}
	return &Adapter{
		addr:   cp.TCPAddr(),
		cfg:    cp,
		client: c,
	}, nil
}

func (a *Adapter) Protocol() string { return Protocol }
func (a *Adapter) Addr() string     { return a.addr }

func (a *Adapter) DialContext(ctx context.Context, network, targetAddr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
		return a.client.DialTCP(ctx, targetAddr)
	default:
		return nil, fmt.Errorf("mirage xray adapter: unsupported tcp network %q", network)
	}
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
