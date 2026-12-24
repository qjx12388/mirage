package conf

import (
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/mirage"
	"google.golang.org/protobuf/proto"
)

// MirageClientConfig decodes the "settings" object of a "mirage" outbound
// (matching `mirage export --format xray`).
type MirageClientConfig struct {
	Address        string `json:"address"`
	Port           uint16 `json:"port"`
	UDPPort        uint16 `json:"udpPort,omitempty"`
	MultiPort      *bool  `json:"multiPort,omitempty"`
	Ports          string `json:"ports,omitempty"`
	HopInterval    uint32 `json:"hopInterval,omitempty"`
	PSK            string `json:"psk"`
	Camouflage     string `json:"camouflage,omitempty"`
	SNI            string `json:"sni,omitempty"`
	UDPMode        string `json:"udpMode,omitempty"`
	Cipher         string `json:"cipher,omitempty"`
	Shaping        string `json:"shaping,omitempty"`
	PoolMinIdle    uint32 `json:"poolMinIdle,omitempty"`
	PoolIdleTTL    uint32 `json:"poolIdleTtl,omitempty"`
	MuxConns       uint32 `json:"muxConns,omitempty"`
	MuxMaxStreams  uint32 `json:"muxMaxStreams,omitempty"`
	MuxMaxLifetime uint32 `json:"muxMaxLifetime,omitempty"`
}

// Build implements Buildable.
func (c *MirageClientConfig) Build() (proto.Message, error) {
	if c.Address == "" {
		return nil, errors.New("mirage: missing address")
	}
	if c.Port == 0 {
		return nil, errors.New("mirage: missing or invalid port")
	}
	if c.PSK == "" {
		return nil, errors.New("mirage: missing psk")
	}
	udpPort := c.UDPPort
	if udpPort == 0 {
		udpPort = c.Port
	}
	return &mirage.ClientConfig{
		Address:        c.Address,
		Port:           uint32(c.Port),
		UdpPort:        uint32(udpPort),
		MultiPort:      c.MultiPort,
		Ports:          c.Ports,
		HopInterval:    c.HopInterval,
		Psk:            c.PSK,
		Camouflage:     c.Camouflage,
		Sni:            c.SNI,
		UdpMode:        c.UDPMode,
		Cipher:         c.Cipher,
		Shaping:        c.Shaping,
		PoolMinIdle:    c.PoolMinIdle,
		PoolIdleTtl:    c.PoolIdleTTL,
		MuxConns:       c.MuxConns,
		MuxMaxStreams:  c.MuxMaxStreams,
		MuxMaxLifetime: c.MuxMaxLifetime,
	}, nil
}
