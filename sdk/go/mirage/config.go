package mirage

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type CamouflageMode string

const (
	ModeTLS       CamouflageMode = "tls"
	ModePrintable CamouflageMode = "printable"
	ModeNone      CamouflageMode = "none"
)

type UDPMode string

const (
	UDPAuto    UDPMode = "auto"
	UDPNative  UDPMode = "native"
	UDPOverTCP UDPMode = "over_tcp"
)

type TransportMode string

const (
	TransportTCP  TransportMode = "tcp"
	TransportRUDP TransportMode = "rudp"
	TransportAuto TransportMode = "auto"
)

type CipherPreference string

const (
	CipherAuto             CipherPreference = "auto"
	CipherAES256GCM        CipherPreference = "aes256gcm"
	CipherChaCha20Poly1305 CipherPreference = "chacha20poly1305"
)

type ShapingConfig struct {
	EarlyFramesMin int
	EarlyFramesMax int
	EarlyChunkMin  int
	EarlyChunkMax  int
	BulkChunkMin   int
	BulkChunkMax   int
	EarlyPadMin    int
	EarlyPadMax    int
	BulkPadMax     int
	JitterMaxMS    int
	ChaffProb      float64
	UDPMaxWireSize int
	UDPPadMax      int
}

// ShapingConfigForProfile returns the ShapingConfig preset for profile.
// An empty profile selects "balanced".
func ShapingConfigForProfile(profile string) (ShapingConfig, error) {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "", "balanced":
		return ShapingConfig{
			EarlyFramesMin: 4,
			EarlyFramesMax: 10,
			EarlyChunkMin:  128,
			EarlyChunkMax:  1400,
			BulkChunkMin:   4096,
			BulkChunkMax:   16384,
			EarlyPadMin:    48,
			EarlyPadMax:    512,
			BulkPadMax:     48,
			JitterMaxMS:    12,
			ChaffProb:      0.15,
			UDPMaxWireSize: 1280,
			UDPPadMax:      96,
		}, nil
	case "fast":
		return ShapingConfig{
			EarlyFramesMin: 2,
			EarlyFramesMax: 4,
			EarlyChunkMin:  256,
			EarlyChunkMax:  1400,
			BulkChunkMin:   8192,
			BulkChunkMax:   16384,
			EarlyPadMin:    16,
			EarlyPadMax:    160,
			BulkPadMax:     16,
			JitterMaxMS:    0,
			ChaffProb:      0.0,
			UDPMaxWireSize: 1280,
			UDPPadMax:      32,
		}, nil
	case "stealth":
		return ShapingConfig{
			EarlyFramesMin: 6,
			EarlyFramesMax: 14,
			EarlyChunkMin:  128,
			EarlyChunkMax:  1200,
			BulkChunkMin:   4096,
			BulkChunkMax:   16384,
			EarlyPadMin:    64,
			EarlyPadMax:    512,
			BulkPadMax:     96,
			JitterMaxMS:    20,
			ChaffProb:      0.25,
			UDPMaxWireSize: 1280,
			UDPPadMax:      128,
		}, nil
	default:
		return ShapingConfig{}, fmt.Errorf("mirage: unknown shaping profile %q (expected balanced, fast, or stealth)", profile)
	}
}

func DefaultShapingConfig() ShapingConfig {
	cfg, _ := ShapingConfigForProfile("balanced")
	return cfg
}

type PoolConfig struct {
	MinIdle int
	IdleTTL time.Duration
}

type MuxConfig struct {
	MaxConns    int
	MaxStreams  int
	MaxLifetime time.Duration
	IdleTimeout time.Duration
}

type PortRange struct {
	Start uint16
	End   uint16
}

func ParsePortRanges(spec string) ([]PortRange, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, errors.New("mirage: ports specification cannot be empty")
	}
	parts := strings.Split(trimmed, ",")
	if len(parts) > 64 {
		return nil, errors.New("mirage: ports specification supports at most 64 ranges")
	}
	out := make([]PortRange, 0, len(parts))
	for _, raw := range parts {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			return nil, fmt.Errorf("mirage: empty token in ports specification %q", spec)
		}
		var s, e int
		var err error
		if a, b, ok := strings.Cut(tok, "-"); ok {
			s, err = strconv.Atoi(strings.TrimSpace(a))
			if err != nil {
				return nil, fmt.Errorf("mirage: invalid start port in %q", tok)
			}
			e, err = strconv.Atoi(strings.TrimSpace(b))
			if err != nil {
				return nil, fmt.Errorf("mirage: invalid end port in %q", tok)
			}
		} else {
			s, err = strconv.Atoi(tok)
			if err != nil {
				return nil, fmt.Errorf("mirage: invalid port %q", tok)
			}
			e = s
		}
		if s < 1 || e < 1 || s > 65535 || e > 65535 || s > e {
			return nil, fmt.Errorf("mirage: invalid port range %q (must satisfy 1 <= start <= end <= 65535)", tok)
		}
		out = append(out, PortRange{Start: uint16(s), End: uint16(e)})
	}
	return out, nil
}

func PickPort(ranges []PortRange, fallback uint16) uint16 {
	var total int
	for _, r := range ranges {
		total += int(r.End-r.Start) + 1
	}
	if total <= 0 {
		return fallback
	}
	idx, err := randomRangeInt(0, total-1)
	if err != nil {
		return fallback
	}
	for _, r := range ranges {
		span := int(r.End-r.Start) + 1
		if idx < span {
			return r.Start + uint16(idx)
		}
		idx -= span
	}
	return fallback
}

type Config struct {
	ServerHost       string
	TCPPort          uint16
	UDPPort          uint16
	MultiPort        *bool
	Ports            string
	HopInterval      time.Duration
	PSK              [32]byte
	PSKBase64        string
	Camouflage       CamouflageMode
	TLSSNI           string
	UDPMode          UDPMode
	Transport        TransportMode
	UpMbps           int
	DownMbps         int
	FEC              string
	Cipher           CipherPreference
	MaxClockSkewSecs uint64
	ShapingProfile   string
	Shaping          ShapingConfig
	Pool             PoolConfig
	Mux              MuxConfig
	Tag              string
	// Optional custom transport dialer for TCP ("tcp") and native UDP ("udp").
	// When set, DialUDP and native UDP rotation call DialContext directly
	// without calling net.ResolveUDPAddr.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (c *Config) TCPAddr() string {
	return net.JoinHostPort(c.ServerHost, strconv.Itoa(int(c.TCPPort)))
}

func (c *Config) UDPAddr() string {
	p := c.UDPPort
	if p == 0 {
		p = c.TCPPort
	}
	return net.JoinHostPort(c.ServerHost, strconv.Itoa(int(p)))
}

func (c *Config) MultiPortEnabled() bool {
	if c.MultiPort != nil {
		return *c.MultiPort
	}
	return strings.TrimSpace(c.Ports) != ""
}

func DecodePSK(encoded string) ([32]byte, error) {
	var out [32]byte
	trimmed := strings.TrimSpace(encoded)
	raw, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		raw, err = base64.StdEncoding.DecodeString(trimmed)
		if err != nil {
			return out, fmt.Errorf("mirage: invalid base64 PSK: %w", err)
		}
	}
	if len(raw) != 32 {
		return out, fmt.Errorf("mirage: PSK must be 32 bytes, got %d", len(raw))
	}
	copy(out[:], raw)
	return out, nil
}

// ParseURI parses an official `mirage://<psk>@<host>:<port>?camo=tls&sni=...&udp=auto[#tag]` URI.
func ParseURI(raw string) (*Config, error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "mirage://") {
		return nil, errors.New("mirage: URI must start with mirage://")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("mirage: invalid URI: %w", err)
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, errors.New("mirage: URI missing PSK")
	}
	pskStr := u.User.Username()
	psk, err := DecodePSK(pskStr)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	portStr := u.Port()
	if host == "" || portStr == "" {
		return nil, errors.New("mirage: URI missing host or port")
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, fmt.Errorf("mirage: invalid port %q", portStr)
	}
	udpPort := uint16(portNum)
	q := u.Query()

	var multiPort *bool
	if v := q.Get("multi_port"); v != "" {
		var b bool
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "on":
			b = true
		case "0", "false", "off":
			b = false
		default:
			return nil, fmt.Errorf("mirage: invalid multi_port %q (expected 1/0/true/false/on/off)", v)
		}
		multiPort = &b
	}

	ports := ""
	if v := q.Get("ports"); v != "" {
		if _, err := ParsePortRanges(v); err != nil {
			return nil, err
		}
		ports = v
	}

	var hopInterval time.Duration
	if v := q.Get("hop_interval"); v != "" {
		sec, err := strconv.Atoi(v)
		if err != nil || sec < 5 || sec > 3600 {
			return nil, fmt.Errorf("mirage: invalid hop_interval %q (must be in [5, 3600])", v)
		}
		hopInterval = time.Duration(sec) * time.Second
	}

	camo := ModeTLS
	if v := q.Get("camo"); v != "" {
		switch strings.ToLower(v) {
		case "tls":
			camo = ModeTLS
		case "printable":
			camo = ModePrintable
		case "none":
			camo = ModeNone
		default:
			return nil, fmt.Errorf("mirage: invalid camo mode %q", v)
		}
	}

	sni := "www.example.com"
	if v := q.Get("sni"); v != "" {
		sni = v
	}

	udpMode := UDPAuto
	if v := q.Get("udp"); v != "" {
		switch strings.ToLower(v) {
		case "auto":
			udpMode = UDPAuto
		case "native":
			udpMode = UDPNative
		case "over_tcp":
			udpMode = UDPOverTCP
		default:
			return nil, fmt.Errorf("mirage: invalid udp mode %q", v)
		}
	}

	if v := q.Get("udp_port"); v != "" {
		up, err := strconv.Atoi(v)
		if err != nil || up <= 0 || up > 65535 {
			return nil, fmt.Errorf("mirage: invalid udp_port %q", v)
		}
		udpPort = uint16(up)
	}

	var transport TransportMode
	if v := q.Get("transport"); v != "" {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "tcp":
			transport = TransportTCP
		case "rudp":
			transport = TransportRUDP
		case "auto":
			transport = TransportAuto
		default:
			return nil, fmt.Errorf("mirage: invalid transport %q (expected tcp, rudp, or auto)", v)
		}
	}

	var upMbps int
	if v := q.Get("up"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 10000 {
			return nil, fmt.Errorf("mirage: invalid up %q (must be in [0, 10000])", v)
		}
		upMbps = n
	}

	var downMbps int
	if v := q.Get("down"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 10000 {
			return nil, fmt.Errorf("mirage: invalid down %q (must be in [0, 10000])", v)
		}
		downMbps = n
	}

	var fec string
	if v := q.Get("fec"); v != "" {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "auto", "on", "off":
			fec = strings.ToLower(strings.TrimSpace(v))
		default:
			return nil, fmt.Errorf("mirage: invalid fec %q (expected auto, on, or off)", v)
		}
	}

	cfg := &Config{
		ServerHost:       host,
		TCPPort:          uint16(portNum),
		UDPPort:          udpPort,
		MultiPort:        multiPort,
		Ports:            ports,
		HopInterval:      hopInterval,
		PSK:              psk,
		PSKBase64:        base64.RawURLEncoding.EncodeToString(psk[:]),
		Camouflage:       camo,
		TLSSNI:           sni,
		UDPMode:          udpMode,
		Transport:        transport,
		UpMbps:           upMbps,
		DownMbps:         downMbps,
		FEC:              fec,
		MaxClockSkewSecs: 60,
		Shaping:          DefaultShapingConfig(),
		Tag:              u.Fragment,
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (s ShapingConfig) Validate() error {
	if s.EarlyFramesMin < 0 || s.EarlyFramesMin > s.EarlyFramesMax {
		return errors.New("mirage: early_frames_min must be >= 0 and <= early_frames_max")
	}
	if s.EarlyChunkMin <= 0 || s.EarlyChunkMin > s.EarlyChunkMax || s.EarlyChunkMax > maxFramePayload {
		return errors.New("mirage: invalid early_chunk_min/early_chunk_max")
	}
	if s.BulkChunkMin <= 0 || s.BulkChunkMin > s.BulkChunkMax || s.BulkChunkMax > maxFramePayload {
		return errors.New("mirage: invalid bulk_chunk_min/bulk_chunk_max")
	}
	if s.EarlyPadMin < 0 || s.EarlyPadMin > s.EarlyPadMax || s.EarlyPadMax > maxFramePad || s.BulkPadMax < 0 || s.BulkPadMax > maxFramePad {
		return errors.New("mirage: invalid padding bounds")
	}
	if s.JitterMaxMS < 0 {
		return errors.New("mirage: jitter_max_ms must be >= 0")
	}
	if math.IsNaN(s.ChaffProb) || s.ChaffProb < 0 || s.ChaffProb > 1 {
		return errors.New("mirage: chaff_prob must be in [0.0, 1.0]")
	}
	if s.UDPMaxWireSize < 256 || s.UDPMaxWireSize > 1500 {
		return errors.New("mirage: udp_max_wire_size must be in [256, 1500]")
	}
	if s.UDPPadMax < 0 || s.UDPPadMax > 512 {
		return errors.New("mirage: udp_pad_max must be in [0, 512]")
	}
	return nil
}

func validateSNI(sni string) error {
	if len(sni) == 0 || len(sni) > 253 {
		return errors.New("mirage: tls_sni must be non-empty ASCII domain <= 253 bytes")
	}
	for _, label := range strings.Split(sni, ".") {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("mirage: tls_sni contains invalid label length")
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
			if !ok {
				return errors.New("mirage: tls_sni contains invalid character")
			}
		}
	}
	return nil
}

func (c *Config) Validate() error {
	if strings.TrimSpace(c.ServerHost) == "" {
		return errors.New("mirage: missing server host")
	}
	if c.TCPPort == 0 {
		return errors.New("mirage: invalid tcp port 0")
	}
	if strings.TrimSpace(c.Ports) != "" {
		if _, err := ParsePortRanges(c.Ports); err != nil {
			return err
		}
	}
	if c.MultiPort != nil && *c.MultiPort && strings.TrimSpace(c.Ports) == "" {
		return errors.New("mirage: multi_port is true but ports is not configured")
	}
	if c.HopInterval != 0 && (c.HopInterval < 5*time.Second || c.HopInterval > time.Hour) {
		return errors.New("mirage: hop_interval must be in [5s, 1h]")
	}
	switch c.Camouflage {
	case ModeTLS, ModePrintable, ModeNone:
	default:
		return fmt.Errorf("mirage: invalid camo mode %q", c.Camouflage)
	}
	switch c.UDPMode {
	case UDPAuto, UDPNative, UDPOverTCP:
	default:
		return fmt.Errorf("mirage: invalid udp mode %q", c.UDPMode)
	}
	switch c.Transport {
	case "", TransportTCP, TransportRUDP, TransportAuto:
	default:
		return fmt.Errorf("mirage: invalid transport mode %q", c.Transport)
	}
	if c.UpMbps < 0 || c.UpMbps > 10000 {
		return errors.New("mirage: up_mbps must be in [0, 10000]")
	}
	if c.DownMbps < 0 || c.DownMbps > 10000 {
		return errors.New("mirage: down_mbps must be in [0, 10000]")
	}
	switch c.FEC {
	case "", "auto", "on", "off":
	default:
		return fmt.Errorf("mirage: invalid fec mode %q", c.FEC)
	}
	switch c.Cipher {
	case "", CipherAuto, CipherAES256GCM, CipherChaCha20Poly1305:
	default:
		return fmt.Errorf("mirage: invalid cipher preference %q", c.Cipher)
	}
	if err := validateSNI(c.TLSSNI); err != nil {
		return err
	}
	if c.MaxClockSkewSecs > 600 {
		return errors.New("mirage: max_clock_skew_secs must be in [1, 600]")
	}
	if strings.TrimSpace(c.ShapingProfile) != "" {
		if _, err := ShapingConfigForProfile(c.ShapingProfile); err != nil {
			return err
		}
	}
	if c.Shaping != (ShapingConfig{}) {
		if err := c.Shaping.Validate(); err != nil {
			return err
		}
	}
	if c.Pool.MinIdle < 0 || c.Pool.MinIdle > 8 {
		return errors.New("mirage: pool.min_idle must be in [0, 8]")
	}
	if c.Pool.IdleTTL < 0 || (c.Pool.IdleTTL > 0 && (c.Pool.IdleTTL < 5*time.Second || c.Pool.IdleTTL > 5*time.Minute)) {
		return errors.New("mirage: pool.idle_ttl must be in [5s, 5m]")
	}
	if c.Mux.MaxConns < 0 || c.Mux.MaxConns > 8 {
		return errors.New("mirage: mux.max_conns must be in [0, 8]")
	}
	if c.Mux.MaxStreams < 0 || c.Mux.MaxStreams > 128 {
		return errors.New("mirage: mux.max_streams must be in [1, 128]")
	}
	if c.Mux.MaxLifetime < 0 || (c.Mux.MaxLifetime > 0 && (c.Mux.MaxLifetime < 30*time.Second || c.Mux.MaxLifetime > 3600*time.Second)) {
		return errors.New("mirage: mux.max_lifetime must be in [30s, 3600s]")
	}
	if c.Mux.IdleTimeout < 0 || (c.Mux.IdleTimeout > 0 && (c.Mux.IdleTimeout < 15*time.Second || c.Mux.IdleTimeout > 600*time.Second)) {
		return errors.New("mirage: mux.idle_timeout must be in [15s, 600s]")
	}
	return nil
}

func (c *Config) EncodeURI() string {
	psk := base64.RawURLEncoding.EncodeToString(c.PSK[:])
	host := c.ServerHost
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	camo := c.Camouflage
	if camo == "" {
		camo = ModeTLS
	}
	udpMode := c.UDPMode
	if udpMode == "" {
		udpMode = UDPAuto
	}
	s := fmt.Sprintf("mirage://%s@%s:%d?camo=%s&sni=%s&udp=%s",
		psk, host, c.TCPPort, camo, url.QueryEscape(c.TLSSNI), udpMode)
	if c.UDPPort != 0 && c.UDPPort != c.TCPPort {
		s += fmt.Sprintf("&udp_port=%d", c.UDPPort)
	}
	if c.MultiPort != nil {
		if *c.MultiPort {
			s += "&multi_port=1"
		} else {
			s += "&multi_port=0"
		}
	}
	if strings.TrimSpace(c.Ports) != "" {
		s += "&ports=" + url.QueryEscape(c.Ports)
	}
	if c.HopInterval > 0 {
		s += fmt.Sprintf("&hop_interval=%d", int(c.HopInterval/time.Second))
	}
	if c.Transport == TransportTCP {
		s += "&transport=tcp"
	} else if c.Transport == TransportRUDP ||
		(c.UpMbps > 0 && c.UpMbps != 20) ||
		(c.DownMbps > 0 && c.DownMbps != 50) ||
		(c.FEC != "" && c.FEC != "auto") {
		t := c.Transport
		if t == "" {
			t = TransportAuto
		}
		s += "&transport=" + string(t)
		if c.UpMbps > 0 {
			s += fmt.Sprintf("&up=%d", c.UpMbps)
		}
		if c.DownMbps > 0 {
			s += fmt.Sprintf("&down=%d", c.DownMbps)
		}
		if c.FEC != "" && c.FEC != "auto" {
			s += "&fec=" + c.FEC
		}
	}
	if c.Tag != "" {
		s += "#" + url.PathEscape(c.Tag)
	}
	return s
}
