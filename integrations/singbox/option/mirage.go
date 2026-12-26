package option

type MirageOutboundOptions struct {
	DialerOptions
	ServerOptions
	UDPPort        uint16      `json:"udp_port,omitempty"`
	MultiPort      *bool       `json:"multi_port,omitempty"`
	Ports          string      `json:"ports,omitempty"`
	HopInterval    int         `json:"hop_interval,omitempty"`
	PSK            string      `json:"psk"`
	Camouflage     string      `json:"camouflage,omitempty"`
	TLSSNI         string      `json:"tls_sni,omitempty"`
	UDPMode        string      `json:"udp_mode,omitempty"`
	Transport      string      `json:"transport,omitempty"`
	UpMbps         int         `json:"up_mbps,omitempty"`
	DownMbps       int         `json:"down_mbps,omitempty"`
	FEC            string      `json:"fec,omitempty"`
	Shaping        string      `json:"shaping,omitempty"`
	PoolMinIdle    int         `json:"pool_min_idle,omitempty"`
	PoolIdleTTL    int         `json:"pool_idle_ttl,omitempty"`
	MuxConns       int         `json:"mux_conns,omitempty"`
	MuxMaxStreams  int         `json:"mux_max_streams,omitempty"`
	MuxMaxLifetime int         `json:"mux_max_lifetime,omitempty"`
	Network        NetworkList `json:"network,omitempty"`
}
