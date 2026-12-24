package option

type MirageOutboundOptions struct {
	DialerOptions
	ServerOptions
	UDPPort    uint16      `json:"udp_port,omitempty"`
	PSK        string      `json:"psk"`
	Camouflage string      `json:"camouflage,omitempty"`
	TLSSNI     string      `json:"tls_sni,omitempty"`
	UDPMode    string      `json:"udp_mode,omitempty"`
	Network    NetworkList `json:"network,omitempty"`
}
