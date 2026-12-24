package mihomo

import (
	"encoding/base64"
	"testing"
)

func TestNewAdapterMetadata(t *testing.T) {
	var raw [32]byte
	raw[0] = 9
	psk := base64.RawURLEncoding.EncodeToString(raw[:])
	ad, err := NewAdapter(Option{
		Name:           "mirage-node",
		Server:         "203.0.113.10",
		Port:           443,
		UDPPort:        443,
		PSK:            psk,
		Camouflage:     "tls",
		SNI:            "www.example.com",
		UDPMode:        "auto",
		UDP:            true,
		Shaping:        "fast",
		PoolMinIdle:    4,
		PoolIdleTTL:    25,
		MuxConns:       4,
		MuxMaxStreams:  32,
		MuxMaxLifetime: 240,
	})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	defer ad.Close()
	if ad.Type() != Type || ad.Name() != "mirage-node" || !ad.SupportUDP() || ad.Addr() != "203.0.113.10:443" {
		t.Fatalf("unexpected adapter metadata: %+v", ad)
	}
	if _, err := NewAdapter(Option{Server: "203.0.113.10", Port: 443, PSK: psk, Shaping: "bogus"}); err == nil {
		t.Fatalf("expected error for invalid shaping profile")
	}
	if _, err := NewAdapter(Option{Server: "203.0.113.10", Port: 443, PSK: psk, MuxConns: 9}); err == nil {
		t.Fatalf("expected error for invalid mux-conns")
	}
	if _, err := NewAdapter(Option{Server: "203.0.113.10", Port: 443, PSK: psk, PoolMinIdle: 9}); err == nil {
		t.Fatalf("expected error for invalid pool-min-idle")
	}
}
