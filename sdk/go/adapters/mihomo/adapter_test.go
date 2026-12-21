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
		Name:       "mirage-node",
		Server:     "203.0.113.10",
		Port:       443,
		UDPPort:    443,
		PSK:        psk,
		Camouflage: "tls",
		SNI:        "www.example.com",
		UDPMode:    "auto",
		UDP:        true,
	})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	if ad.Type() != Type || ad.Name() != "mirage-node" || !ad.SupportUDP() || ad.Addr() != "203.0.113.10:443" {
		t.Fatalf("unexpected adapter metadata: %+v", ad)
	}
}
