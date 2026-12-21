package singbox

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestNewOutboundFromExportedOptions(t *testing.T) {
	var raw [32]byte
	raw[0] = 7
	psk := base64.RawURLEncoding.EncodeToString(raw[:])
	payload := `{"server":"203.0.113.10","server_port":443,"udp_port":443,"psk":"` + psk + `","camouflage":"tls","tls_sni":"www.example.com","udp_mode":"auto"}`
	var opts Options
	if err := json.Unmarshal([]byte(payload), &opts); err != nil {
		t.Fatalf("unmarshal options: %v", err)
	}
	ob, err := NewOutbound("mirage-out", opts)
	if err != nil {
		t.Fatalf("NewOutbound: %v", err)
	}
	if ob.Type() != Type || ob.Tag() != "mirage-out" {
		t.Fatalf("unexpected metadata: type=%s tag=%s", ob.Type(), ob.Tag())
	}
}
