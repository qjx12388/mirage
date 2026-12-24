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
	payload := `{"server":"203.0.113.10","server_port":443,"udp_port":443,"psk":"` + psk + `","camouflage":"tls","tls_sni":"www.example.com","udp_mode":"auto","shaping":"stealth","pool_min_idle":4,"pool_idle_ttl":25,"mux_conns":4,"mux_max_streams":32,"mux_max_lifetime":240}`
	var opts Options
	if err := json.Unmarshal([]byte(payload), &opts); err != nil {
		t.Fatalf("unmarshal options: %v", err)
	}
	if opts.Shaping != "stealth" || opts.PoolMinIdle != 4 || opts.PoolIdleTTL != 25 || opts.MuxConns != 4 || opts.MuxMaxStreams != 32 || opts.MuxMaxLifetime != 240 {
		t.Fatalf("unexpected decoded options: %+v", opts)
	}
	ob, err := NewOutbound("mirage-out", opts)
	if err != nil {
		t.Fatalf("NewOutbound: %v", err)
	}
	defer ob.Close()
	if ob.Type() != Type || ob.Tag() != "mirage-out" {
		t.Fatalf("unexpected metadata: type=%s tag=%s", ob.Type(), ob.Tag())
	}
	if _, err := NewOutbound("bad", Options{Server: "203.0.113.10", ServerPort: 443, PSK: psk, Shaping: "bogus"}); err == nil {
		t.Fatalf("expected error for invalid shaping profile")
	}
	if _, err := NewOutbound("bad", Options{Server: "203.0.113.10", ServerPort: 443, PSK: psk, MuxMaxStreams: 129}); err == nil {
		t.Fatalf("expected error for invalid mux_max_streams")
	}
}
