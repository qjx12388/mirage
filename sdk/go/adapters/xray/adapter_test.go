package xray

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type exportedConfig struct {
	Outbounds []struct {
		Tag      string   `json:"tag"`
		Protocol string   `json:"protocol"`
		Settings Settings `json:"settings"`
	} `json:"outbounds"`
}

func findRustBinary(t *testing.T) string {
	t.Helper()
	bin, err := filepath.Abs("../../../../target/debug/mirage")
	if err != nil {
		t.Fatalf("resolve rust binary: %v", err)
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("rust binary not found at %s (run `cargo build` first): %v", bin, err)
	}
	return bin
}

func reserveTCPPort(t *testing.T) uint16 {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve tcp port: %v", err)
	}
	defer l.Close()
	return uint16(l.Addr().(*net.TCPAddr).Port)
}

func reserveUDPPort(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve udp port: %v", err)
	}
	defer pc.Close()
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

func startTCPEcho(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp echo listen: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return l.Addr().String()
}

func startUDPEcho(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp echo listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 8192)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String()
}

func startRustServer(t *testing.T, psk string) (tcpPort, udpPort uint16) {
	t.Helper()
	bin := findRustBinary(t)
	tcpPort = reserveTCPPort(t)
	udpPort = reserveUDPPort(t)
	cfgPath := filepath.Join(t.TempDir(), "server.toml")
	cfg := fmt.Sprintf(`
tcp_listen = "127.0.0.1:%d"
udp_listen = "127.0.0.1:%d"
psk = "%s"
camouflage = "tls"
tls_sni = "www.example.com"
allow_private_targets = true

[shaping]
jitter_max_ms = 0
chaff_prob = 0.05
`, tcpPort, udpPort, psk)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write server.toml: %v", err)
	}
	cmd := exec.Command(bin, "server", "-c", cfgPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start rust server: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	addr := fmt.Sprintf("127.0.0.1:%d", tcpPort)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return tcpPort, udpPort
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("rust server did not become ready on %s; stderr=%s", addr, stderr.String())
	return 0, 0
}

func TestNewAdapterFromExportedSettings(t *testing.T) {
	var raw [32]byte
	raw[0] = 5
	psk := base64.RawURLEncoding.EncodeToString(raw[:])
	payload := `{"outbounds":[{"tag":"mirage-out","protocol":"mirage","settings":{"address":"203.0.113.10","port":443,"udpPort":8443,"psk":"` + psk + `","camouflage":"tls","sni":"www.example.com","udpMode":"auto","cipher":"chacha20poly1305","shaping":"fast","poolMinIdle":4,"poolIdleTtl":25,"muxConns":4,"muxMaxStreams":32,"muxMaxLifetime":240}}]}`
	var doc exportedConfig
	if err := json.Unmarshal([]byte(payload), &doc); err != nil {
		t.Fatalf("unmarshal exported xray config: %v", err)
	}
	if len(doc.Outbounds) != 1 || doc.Outbounds[0].Protocol != Protocol {
		t.Fatalf("unexpected outbounds: %+v", doc.Outbounds)
	}
	settings := doc.Outbounds[0].Settings
	if settings.Shaping != "fast" || settings.PoolMinIdle != 4 || settings.PoolIdleTTL != 25 || settings.MuxConns != 4 || settings.MuxMaxStreams != 32 || settings.MuxMaxLifetime != 240 {
		t.Fatalf("unexpected decoded settings: %+v", settings)
	}
	settings.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, context.Canceled
	}
	encoded, err := json.Marshal(settings)
	if err != nil {
		t.Fatalf("marshal settings with DialContext: %v", err)
	}
	if strings.Contains(string(encoded), "DialContext") {
		t.Fatalf("DialContext should be omitted from JSON: %s", encoded)
	}

	ad, err := NewAdapter(settings)
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	defer ad.Close()
	if ad.Protocol() != Protocol || ad.Addr() != "203.0.113.10:443" {
		t.Fatalf("unexpected metadata: protocol=%s addr=%s", ad.Protocol(), ad.Addr())
	}
	if _, err := ad.DialContext(context.Background(), "udp", "127.0.0.1:53"); err == nil {
		t.Fatalf("expected error for unsupported tcp network")
	}
	if _, err := NewAdapter(Settings{Address: "203.0.113.10", Port: 443, PSK: "bad"}); err == nil {
		t.Fatalf("expected error for invalid PSK")
	}
	if _, err := NewAdapter(Settings{Address: "203.0.113.10", Port: 443, PSK: psk, Shaping: "bogus"}); err == nil {
		t.Fatalf("expected error for invalid shaping profile")
	}
	if _, err := NewAdapter(Settings{Address: "203.0.113.10", Port: 443, PSK: psk, PoolIdleTTL: 2}); err == nil {
		t.Fatalf("expected error for invalid poolIdleTtl")
	}
	if _, err := NewAdapter(Settings{Address: "203.0.113.10", Port: 443, PSK: psk, MuxMaxLifetime: 10}); err == nil {
		t.Fatalf("expected error for invalid muxMaxLifetime")
	}
}

func TestRustExportAndInteropTCPUDP(t *testing.T) {
	bin := findRustBinary(t)
	echoTCP := startTCPEcho(t)
	echoUDP := startUDPEcho(t)
	udpDst, err := net.ResolveUDPAddr("udp", echoUDP)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	keyOut, err := exec.Command(bin, "keygen").Output()
	if err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	pskStr := strings.TrimSpace(string(keyOut))
	tcpPort, udpPort := startRustServer(t, pskStr)

	clientCfgPath := filepath.Join(t.TempDir(), "client.toml")
	clientCfg := fmt.Sprintf(`
server_tcp = "127.0.0.1:%d"
server_udp = "127.0.0.1:%d"
psk = "%s"
camouflage = "tls"
tls_sni = "www.example.com"
udp_mode = "auto"

[shaping]
jitter_max_ms = 0
chaff_prob = 0.05
`, tcpPort, udpPort, pskStr)
	if err := os.WriteFile(clientCfgPath, []byte(clientCfg), 0o600); err != nil {
		t.Fatalf("write client.toml: %v", err)
	}

	out, err := exec.Command(bin, "export", "-c", clientCfgPath, "--format", "xray").Output()
	if err != nil {
		t.Fatalf("mirage export --format xray failed: %v", err)
	}
	var doc exportedConfig
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal xray export JSON: %v\n%s", err, out)
	}
	if len(doc.Outbounds) != 1 || doc.Outbounds[0].Tag != "mirage-out" || doc.Outbounds[0].Protocol != Protocol {
		t.Fatalf("unexpected exported outbound: %+v", doc.Outbounds)
	}

	ad, err := NewAdapter(doc.Outbounds[0].Settings)
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	defer ad.Close()

	// 1. Direct TCP echo through Xray adapter.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := ad.DialContext(ctx, "tcp", echoTCP)
	if err != nil {
		t.Fatalf("DialContext TCP: %v", err)
	}
	tcpMsg := []byte("xray-adapter-tcp-interop")
	if _, err := conn.Write(tcpMsg); err != nil {
		conn.Close()
		t.Fatalf("TCP Write: %v", err)
	}
	type closeWriter interface{ CloseWrite() error }
	if cw, ok := conn.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
	gotTCP, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("TCP ReadAll: %v", err)
	}
	if !bytes.Equal(gotTCP, tcpMsg) {
		t.Fatalf("TCP mismatch: got %q want %q", gotTCP, tcpMsg)
	}

	// 2. Direct UDP echo through Xray adapter.
	pc, err := ad.ListenPacketContext(ctx)
	if err != nil {
		t.Fatalf("ListenPacketContext: %v", err)
	}
	defer pc.Close()
	udpMsg := []byte("xray-adapter-udp-interop")
	if _, err := pc.WriteTo(udpMsg, udpDst); err != nil {
		t.Fatalf("UDP WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("UDP ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], udpMsg) {
		t.Fatalf("UDP mismatch: got %q want %q", buf[:n], udpMsg)
	}

	// 3. WithDialContext override (simulating Xray's per-call internet.Dialer).
	var mu sync.Mutex
	var tcpDials, udpDials int
	dialer := &net.Dialer{}
	override, err := ad.WithDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		switch network {
		case "tcp":
			tcpDials++
		case "udp":
			udpDials++
		}
		mu.Unlock()
		return dialer.DialContext(ctx, network, addr)
	})
	if err != nil {
		t.Fatalf("WithDialContext: %v", err)
	}
	defer override.Close()

	oc, err := override.DialContext(ctx, "tcp", echoTCP)
	if err != nil {
		t.Fatalf("override DialContext TCP: %v", err)
	}
	ovTCPMsg := []byte("xray-override-tcp")
	if _, err := oc.Write(ovTCPMsg); err != nil {
		oc.Close()
		t.Fatalf("override TCP Write: %v", err)
	}
	if cw, ok := oc.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
	gotOvTCP, err := io.ReadAll(oc)
	_ = oc.Close()
	if err != nil || !bytes.Equal(gotOvTCP, ovTCPMsg) {
		t.Fatalf("override TCP mismatch: got=%q err=%v", gotOvTCP, err)
	}

	opc, err := override.ListenPacketContext(ctx)
	if err != nil {
		t.Fatalf("override ListenPacketContext: %v", err)
	}
	defer opc.Close()
	ovUDPMsg := []byte("xray-override-udp")
	if _, err := opc.WriteTo(ovUDPMsg, udpDst); err != nil {
		t.Fatalf("override UDP WriteTo: %v", err)
	}
	_ = opc.SetReadDeadline(time.Now().Add(3 * time.Second))
	on, _, err := opc.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:on], ovUDPMsg) {
		t.Fatalf("override UDP mismatch: got=%q err=%v", buf[:on], err)
	}

	mu.Lock()
	defer mu.Unlock()
	if tcpDials < 1 || udpDials < 1 {
		t.Fatalf("expected custom DialContext invoked for tcp and udp, got tcp=%d udp=%d", tcpDials, udpDials)
	}
}
