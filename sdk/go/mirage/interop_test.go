package mirage

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func findRustBinary(t *testing.T) string {
	t.Helper()
	bin, err := filepath.Abs("../../../target/debug/mirage")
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

func startRustServer(t *testing.T, mode CamouflageMode, psk string) (tcpPort, udpPort uint16) {
	t.Helper()
	bin := findRustBinary(t)
	tcpPort = reserveTCPPort(t)
	udpPort = reserveUDPPort(t)
	cfgPath := filepath.Join(t.TempDir(), "server.toml")
	cfg := fmt.Sprintf(`
tcp_listen = "127.0.0.1:%d"
udp_listen = "127.0.0.1:%d"
psk = "%s"
camouflage = "%s"
tls_sni = "www.example.com"
allow_private_targets = true

[shaping]
jitter_max_ms = 0
chaff_prob = 0.1
`, tcpPort, udpPort, psk, mode)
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

func TestURICompatibilityWithRustExport(t *testing.T) {
	bin := findRustBinary(t)
	examplesCfg, err := filepath.Abs("../../../examples/client.toml")
	if err != nil {
		t.Fatalf("resolve example config: %v", err)
	}
	out, err := exec.Command(bin, "export", "-c", examplesCfg, "--format", "uri").Output()
	if err != nil {
		t.Fatalf("rust export failed: %v", err)
	}
	uri := strings.TrimSpace(string(out))
	cfg, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("Go ParseURI failed on %q: %v", uri, err)
	}
	if cfg.ServerHost != "203.0.113.10" || cfg.TCPPort != 30443 || cfg.Camouflage != ModeTLS || cfg.UDPMode != UDPAuto {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	roundTrip, err := ParseURI(cfg.EncodeURI())
	if err != nil {
		t.Fatalf("round-trip ParseURI failed: %v", err)
	}
	if roundTrip.PSK != cfg.PSK || roundTrip.TLSSNI != cfg.TLSSNI || roundTrip.Tag != cfg.Tag {
		t.Fatalf("round-trip mismatch: got %+v want %+v", roundTrip, cfg)
	}
}

func TestRustInteropTCPAllModes(t *testing.T) {
	echoAddr := startTCPEcho(t)
	bin := findRustBinary(t)
	keyOut, err := exec.Command(bin, "keygen").Output()
	if err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	pskStr := strings.TrimSpace(string(keyOut))
	psk, err := DecodePSK(pskStr)
	if err != nil {
		t.Fatalf("DecodePSK failed: %v", err)
	}

	payload := make([]byte, 256*1024)
	for i := range payload {
		payload[i] = byte(i % 251)
	}

	for _, mode := range []CamouflageMode{ModeTLS, ModePrintable, ModeNone} {
		t.Run(string(mode), func(t *testing.T) {
			tcpPort, udpPort := startRustServer(t, mode, pskStr)
			shaping := DefaultShapingConfig()
			shaping.JitterMaxMS = 0
			client, err := NewClient(&Config{
				ServerHost: "127.0.0.1",
				TCPPort:    tcpPort,
				UDPPort:    udpPort,
				PSK:        psk,
				PSKBase64:  pskStr,
				Camouflage: mode,
				TLSSNI:     "www.example.com",
				UDPMode:    UDPAuto,
				Shaping:    shaping,
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := client.DialTCP(ctx, echoAddr)
			if err != nil {
				t.Fatalf("DialTCP (%s): %v", mode, err)
			}
			defer conn.Close()

			writeDone := make(chan error, 1)
			go func() {
				if _, err := conn.Write(payload); err != nil {
					writeDone <- err
					return
				}
				writeDone <- conn.CloseWrite()
			}()

			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("ReadAll (%s): %v", mode, err)
			}
			if err := <-writeDone; err != nil {
				t.Fatalf("write/CloseWrite (%s): %v", mode, err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("payload mismatch (%s): got %d bytes, want %d bytes", mode, len(got), len(payload))
			}
		})
	}
}

func TestRustInteropUDPNativeAndOverTCP(t *testing.T) {
	echoAddr := startUDPEcho(t)
	udpDst, err := net.ResolveUDPAddr("udp", echoAddr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	bin := findRustBinary(t)
	keyOut, err := exec.Command(bin, "keygen").Output()
	if err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	pskStr := strings.TrimSpace(string(keyOut))
	psk, err := DecodePSK(pskStr)
	if err != nil {
		t.Fatalf("DecodePSK: %v", err)
	}
	tcpPort, udpPort := startRustServer(t, ModeTLS, pskStr)

	for _, udpMode := range []UDPMode{UDPNative, UDPOverTCP} {
		t.Run(string(udpMode), func(t *testing.T) {
			shaping := DefaultShapingConfig()
			shaping.JitterMaxMS = 0
			client, err := NewClient(&Config{
				ServerHost: "127.0.0.1",
				TCPPort:    tcpPort,
				UDPPort:    udpPort,
				PSK:        psk,
				PSKBase64:  pskStr,
				Camouflage: ModeTLS,
				TLSSNI:     "www.example.com",
				UDPMode:    udpMode,
				Shaping:    shaping,
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			pc, err := client.DialUDP(ctx)
			if err != nil {
				t.Fatalf("DialUDP (%s): %v", udpMode, err)
			}
			defer pc.Close()
			_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))

			msg := []byte("go-to-rust-mirage-udp-" + string(udpMode))
			if _, err := pc.WriteTo(msg, udpDst); err != nil {
				t.Fatalf("WriteTo (%s): %v", udpMode, err)
			}
			buf := make([]byte, 2048)
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				t.Fatalf("ReadFrom (%s): %v", udpMode, err)
			}
			if !bytes.Equal(buf[:n], msg) {
				t.Fatalf("UDP mismatch (%s): got %q want %q", udpMode, buf[:n], msg)
			}

			if udpMode == UDPOverTCP {
				oversized := make([]byte, 17000)
				if _, err := pc.WriteTo(oversized, udpDst); err == nil {
					t.Fatalf("expected error for oversized UDP-over-TCP datagram")
				}
			}

			large := make([]byte, 4000)
			for i := range large {
				large[i] = byte(i % 251)
			}
			_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := pc.WriteTo(large, udpDst); err != nil {
				t.Fatalf("WriteTo large (%s): %v", udpMode, err)
			}
			bigBuf := make([]byte, 8192)
			ln, _, err := pc.ReadFrom(bigBuf)
			if err != nil {
				t.Fatalf("ReadFrom large (%s): %v", udpMode, err)
			}
			if !bytes.Equal(bigBuf[:ln], large) {
				t.Fatalf("large UDP mismatch (%s): got %d want %d", udpMode, ln, len(large))
			}
		})
	}
}

func TestConfigValidationAndStdBase64URI(t *testing.T) {
	var raw [32]byte
	raw[0] = 0xfb
	raw[1] = 0xff
	raw[2] = 0xfe
	stdPSK := base64.StdEncoding.EncodeToString(raw[:])
	if !strings.Contains(stdPSK, "+") || !strings.Contains(stdPSK, "/") || !strings.Contains(stdPSK, "=") {
		t.Fatalf("expected std base64 special chars in %q", stdPSK)
	}
	psk, err := DecodePSK(stdPSK)
	if err != nil {
		t.Fatalf("DecodePSK std: %v", err)
	}
	cfg := &Config{
		ServerHost: "2001:db8::1",
		TCPPort:    443,
		UDPPort:    8443,
		PSK:        psk,
		PSKBase64:  stdPSK,
		Camouflage: ModeTLS,
		TLSSNI:     "cdn.example.com",
		UDPMode:    UDPAuto,
		Tag:        "v6-node",
	}
	uri := cfg.EncodeURI()
	authority := strings.SplitN(strings.TrimPrefix(uri, "mirage://"), "@", 2)[0]
	if strings.ContainsAny(authority, "+/=") {
		t.Fatalf("EncodeURI did not canonicalize PSK: %s", authority)
	}
	parsed, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI: %v", err)
	}
	if parsed.PSK != raw || parsed.ServerHost != "2001:db8::1" || parsed.UDPPort != 8443 || parsed.Tag != "v6-node" {
		t.Fatalf("parsed mismatch: %+v", parsed)
	}

	// Invalid configs rejected by NewClient.
	for name, mutate := range map[string]func(*Config){
		"empty_host": func(c *Config) { c.ServerHost = "" },
		"zero_port":  func(c *Config) { c.TCPPort = 0 },
		"bad_camo":   func(c *Config) { c.Camouflage = "bogus" },
		"bad_udp":    func(c *Config) { c.UDPMode = "bogus" },
		"non_ascii":       func(c *Config) { c.TLSSNI = "exámple.com" },
		"sni_injection":   func(c *Config) { c.TLSSNI = "evil.com\"\n  x: 1" },
		"partial_shaping": func(c *Config) { c.Shaping = ShapingConfig{EarlyChunkMin: 128} },
	} {
		bad := *cfg
		mutate(&bad)
		if _, err := NewClient(&bad); err == nil {
			t.Fatalf("expected NewClient error for %s", name)
		}
	}
}

func TestPacketConnDeadlineWakeup(t *testing.T) {
	pc := &PacketConn{
		replyCh: make(chan udpReply, 1),
		done:    make(chan struct{}),
		dlWake:  make(chan struct{}),
	}
	errCh := make(chan error, 1)
	go func() {
		var buf [64]byte
		_, _, err := pc.ReadFrom(buf[:])
		errCh <- err
	}()
	time.Sleep(50 * time.Millisecond)
	_ = pc.SetReadDeadline(time.Now())
	select {
	case err := <-errCh:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected os.ErrDeadlineExceeded, got %v", err)
		}
		ne, ok := err.(net.Error)
		if !ok || !ne.Timeout() {
			t.Fatalf("expected net.Error with Timeout()==true, got %T (%v)", err, err)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("ReadFrom did not wake on SetReadDeadline")
	}
}

func TestRustInteropUDPAutoFailover(t *testing.T) {
	echoAddr := startUDPEcho(t)
	udpDst, err := net.ResolveUDPAddr("udp", echoAddr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	bin := findRustBinary(t)
	keyOut, err := exec.Command(bin, "keygen").Output()
	if err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	pskStr := strings.TrimSpace(string(keyOut))
	psk, err := DecodePSK(pskStr)
	if err != nil {
		t.Fatalf("DecodePSK: %v", err)
	}
	tcpPort, _ := startRustServer(t, ModeTLS, pskStr)
	// Bind and close a UDP port (or keep open without replying) to simulate UDP blackhole.
	blackhole, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole: %v", err)
	}
	t.Cleanup(func() { _ = blackhole.Close() })
	deadUDPPort := uint16(blackhole.LocalAddr().(*net.UDPAddr).Port)

	shaping := DefaultShapingConfig()
	shaping.JitterMaxMS = 0
	client, err := NewClient(&Config{
		ServerHost: "127.0.0.1",
		TCPPort:    tcpPort,
		UDPPort:    deadUDPPort,
		PSK:        psk,
		PSKBase64:  pskStr,
		Camouflage: ModeTLS,
		TLSSNI:     "www.example.com",
		UDPMode:    UDPAuto,
		Shaping:    shaping,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	pc, err := client.DialUDP(context.Background())
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer pc.Close()

	// Backdate unansweredSince so the 5th packet triggers immediate UDP-over-TCP failover.
	for i := 0; i < 4; i++ {
		if _, err := pc.WriteTo([]byte("probe"), udpDst); err != nil {
			t.Fatalf("WriteTo probe %d: %v", i, err)
		}
	}
	pc.mu.Lock()
	pc.unansweredSince = time.Now().Add(-6 * time.Second)
	pc.mu.Unlock()

	msg := []byte("auto-failover-payload")
	if _, err := pc.WriteTo(msg, udpDst); err != nil {
		t.Fatalf("WriteTo failover: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom after failover: %v", err)
	}
	if !bytes.Equal(buf[:n], msg) {
		t.Fatalf("failover mismatch: got %q want %q", buf[:n], msg)
	}
	pc.mu.Lock()
	switched := pc.useOverTCP
	pc.mu.Unlock()
	if !switched {
		t.Fatalf("expected PacketConn to switch to UDP-over-TCP")
	}
}
