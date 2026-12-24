package mirage

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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
	return startRustServerWithCipher(t, mode, psk, "")
}

func startRustServerWithCipher(t *testing.T, mode CamouflageMode, psk string, cipherPref string) (tcpPort, udpPort uint16) {
	return startRustServerWithOptions(t, mode, psk, cipherPref, 0)
}

func startRustServerWithOptions(t *testing.T, mode CamouflageMode, psk string, cipherPref string, poolIdleTimeoutSecs int) (tcpPort, udpPort uint16) {
	t.Helper()
	bin := findRustBinary(t)
	tcpPort = reserveTCPPort(t)
	udpPort = reserveUDPPort(t)
	cfgPath := filepath.Join(t.TempDir(), "server.toml")
	extra := ""
	if cipherPref != "" {
		extra += fmt.Sprintf("cipher = %q\n", cipherPref)
	}
	if poolIdleTimeoutSecs > 0 {
		extra += fmt.Sprintf("pool_idle_timeout_secs = %d\n", poolIdleTimeoutSecs)
	}
	cfg := fmt.Sprintf(`
tcp_listen = "127.0.0.1:%d"
udp_listen = "127.0.0.1:%d"
psk = "%s"
camouflage = "%s"
tls_sni = "www.example.com"
allow_private_targets = true
%s
[shaping]
jitter_max_ms = 0
chaff_prob = 0.1
`, tcpPort, udpPort, psk, mode, extra)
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
		"empty_host":      func(c *Config) { c.ServerHost = "" },
		"zero_port":       func(c *Config) { c.TCPPort = 0 },
		"bad_camo":        func(c *Config) { c.Camouflage = "bogus" },
		"bad_udp":         func(c *Config) { c.UDPMode = "bogus" },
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

func TestRustInteropPooledTCPAndUDPPortRotation(t *testing.T) {
	echoTCP := startTCPEcho(t)
	echoUDP := startUDPEcho(t)
	udpDst, err := net.ResolveUDPAddr("udp", echoUDP)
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

	// 1. Go Client with warm FLAG_POOLED_TCP pool against live Rust server.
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
		UDPMode:    UDPAuto,
		Shaping:    shaping,
		Pool: PoolConfig{
			MinIdle: 2,
			IdleTTL: 30 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("NewClient pooled: %v", err)
	}
	defer client.Close()

	for i := 0; i < 4; i++ {
		msg := []byte(fmt.Sprintf("go-pooled-payload-%d", i))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := client.DialTCP(ctx, echoTCP)
		cancel()
		if err != nil {
			t.Fatalf("DialTCP pooled %d: %v", i, err)
		}
		if _, err := conn.Write(msg); err != nil {
			conn.Close()
			t.Fatalf("Write pooled %d: %v", i, err)
		}
		_ = conn.CloseWrite()
		got, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("ReadAll pooled %d: %v", i, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("pooled mismatch %d: got %q want %q", i, got, msg)
		}
		if i == 0 {
			deadline := time.Now().Add(2 * time.Second)
			for client.poolIdleLen() < 2 && time.Now().Before(deadline) {
				time.Sleep(25 * time.Millisecond)
			}
			if client.poolIdleLen() < 1 {
				t.Fatalf("expected pool to pre-warm after first flow")
			}
		}
	}

	// 2. UDP recovery rotates ephemeral local source port.
	pc, err := client.DialUDP(context.Background())
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer pc.Close()
	initPort := pc.LocalAddr().(*net.UDPAddr).Port

	pc.mu.Lock()
	pc.useOverTCP = true
	pc.nextNativeProbe = time.Now().Add(-1 * time.Second)
	pc.mu.Unlock()

	msg := []byte("go-port-rotation-probe")
	if _, err := pc.WriteTo(msg, udpDst); err != nil {
		t.Fatalf("WriteTo rotate probe: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom rotate probe: %v", err)
	}
	if !bytes.Equal(buf[:n], msg) {
		t.Fatalf("rotate probe mismatch: got %q want %q", buf[:n], msg)
	}
	rotatedPort := pc.LocalAddr().(*net.UDPAddr).Port
	if rotatedPort == initPort {
		t.Fatalf("expected UDP source port rotation (still %d)", initPort)
	}
}

func TestXAES256GCMVectors(t *testing.T) {
	nonce := []byte("ABCDEFGHIJKLMNOPQRSTUVWX")
	pt := []byte("XAES-256-GCM")

	cases := []struct {
		name     string
		keyByte  byte
		aad      []byte
		expected string
	}{
		{
			name:     "empty_aad",
			keyByte:  0x01,
			aad:      nil,
			expected: "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271",
		},
		{
			name:     "with_aad",
			keyByte:  0x03,
			aad:      []byte("c2sp.org/XAES-256-GCM"),
			expected: "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var key [32]byte
			for i := range key {
				key[i] = tc.keyByte
			}
			xa, err := newXAES256GCM(key)
			if err != nil {
				t.Fatalf("newXAES256GCM: %v", err)
			}
			ct, err := xa.Seal(nil, nonce, pt, tc.aad)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			want, err := hex.DecodeString(tc.expected)
			if err != nil {
				t.Fatalf("DecodeString: %v", err)
			}
			if !bytes.Equal(ct, want) {
				t.Fatalf("ciphertext mismatch:\ngot:  %x\nwant: %x", ct, want)
			}
			got, err := xa.Open(nil, nonce, ct, tc.aad)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !bytes.Equal(got, pt) {
				t.Fatalf("plaintext mismatch: got %q want %q", got, pt)
			}
			if _, err := xa.Open(nil, nonce, ct, []byte("bad-aad")); err == nil {
				t.Fatalf("expected error on tampered AAD")
			}
		})
	}
}

func TestRustInteropCipherNegotiation(t *testing.T) {
	echoTCP := startTCPEcho(t)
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

	if (runtime.GOOS == "darwin" || runtime.GOOS == "ios") && runtime.GOARCH == "arm64" && !hasHardwareAES() {
		t.Fatalf("expected hasHardwareAES()==true on %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	expectedAuto := cipherChaCha20Poly1305
	if hasHardwareAES() {
		expectedAuto = cipherAES256GCM
	}

	cases := []struct {
		name         string
		serverCipher string
		clientCipher CipherPreference
		wantSuite    byte
	}{
		{name: "auto_auto", serverCipher: "auto", clientCipher: CipherAuto, wantSuite: expectedAuto},
		{name: "auto_chacha", serverCipher: "auto", clientCipher: CipherChaCha20Poly1305, wantSuite: cipherChaCha20Poly1305},
		{name: "chacha_auto", serverCipher: "chacha20poly1305", clientCipher: CipherAuto, wantSuite: cipherChaCha20Poly1305},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tcpPort, udpPort := startRustServerWithCipher(t, ModeTLS, pskStr, tc.serverCipher)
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
				UDPMode:    UDPAuto,
				Cipher:     tc.clientCipher,
				Shaping:    shaping,
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			defer client.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := client.DialTCP(ctx, echoTCP)
			if err != nil {
				t.Fatalf("DialTCP: %v", err)
			}
			defer conn.Close()
			if conn.cipherSuite != tc.wantSuite {
				t.Fatalf("negotiated cipher mismatch: got 0x%02x want 0x%02x", conn.cipherSuite, tc.wantSuite)
			}
			msg := []byte("cipher-negotiation-" + tc.name)
			if _, err := conn.Write(msg); err != nil {
				t.Fatalf("Write: %v", err)
			}
			_ = conn.CloseWrite()
			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("echo mismatch: got %q want %q", got, msg)
			}
		})
	}
}

func TestGoPooledTCPDiscardsStaleServerClosedSession(t *testing.T) {
	echoTCP := startTCPEcho(t)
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
	tcpPort, udpPort := startRustServerWithOptions(t, ModeTLS, pskStr, "", 5)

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
		UDPMode:    UDPAuto,
		Shaping:    shaping,
		Pool: PoolConfig{
			MinIdle: 1,
			IdleTTL: 30 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	// Flow 1 triggers lazy pre-warm of 1 idle pooled session.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	c1, err := client.DialTCP(ctx1, echoTCP)
	cancel1()
	if err != nil {
		t.Fatalf("flow 1 DialTCP: %v", err)
	}
	_, _ = c1.Write([]byte("warmup"))
	_ = c1.CloseWrite()
	got1, err := io.ReadAll(c1)
	_ = c1.Close()
	if err != nil || string(got1) != "warmup" {
		t.Fatalf("flow 1 mismatch: got=%q err=%v", got1, err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for client.poolIdleLen() < 1 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if client.poolIdleLen() < 1 {
		t.Fatalf("expected warm pooled session")
	}

	// Wait past the server's 5s pool_idle_timeout_secs while client's 30s IdleTTL still holds it.
	time.Sleep(6 * time.Second)

	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	c2, err := client.DialTCP(ctx2, echoTCP)
	cancel2()
	if err != nil {
		t.Fatalf("flow 2 DialTCP: %v", err)
	}
	defer c2.Close()
	if _, err := c2.Write([]byte("after-stale-discard")); err != nil {
		t.Fatalf("flow 2 Write: %v", err)
	}
	_ = c2.CloseWrite()
	got2, err := io.ReadAll(c2)
	if err != nil {
		t.Fatalf("flow 2 ReadAll: %v", err)
	}
	if string(got2) != "after-stale-discard" {
		t.Fatalf("flow 2 mismatch: got %q", got2)
	}
}

func TestGoUDPAutoClosedPortECONNREFUSED(t *testing.T) {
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

	// Bind and immediately close a UDP port so loopback returns ICMP Port Unreachable (ECONNREFUSED).
	closed, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen closed port: %v", err)
	}
	closedPort := uint16(closed.LocalAddr().(*net.UDPAddr).Port)
	_ = closed.Close()

	shaping := DefaultShapingConfig()
	shaping.JitterMaxMS = 0
	client, err := NewClient(&Config{
		ServerHost: "127.0.0.1",
		TCPPort:    tcpPort,
		UDPPort:    closedPort,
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
	defer client.Close()
	pc, err := client.DialUDP(context.Background())
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer pc.Close()

	for i := 0; i < 4; i++ {
		if _, err := pc.WriteTo([]byte("closed-probe"), udpDst); err != nil {
			t.Fatalf("WriteTo probe %d failed (should ignore ECONNREFUSED): %v", i, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	pc.mu.Lock()
	pc.unansweredSince = time.Now().Add(-6 * time.Second)
	pc.mu.Unlock()

	msg := []byte("closed-port-failover-ok")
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

func TestCustomDialContextTCPAndNativeUDP(t *testing.T) {
	echoTCP := startTCPEcho(t)
	echoUDP := startUDPEcho(t)
	udpDst, err := net.ResolveUDPAddr("udp", echoUDP)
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

	// Use an unresolvable host to prove DialUDP and rotateNative bypass net.ResolveUDPAddr.
	const fakeHost = "custom-dialer.invalid"
	wantTCP := net.JoinHostPort(fakeHost, fmt.Sprintf("%d", tcpPort))
	wantUDP := net.JoinHostPort(fakeHost, fmt.Sprintf("%d", udpPort))
	realTCP := fmt.Sprintf("127.0.0.1:%d", tcpPort)
	realUDP := fmt.Sprintf("127.0.0.1:%d", udpPort)

	type dialCall struct {
		network string
		addr    string
	}
	var mu sync.Mutex
	var calls []dialCall
	baseDialer := &net.Dialer{}
	customDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		calls = append(calls, dialCall{network: network, addr: addr})
		mu.Unlock()
		switch network {
		case "tcp":
			if addr != wantTCP {
				return nil, fmt.Errorf("unexpected tcp dial addr %q", addr)
			}
			return baseDialer.DialContext(ctx, "tcp", realTCP)
		case "udp":
			if addr != wantUDP {
				return nil, fmt.Errorf("unexpected udp dial addr %q", addr)
			}
			return baseDialer.DialContext(ctx, "udp", realUDP)
		default:
			return nil, fmt.Errorf("unexpected network %q", network)
		}
	}

	shaping := DefaultShapingConfig()
	shaping.JitterMaxMS = 0
	client, err := NewClient(&Config{
		ServerHost:  fakeHost,
		TCPPort:     tcpPort,
		UDPPort:     udpPort,
		PSK:         psk,
		PSKBase64:   pskStr,
		Camouflage:  ModeTLS,
		TLSSNI:      "www.example.com",
		UDPMode:     UDPAuto,
		Shaping:     shaping,
		DialContext: customDial,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	// 1. TCP through custom DialContext.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.DialTCP(ctx, echoTCP)
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	tcpMsg := []byte("custom-dialer-tcp-echo")
	if _, err := conn.Write(tcpMsg); err != nil {
		conn.Close()
		t.Fatalf("TCP Write: %v", err)
	}
	_ = conn.CloseWrite()
	gotTCP, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("TCP ReadAll: %v", err)
	}
	if !bytes.Equal(gotTCP, tcpMsg) {
		t.Fatalf("TCP mismatch: got %q want %q", gotTCP, tcpMsg)
	}

	// 2. Native UDP through custom DialContext.
	pc, err := client.DialUDP(ctx)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer pc.Close()
	initPort := pc.LocalAddr().(*net.UDPAddr).Port

	udpMsg := []byte("custom-dialer-udp-echo")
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

	// 3. rotateNative must also invoke custom DialContext without net.ResolveUDPAddr.
	pc.mu.Lock()
	pc.useOverTCP = true
	pc.nextNativeProbe = time.Now().Add(-1 * time.Second)
	pc.mu.Unlock()

	rotMsg := []byte("custom-dialer-udp-rotate")
	if _, err := pc.WriteTo(rotMsg, udpDst); err != nil {
		t.Fatalf("UDP rotate WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	rn, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("UDP rotate ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:rn], rotMsg) {
		t.Fatalf("UDP rotate mismatch: got %q want %q", buf[:rn], rotMsg)
	}
	rotatedPort := pc.LocalAddr().(*net.UDPAddr).Port
	if rotatedPort == initPort {
		t.Fatalf("expected UDP source port rotation via custom DialContext (still %d)", initPort)
	}

	mu.Lock()
	tcpCalls, udpCalls := 0, 0
	for _, c := range calls {
		if c.network == "tcp" && c.addr == wantTCP {
			tcpCalls++
		}
		if c.network == "udp" && c.addr == wantUDP {
			udpCalls++
		}
	}
	mu.Unlock()
	if tcpCalls < 1 || udpCalls < 2 {
		t.Fatalf("expected >=1 tcp and >=2 udp (DialUDP + rotateNative) custom dial calls, got tcp=%d udp=%d (%+v)", tcpCalls, udpCalls, calls)
	}
}

func TestPortRangeParsingURIRoundTripAndRotation(t *testing.T) {
	ranges, err := ParsePortRanges("30000-35000, 36000")
	if err != nil {
		t.Fatalf("ParsePortRanges: %v", err)
	}
	if len(ranges) != 2 {
		t.Fatalf("expected 2 ranges, got %d", len(ranges))
	}
	for _, bad := range []string{"", "0", "35000-30000", "30000,,30001", "70000", "abc"} {
		if _, err := ParsePortRanges(bad); err == nil {
			t.Fatalf("expected ParsePortRanges(%q) to fail", bad)
		}
	}

	var psk [32]byte
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	orig := &Config{
		ServerHost:  "203.0.113.10",
		TCPPort:     30443,
		UDPPort:     30443,
		Ports:       "30000-35000",
		HopInterval: 30 * time.Second,
		PSK:         psk,
		Camouflage:  ModeTLS,
		TLSSNI:      "www.example.com",
		UDPMode:     UDPAuto,
		Shaping:     DefaultShapingConfig(),
	}
	uri := orig.EncodeURI()
	parsed, err := ParseURI(uri)
	if err != nil {
		t.Fatalf("ParseURI(%q): %v", uri, err)
	}
	if parsed.Ports != "30000-35000" || parsed.HopInterval != 30*time.Second {
		t.Fatalf("URI round-trip mismatch: ports=%q hop=%v", parsed.Ports, parsed.HopInterval)
	}

	// Verify live TCP + timed UDP port hopping across a range redirected to the test Rust server.
	echoTCP := startTCPEcho(t)
	echoUDP := startUDPEcho(t)
	udpDst, err := net.ResolveUDPAddr("udp", echoUDP)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	bin := findRustBinary(t)
	keyOut, err := exec.Command(bin, "keygen").Output()
	if err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	pskStr := strings.TrimSpace(string(keyOut))
	srvPSK, err := DecodePSK(pskStr)
	if err != nil {
		t.Fatalf("DecodePSK: %v", err)
	}
	tcpPort, udpPort := startRustServer(t, ModeTLS, pskStr)

	var mu sync.Mutex
	tcpPorts := make(map[int]int)
	udpPorts := make(map[int]int)
	baseDialer := &net.Dialer{}
	customDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if host != "127.0.0.1" {
			return nil, fmt.Errorf("unexpected host %q", host)
		}
		var p int
		if _, err := fmt.Sscanf(portStr, "%d", &p); err != nil {
			return nil, err
		}
		if p < 30000 || p > 35000 {
			return nil, fmt.Errorf("dialed port %d outside 30000-35000", p)
		}
		mu.Lock()
		if network == "tcp" {
			tcpPorts[p]++
			mu.Unlock()
			return baseDialer.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort))
		}
		udpPorts[p]++
		mu.Unlock()
		return baseDialer.DialContext(ctx, "udp", fmt.Sprintf("127.0.0.1:%d", udpPort))
	}

	shaping := DefaultShapingConfig()
	shaping.JitterMaxMS = 0
	client, err := NewClient(&Config{
		ServerHost:  "127.0.0.1",
		TCPPort:     tcpPort,
		UDPPort:     udpPort,
		Ports:       "30000-35000",
		HopInterval: 5 * time.Second,
		PSK:         srvPSK,
		PSKBase64:   pskStr,
		Camouflage:  ModeTLS,
		TLSSNI:      "www.example.com",
		UDPMode:     UDPAuto,
		Shaping:     shaping,
		DialContext: customDial,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	for i := 0; i < 6; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := client.DialTCP(ctx, echoTCP)
		cancel()
		if err != nil {
			t.Fatalf("DialTCP[%d]: %v", i, err)
		}
		msg := []byte(fmt.Sprintf("hop-tcp-%d", i))
		_, _ = conn.Write(msg)
		_ = conn.CloseWrite()
		got, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("TCP[%d] mismatch: got=%q err=%v", i, got, err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pc, err := client.DialUDP(ctx)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer pc.Close()

	buf := make([]byte, 2048)
	for i := 0; i < 3; i++ {
		if i > 0 {
			pc.mu.Lock()
			pc.nextHop = time.Now().Add(-1 * time.Second)
			pc.mu.Unlock()
		}
		msg := []byte(fmt.Sprintf("hop-udp-%d", i))
		if _, err := pc.WriteTo(msg, udpDst); err != nil {
			t.Fatalf("UDP[%d] WriteTo: %v", i, err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := pc.ReadFrom(buf)
		if err != nil || !bytes.Equal(buf[:n], msg) {
			t.Fatalf("UDP[%d] mismatch: got=%q err=%v", i, buf[:n], err)
		}
	}
	if err := pc.Close(); err != nil {
		t.Fatalf("pc.Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(tcpPorts) < 2 {
		t.Fatalf("expected >=2 distinct TCP ports across 6 dials, got %v", tcpPorts)
	}
	if len(udpPorts) < 2 {
		t.Fatalf("expected >=2 distinct UDP ports across 2 hops, got %v", udpPorts)
	}
}

func TestMultiPortToggleAndURI(t *testing.T) {
	boolPtr := func(b bool) *bool { return &b }
	var psk [32]byte
	for i := range psk {
		psk[i] = byte(i + 7)
	}

	// multi_port=true requires ports.
	badCfg := &Config{
		ServerHost: "203.0.113.10",
		TCPPort:    30443,
		MultiPort:  boolPtr(true),
		PSK:        psk,
		Camouflage: ModeTLS,
		TLSSNI:     "www.example.com",
		UDPMode:    UDPAuto,
		Shaping:    DefaultShapingConfig(),
	}
	if err := badCfg.Validate(); err == nil {
		t.Fatalf("expected Validate to reject multi_port=true without ports")
	}

	// multi_port=false ignores ports in URI round-trip and MultiPortEnabled().
	offCfg := *badCfg
	offCfg.MultiPort = boolPtr(false)
	offCfg.Ports = "30000-35000"
	if offCfg.MultiPortEnabled() {
		t.Fatalf("expected MultiPortEnabled()==false when MultiPort=false")
	}
	if err := offCfg.Validate(); err != nil {
		t.Fatalf("Validate(offCfg): %v", err)
	}
	parsedOff, err := ParseURI(offCfg.EncodeURI())
	if err != nil {
		t.Fatalf("ParseURI(offCfg): %v", err)
	}
	if parsedOff.MultiPort == nil || *parsedOff.MultiPort || parsedOff.Ports != "30000-35000" {
		t.Fatalf("unexpected offCfg URI parse: multi_port=%v ports=%q", parsedOff.MultiPort, parsedOff.Ports)
	}
	if parsedOff.MultiPortEnabled() {
		t.Fatalf("expected parsed offCfg MultiPortEnabled()==false")
	}

	// multi_port=1 without ports must be rejected by ParseURI.
	baseURI := (&Config{
		ServerHost: "203.0.113.10",
		TCPPort:    30443,
		PSK:        psk,
		Camouflage: ModeTLS,
		TLSSNI:     "www.example.com",
		UDPMode:    UDPAuto,
		Shaping:    DefaultShapingConfig(),
	}).EncodeURI()
	if _, err := ParseURI(baseURI + "&multi_port=1"); err == nil {
		t.Fatalf("expected ParseURI to reject multi_port=1 without ports")
	}

	// Verify live client with MultiPort=false uses fixed ports even when Ports is set.
	echoTCP := startTCPEcho(t)
	echoUDP := startUDPEcho(t)
	udpDst, err := net.ResolveUDPAddr("udp", echoUDP)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	bin := findRustBinary(t)
	keyOut, err := exec.Command(bin, "keygen").Output()
	if err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	pskStr := strings.TrimSpace(string(keyOut))
	srvPSK, err := DecodePSK(pskStr)
	if err != nil {
		t.Fatalf("DecodePSK: %v", err)
	}
	tcpPort, udpPort := startRustServer(t, ModeTLS, pskStr)

	var mu sync.Mutex
	var dialedTCP, dialedUDP []string
	baseDialer := &net.Dialer{}
	customDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		if network == "tcp" {
			dialedTCP = append(dialedTCP, addr)
		} else {
			dialedUDP = append(dialedUDP, addr)
		}
		mu.Unlock()
		return baseDialer.DialContext(ctx, network, addr)
	}

	shaping := DefaultShapingConfig()
	shaping.JitterMaxMS = 0
	client, err := NewClient(&Config{
		ServerHost:  "127.0.0.1",
		TCPPort:     tcpPort,
		UDPPort:     udpPort,
		MultiPort:   boolPtr(false),
		Ports:       "30000-35000",
		HopInterval: 5 * time.Second,
		PSK:         srvPSK,
		PSKBase64:   pskStr,
		Camouflage:  ModeTLS,
		TLSSNI:      "www.example.com",
		UDPMode:     UDPAuto,
		Shaping:     shaping,
		DialContext: customDial,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	for i := 0; i < 3; i++ {
		conn, err := client.DialTCP(context.Background(), echoTCP)
		if err != nil {
			t.Fatalf("DialTCP[%d]: %v", i, err)
		}
		msg := []byte(fmt.Sprintf("fixed-tcp-%d", i))
		_, _ = conn.Write(msg)
		_ = conn.CloseWrite()
		got, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("TCP[%d] mismatch: got=%q err=%v", i, got, err)
		}
	}

	pc, err := client.DialUDP(context.Background())
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer pc.Close()
	buf := make([]byte, 2048)
	for i := 0; i < 2; i++ {
		if i > 0 {
			pc.mu.Lock()
			pc.nextHop = time.Now().Add(-1 * time.Second)
			pc.mu.Unlock()
		}
		msg := []byte(fmt.Sprintf("fixed-udp-%d", i))
		if _, err := pc.WriteTo(msg, udpDst); err != nil {
			t.Fatalf("UDP[%d] WriteTo: %v", i, err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _, err := pc.ReadFrom(buf)
		if err != nil || !bytes.Equal(buf[:n], msg) {
			t.Fatalf("UDP[%d] mismatch: got=%q err=%v", i, buf[:n], err)
		}
	}

	wantTCP := fmt.Sprintf("127.0.0.1:%d", tcpPort)
	wantUDP := fmt.Sprintf("127.0.0.1:%d", udpPort)
	mu.Lock()
	defer mu.Unlock()
	for _, a := range dialedTCP {
		if a != wantTCP {
			t.Fatalf("expected fixed TCP %s, got %s", wantTCP, a)
		}
	}
	if len(dialedUDP) != 1 || dialedUDP[0] != wantUDP {
		t.Fatalf("expected single fixed UDP dial to %s (no hopping), got %v", wantUDP, dialedUDP)
	}
}

type scriptedDeadlineConn struct {
	net.Conn
	mu             sync.Mutex
	readChunks     []readStep
	writeChunkSize int
	failNextWrite  bool
}

type readStep struct {
	n   int
	err error
}

func (c *scriptedDeadlineConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.readChunks) > 0 {
		step := c.readChunks[0]
		c.readChunks = c.readChunks[1:]
		c.mu.Unlock()
		if step.n > 0 {
			if step.n < len(p) {
				p = p[:step.n]
			}
			n, err := c.Conn.Read(p)
			if err != nil {
				return n, err
			}
			return n, step.err
		}
		return 0, step.err
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

func (c *scriptedDeadlineConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.failNextWrite {
		c.failNextWrite = false
		limit := c.writeChunkSize
		c.mu.Unlock()
		if limit > 0 && limit < len(p) {
			n, _ := c.Conn.Write(p[:limit])
			return n, os.ErrDeadlineExceeded
		}
		return 0, os.ErrDeadlineExceeded
	}
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func TestConnResumableReadWriteDeadlinesAndIdempotentCloseWrite(t *testing.T) {
	shaping := DefaultShapingConfig()
	shaping.JitterMaxMS = 0
	shaping.ChaffProb = 0
	for _, mode := range []CamouflageMode{ModeTLS, ModeNone} {
		t.Run(string(mode), func(t *testing.T) {
			var k1, k2, k3, k4 [32]byte
			for i := 0; i < 32; i++ {
				k1[i] = byte(i + 1)
				k2[i] = byte(i + 33)
				k3[i] = byte(i + 65)
				k4[i] = byte(i + 97)
			}
			cRaw, sRaw := net.Pipe()
			defer cRaw.Close()
			defer sRaw.Close()

			cScript := &scriptedDeadlineConn{
				Conn:           cRaw,
				writeChunkSize: 7,
				failNextWrite:  true,
				readChunks: []readStep{
					{n: 2, err: os.ErrDeadlineExceeded}, // split inside header
					{n: 3, err: os.ErrDeadlineExceeded}, // split again inside header/body
					{n: 5, err: os.ErrDeadlineExceeded}, // split inside body
				},
			}
			clientConn, err := newMirageConn(cScript, sessionKeys{c2sData: k1, c2sLen: k2, s2cData: k3, s2cLen: k4}, cipherAES256GCM, mode, shaping)
			if err != nil {
				t.Fatalf("newMirageConn client: %v", err)
			}
			serverConn, err := newMirageConn(sRaw, sessionKeys{c2sData: k3, c2sLen: k4, s2cData: k1, s2cLen: k2}, cipherAES256GCM, mode, shaping)
			if err != nil {
				t.Fatalf("newMirageConn server: %v", err)
			}

			sent := []byte("resumable-deadline-payload-0123456789-abcdefghijklmnopqrstuvwxyz")
			serverDone := make(chan error, 1)
			go func() {
				buf := make([]byte, 256)
				var got []byte
				for {
					n, rerr := serverConn.Read(buf)
					if n > 0 {
						got = append(got, buf[:n]...)
					}
					if errors.Is(rerr, io.EOF) {
						break
					}
					if rerr != nil {
						serverDone <- rerr
						return
					}
				}
				if !bytes.Equal(got, sent) {
					serverDone <- fmt.Errorf("server got %q want %q", got, sent)
					return
				}
				// Send reply back to client (whose reader hits 3 synthetic deadlines mid-frame).
				if _, werr := serverConn.Write([]byte("reply-after-deadlines")); werr != nil {
					serverDone <- werr
					return
				}
				serverDone <- serverConn.CloseWrite()
			}()

			// First write hits a partial write + ErrDeadlineExceeded; retry remaining slice without duplicating plaintext.
			off := 0
			for off < len(sent) {
				n, werr := clientConn.Write(sent[off:])
				off += n
				if werr != nil && !errors.Is(werr, os.ErrDeadlineExceeded) {
					t.Fatalf("unexpected Write error: %v", werr)
				}
			}
			// Idempotent CloseWrite must flush pending bytes and only emit one FrameType::Close.
			if err := clientConn.CloseWrite(); err != nil {
				t.Fatalf("CloseWrite #1: %v", err)
			}
			if err := clientConn.CloseWrite(); err != nil {
				t.Fatalf("CloseWrite #2: %v", err)
			}

			var reply []byte
			rbuf := make([]byte, 128)
			for {
				n, rerr := clientConn.Read(rbuf)
				if n > 0 {
					reply = append(reply, rbuf[:n]...)
				}
				if errors.Is(rerr, io.EOF) {
					break
				}
				if errors.Is(rerr, os.ErrDeadlineExceeded) {
					continue
				}
				if rerr != nil {
					t.Fatalf("client Read error: %v", rerr)
				}
			}
			if string(reply) != "reply-after-deadlines" {
				t.Fatalf("reply mismatch: got %q", reply)
			}
			if err := <-serverDone; err != nil {
				t.Fatalf("server error: %v", err)
			}
		})
	}
}
