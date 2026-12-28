package tailnet

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIPCServerAuthAndDataPlane(t *testing.T) {
	_, controlURL := startTestControl(t)

	tcpEcho, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpEcho.Close()
	go func() {
		for {
			c, err := tcpEcho.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpEcho, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			nr, peer, err := udpEcho.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteTo(buf[:nr], peer)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	peer, err := New(Config{
		Hostname:   "ipc-peer",
		ControlURL: controlURL,
		StateDir:   t.TempDir(),
		MagicDNS:   true,
		InboundForwards: []InboundForward{
			{Network: "tcp", Listen: ":29080", Target: tcpEcho.Addr().String()},
			{Network: "udp", Listen: ":29081", Target: udpEcho.LocalAddr().String()},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := peer.Start(ctx); err != nil {
		t.Fatal(err)
	}
	stPeer, err := peer.WaitReady(ctx)
	if err != nil {
		t.Fatal(err)
	}
	peerIP := stPeer.SelfIPs[0]

	const token = "deadbeef0123456789abcdef"
	ipcSrv, err := NewIPCServer(token, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ipcSrv.Close()

	// Keep Unix socket path under macOS sun_path (104-byte) limit.
	sockDir, err := os.MkdirTemp("/tmp", "mts-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "t.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = ipcSrv.Serve(ln) }()

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}

	// Reject unauthorized request.
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://ipc/v1/status", nil)
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// Start IPC node.
	cfgJSON, _ := json.Marshal(Config{
		Hostname:   "ipc-client",
		ControlURL: controlURL,
		StateDir:   t.TempDir(),
		MagicDNS:   true,
	})
	req, _ = http.NewRequestWithContext(ctx, http.MethodPost, "http://ipc/v1/start?wait_ms=20000", bytes.NewReader(cfgJSON))
	req.Header.Set("X-Mirage-Token", token)
	resp, err = httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var st Status
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || st.BackendState != "Running" {
		t.Fatalf("start status=%d state=%q", resp.StatusCode, st.BackendState)
	}

	waitForPeer(t, ipcSrv.activeNode(), "ipc-peer", 20*time.Second)

	// Hijacked /v1/dial TCP round-trip.
	raw, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, _ = raw.Write([]byte("POST /v1/dial?net=tcp&addr=" + net.JoinHostPort(peerIP, "29080") + " HTTP/1.1\r\nHost: ipc\r\nX-Mirage-Token: " + token + "\r\n\r\n"))
	br := bufio.NewReader(raw)
	statusLine, err := br.ReadString('\n')
	if err != nil || !bytes.Contains([]byte(statusLine), []byte("200 OK")) {
		t.Fatalf("dial HTTP response=%q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	msg := []byte("ipc-tcp-ok")
	if _, err := raw.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("IPC TCP echo got %q want %q", got, msg)
	}

	// /v1/udp round-trip.
	udpReq, _ := json.Marshal(map[string]any{
		"target":      net.JoinHostPort(peerIP, "29081"),
		"payload_b64": base64.StdEncoding.EncodeToString([]byte("ipc-udp-ok")),
		"timeout_ms":  5000,
	})
	req, _ = http.NewRequestWithContext(ctx, http.MethodPost, "http://ipc/v1/udp", bytes.NewReader(udpReq))
	req.Header.Set("X-Mirage-Token", token)
	resp, err = httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var udpResp struct {
		PayloadB64 string `json:"payload_b64"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&udpResp)
	resp.Body.Close()
	decoded, _ := base64.StdEncoding.DecodeString(udpResp.PayloadB64)
	if resp.StatusCode != http.StatusOK || string(decoded) != "ipc-udp-ok" {
		t.Fatalf("IPC UDP status=%d payload=%q", resp.StatusCode, decoded)
	}

	// /v1/dns MagicDNS query.
	q := buildDNSQueryA(0x4321, "ipc-peer.test.ts.net.")
	req, _ = http.NewRequestWithContext(ctx, http.MethodPost, "http://ipc/v1/dns", bytes.NewReader(q))
	req.Header.Set("X-Mirage-Token", token)
	resp, err = httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	dnsResp, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(dnsResp) < 12 || binary.BigEndian.Uint16(dnsResp[6:8]) < 1 {
		t.Fatalf("IPC DNS status=%d len=%d", resp.StatusCode, len(dnsResp))
	}
}
