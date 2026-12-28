package tailnet

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
)

func startTestControl(t *testing.T) (*testcontrol.Server, string) {
	t.Helper()
	derpMap := integration.RunDERPAndSTUN(t, func(string, ...any) {}, "127.0.0.1")
	ctrl := &testcontrol.Server{
		DERPMap:          derpMap,
		AllNodesSameUser: true,
		AllOnline:        true,
		MagicDNSDomain:   "test.ts.net",
		DNSConfig: &tailcfg.DNSConfig{
			Proxied: true,
			Domains: []string{"test.ts.net"},
		},
		Logf: func(string, ...any) {},
	}
	ctrl.HTTPTestServer = httptest.NewServer(ctrl)
	t.Cleanup(ctrl.HTTPTestServer.Close)
	return ctrl, ctrl.HTTPTestServer.URL
}

func buildDNSQueryA(id uint16, name string) []byte {
	var buf []byte
	buf = binary.BigEndian.AppendUint16(buf, id)
	buf = binary.BigEndian.AppendUint16(buf, 0x0100) // RD=1
	buf = binary.BigEndian.AppendUint16(buf, 1)      // QDCOUNT
	buf = binary.BigEndian.AppendUint16(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, 0)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0) // root
	buf = binary.BigEndian.AppendUint16(buf, 1) // QTYPE=A
	buf = binary.BigEndian.AppendUint16(buf, 1) // QCLASS=IN
	return buf
}

func waitForPeer(t *testing.T, n *Node, hostname string, timeout time.Duration) PeerStatus {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st := n.Status()
		for _, p := range st.Peers {
			if strings.EqualFold(p.Hostname, hostname) && len(p.TailscaleIPs) > 0 {
				return p
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for peer %q; status=%+v", hostname, n.Status())
	return PeerStatus{}
}

func TestConfigValidationAndRedaction(t *testing.T) {
	cfg := Config{
		Hostname:   "node-a",
		AuthKey:    "tskey-auth-super-secret",
		ControlURL: "https://headscale.example.com",
		StateDir:   t.TempDir(),
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if strings.Contains(cfg.String(), "super-secret") {
		t.Fatalf("AuthKey leaked in Config.String(): %s", cfg.String())
	}
	bad := cfg
	bad.ControlURL = "ftp://invalid.example"
	if err := bad.Validate(); err == nil {
		t.Fatal("expected invalid control_url error")
	}
	bad = cfg
	bad.AdvertiseRoutes = []string{"not-a-cidr"}
	if err := bad.Validate(); err == nil {
		t.Fatal("expected invalid advertise_routes error")
	}
	bad = cfg
	bad.InboundForwards = []InboundForward{{Network: "sctp", Listen: ":22", Target: "127.0.0.1:22"}}
	if err := bad.Validate(); err == nil {
		t.Fatal("expected invalid inbound forward network error")
	}
	if !IsTailnetIP(netip.MustParseAddr("100.64.0.1")) || !IsTailnetIP(netip.MustParseAddr("fd7a:115c:a1e0::1")) {
		t.Fatal("expected tailnet IPs to match")
	}
	if IsTailnetIP(netip.MustParseAddr("192.168.1.1")) || IsTailnetIP(netip.MustParseAddr("169.254.169.254")) {
		t.Fatal("non-tailnet private IPs must not match")
	}
}

func TestTwoNodeTailnetMeshMagicDNSRoutesAndInbound(t *testing.T) {
	ctrl, controlURL := startTestControl(t)

	// Local TCP and UDP echo servers exposed by node B via two-way InboundForward.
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

	nodeB, err := New(Config{
		Hostname:          "node-b",
		ControlURL:        controlURL,
		StateDir:          t.TempDir(),
		MagicDNS:          true,
		AdvertiseRoutes:   []string{"192.0.2.0/24"},
		AdvertiseExitNode: true,
		InboundForwards: []InboundForward{
			{Network: "tcp", Listen: ":28080", Target: tcpEcho.Addr().String()},
			{Network: "udp", Listen: ":28081", Target: udpEcho.LocalAddr().String()},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close()
	if err := nodeB.Start(ctx); err != nil {
		t.Fatal(err)
	}

	nodeA, err := New(Config{
		Hostname:     "node-a",
		ControlURL:   controlURL,
		StateDir:     t.TempDir(),
		MagicDNS:     true,
		AcceptRoutes: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close()
	if err := nodeA.Start(ctx); err != nil {
		t.Fatal(err)
	}

	stA, err := nodeA.WaitReady(ctx)
	if err != nil {
		t.Fatalf("nodeA WaitReady: %v", err)
	}
	stB, err := nodeB.WaitReady(ctx)
	if err != nil {
		t.Fatalf("nodeB WaitReady: %v", err)
	}
	if len(stA.SelfIPs) == 0 || len(stB.SelfIPs) == 0 {
		t.Fatalf("expected TailscaleIPs, got A=%v B=%v", stA.SelfIPs, stB.SelfIPs)
	}

	// Verify nodeB prefs advertise subnet + exit node.
	prefsB, err := nodeB.LocalClient().GetPrefs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !prefsB.AdvertisesExitNode() {
		t.Fatalf("expected nodeB to advertise exit node, routes=%v", prefsB.AdvertiseRoutes)
	}

	peerB := waitForPeer(t, nodeA, "node-b", 20*time.Second)
	peerBIP := peerB.TailscaleIPs[0]
	if !IsTailnetIP(netip.MustParseAddr(peerBIP)) {
		t.Fatalf("peer B IP %s is not a Tailnet IP", peerBIP)
	}

	// Outbound TCP over Tailnet to nodeB's forwarded port (by IP).
	c, err := nodeA.DialContext(ctx, "tcp", net.JoinHostPort(peerBIP, "28080"))
	if err != nil {
		t.Fatalf("DialContext TCP by IP failed: %v", err)
	}
	msg := []byte("hello-tailnet-tcp")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if !bytes.Equal(got, msg) {
		t.Fatalf("TCP echo got %q want %q", got, msg)
	}

	// Unlisted port must be refused (deny-all default).
	if badConn, err := nodeA.DialContext(ctx, "tcp", net.JoinHostPort(peerBIP, "29999")); err == nil {
		_ = badConn.Close()
		t.Fatal("expected unlisted inbound port 29999 to be refused")
	}

	// Outbound UDP over Tailnet to nodeB's forwarded UDP port.
	uc, err := nodeA.DialContext(ctx, "udp", net.JoinHostPort(peerBIP, "28081"))
	if err != nil {
		t.Fatalf("DialContext UDP failed: %v", err)
	}
	_ = uc.SetDeadline(time.Now().Add(5 * time.Second))
	umsg := []byte("hello-tailnet-udp")
	if _, err := uc.Write(umsg); err != nil {
		t.Fatal(err)
	}
	ubuf := make([]byte, 256)
	un, err := uc.Read(ubuf)
	_ = uc.Close()
	if err != nil {
		t.Fatalf("UDP read failed: %v", err)
	}
	if !bytes.Equal(ubuf[:un], umsg) {
		t.Fatalf("UDP echo got %q want %q", ubuf[:un], umsg)
	}

	// MagicDNS wire query for node-b.test.ts.net.
	q := buildDNSQueryA(0x1234, "node-b.test.ts.net.")
	resp, err := nodeA.QueryDNS(ctx, q)
	if err != nil {
		t.Fatalf("QueryDNS failed: %v", err)
	}
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[0:2]) != 0x1234 || binary.BigEndian.Uint16(resp[6:8]) < 1 {
		t.Fatalf("expected >=1 DNS answer for node-b.test.ts.net, got len=%d resp=%x", len(resp), resp)
	}
	ip4 := netip.MustParseAddr(peerBIP).As4()
	if !bytes.Contains(resp, ip4[:]) {
		t.Fatalf("DNS answer did not contain peerB IPv4 %s", peerBIP)
	}

	// Dial by MagicDNS hostname.
	c2, err := nodeA.DialContext(ctx, "tcp", "node-b.test.ts.net:28080")
	if err != nil {
		t.Fatalf("DialContext TCP by MagicDNS failed: %v", err)
	}
	_ = c2.Close()

	// Approve node-b's advertised subnet and exit-node routes in testcontrol.
	var foundNodeB bool
	for _, n := range ctrl.AllNodes() {
		if n.StableID == tailcfg.StableNodeID(peerB.ID) {
			ctrl.SetSubnetRoutes(n.Key, []netip.Prefix{
				netip.MustParsePrefix("192.0.2.0/24"),
				netip.MustParsePrefix("0.0.0.0/0"),
				netip.MustParsePrefix("::/0"),
			})
			foundNodeB = true
			break
		}
	}
	if !foundNodeB {
		t.Fatalf("node-b (stableID=%s) not found in testcontrol.AllNodes()", peerB.ID)
	}
	deadline := time.Now().Add(10 * time.Second)
	var readyExit, readySubnet bool
	for time.Now().Before(deadline) {
		st := nodeA.Status()
		readyExit = false
		readySubnet = false
		for _, p := range st.Peers {
			if p.ID == peerB.ID && p.ExitNodeOption {
				readyExit = true
			}
		}
		for _, s := range st.AcceptedSubnets {
			if s == "192.0.2.0/24" {
				readySubnet = true
			}
		}
		if readyExit && readySubnet {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !readyExit || !readySubnet {
		t.Fatalf("timed out waiting for approved routes: exitOption=%v subnetAccepted=%v status=%+v", readyExit, readySubnet, nodeA.Status())
	}

	if err := nodeA.SetExitNode(ctx, peerBIP, true); err != nil {
		t.Fatalf("SetExitNode failed: %v", err)
	}
	prefsA, err := nodeA.LocalClient().GetPrefs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if prefsA.ExitNodeID == "" && !prefsA.ExitNodeIP.IsValid() {
		t.Fatal("expected ExitNodeID or ExitNodeIP set after SetExitNode")
	}
}
