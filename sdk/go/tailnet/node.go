package tailnet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

const inboundIdleTimeout = 5 * time.Minute

// Node wraps a userspace tsnet.Server with live status tracking, MagicDNS,
// subnet/exit-node prefs, and deny-by-default two-way inbound forwarding.
type Node struct {
	cfg    Config
	server *tsnet.Server
	lc     *local.Client

	ctx    context.Context
	cancel context.CancelFunc

	mu          sync.RWMutex
	started     bool
	closed      bool
	status      Status
	statusCh           chan struct{}
	exitApplied        bool
	udpForwardsStarted bool
	listeners          []io.Closer
	wg                 sync.WaitGroup
}

// New validates cfg, prepares state_dir (0700), and constructs a Node (not yet started).
func New(cfg Config) (*Node, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("tailnet: create state_dir %q: %w", cfg.StateDir, err)
	}
	_ = os.Chmod(cfg.StateDir, 0o700)

	ctx, cancel := context.WithCancel(context.Background())
	srv := &tsnet.Server{
		Dir:           cfg.StateDir,
		Hostname:      cfg.Hostname,
		AuthKey:       cfg.AuthKey,
		ControlURL:    cfg.ControlURL,
		Ephemeral:     cfg.Ephemeral,
		AdvertiseTags: cfg.AdvertiseTags,
		Logf:          cfg.Logf,
		UserLogf:      cfg.UserLogf,
	}
	if srv.Logf == nil {
		srv.Logf = func(string, ...any) {}
	}
	if cfg.SystemDial != nil {
		srv.SystemDial = cfg.SystemDial
	} else if cfg.OutboundInterface != "" || cfg.ProtectFD != nil {
		d := makeProtectedDialer(cfg.OutboundInterface, cfg.ProtectFD)
		srv.SystemDial = d.DialContext
	}

	return &Node{
		cfg:      cfg,
		server:   srv,
		ctx:      ctx,
		cancel:   cancel,
		statusCh: make(chan struct{}),
		status:   Status{BackendState: "NoState"},
	}, nil
}

// Start brings up the embedded tsnet node, applies route/exit/DNS preferences,
// begins watching IPN bus updates, and starts configured inbound forwards.
func (n *Node) Start(ctx context.Context) error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return errors.New("tailnet: node closed")
	}
	if n.started {
		n.mu.Unlock()
		return nil
	}
	n.started = true
	n.mu.Unlock()

	if err := n.server.Start(); err != nil {
		return fmt.Errorf("tailnet: tsnet start failed: %w", err)
	}
	lc, err := n.server.LocalClient()
	if err != nil {
		_ = n.server.Close()
		return fmt.Errorf("tailnet: local client failed: %w", err)
	}
	n.mu.Lock()
	n.lc = lc
	n.mu.Unlock()

	if err := n.applyInitialPrefs(ctx); err != nil {
		_ = n.Close()
		return err
	}

	n.wg.Add(1)
	go n.watchLoop()

	if err := n.startTCPInboundForwards(); err != nil {
		_ = n.Close()
		return err
	}
	return nil
}

// WaitReady blocks until BackendState reaches Running or NeedsLogin (with AuthURL),
// or until ctx expires.
func (n *Node) WaitReady(ctx context.Context) (Status, error) {
	for {
		n.mu.RLock()
		st := n.status
		ch := n.statusCh
		closed := n.closed
		n.mu.RUnlock()

		if st.BackendState == "Running" {
			return st, nil
		}
		if st.BackendState == "NeedsLogin" && st.AuthURL != "" && n.cfg.AuthKey == "" {
			return st, nil
		}
		if closed {
			return st, errors.New("tailnet: node closed")
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return st, ctx.Err()
		}
	}
}

func (n *Node) applyInitialPrefs(ctx context.Context) error {
	adv, err := buildAdvertiseRoutes(n.cfg.AdvertiseRoutes, n.cfg.AdvertiseExitNode)
	if err != nil {
		return err
	}
	mp := &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{
			ControlURL:             n.cfg.ControlURL,
			Hostname:               n.cfg.Hostname,
			RouteAll:               n.cfg.AcceptRoutes,
			AdvertiseRoutes:        adv,
			ExitNodeAllowLANAccess: n.cfg.ExitNodeAllowLANAccess,
			CorpDNS:                n.cfg.MagicDNS,
			WantRunning:            true,
			AdvertiseTags:          n.cfg.AdvertiseTags,
		},
		ControlURLSet:             n.cfg.ControlURL != "",
		HostnameSet:               n.cfg.Hostname != "",
		RouteAllSet:               true,
		AdvertiseRoutesSet:        true,
		ExitNodeAllowLANAccessSet: true,
		CorpDNSSet:                true,
		WantRunningSet:            true,
		AdvertiseTagsSet:          len(n.cfg.AdvertiseTags) > 0,
	}
	_, err = n.lc.EditPrefs(ctx, mp)
	if err != nil {
		return fmt.Errorf("tailnet: apply initial prefs: %w", err)
	}
	return nil
}

func buildAdvertiseRoutes(raw []string, advertiseExit bool) ([]netip.Prefix, error) {
	seen := make(map[netip.Prefix]struct{}, len(raw)+2)
	out := make([]netip.Prefix, 0, len(raw)+2)
	add := func(p netip.Prefix) {
		p = p.Masked()
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	for _, s := range raw {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("tailnet: invalid CIDR %q: %w", s, err)
		}
		add(p)
	}
	if advertiseExit {
		add(netip.MustParsePrefix("0.0.0.0/0"))
		add(netip.MustParsePrefix("::/0"))
	}
	return out, nil
}

func (n *Node) watchLoop() {
	defer n.wg.Done()
	for n.ctx.Err() == nil {
		watcher, err := n.lc.WatchIPNBus(n.ctx, ipn.NotifyInitialState)
		if err != nil {
			if n.ctx.Err() != nil {
				return
			}
			time.Sleep(500 * time.Millisecond)
			continue
		}
		n.consumeWatcher(watcher)
		_ = watcher.Close()
		if n.ctx.Err() != nil {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (n *Node) consumeWatcher(watcher *local.IPNBusWatcher) {
	for {
		evt, err := watcher.Next()
		if err != nil {
			return
		}
		if evt.BrowseToURL != nil && *evt.BrowseToURL != "" {
			n.mu.Lock()
			n.status.AuthURL = *evt.BrowseToURL
			n.broadcastStatusLocked()
			n.mu.Unlock()
		}
		ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
		st, err := n.lc.Status(ctx)
		cancel()
		if err == nil && st != nil {
			if st.BackendState == "Running" {
				n.mu.RLock()
				needUDP := !n.udpForwardsStarted
				needExit := n.cfg.ExitNode != "" && !n.exitApplied
				exitTarget := n.cfg.ExitNode
				allowLAN := n.cfg.ExitNodeAllowLANAccess
				n.mu.RUnlock()
				if needUDP {
					n.startUDPInboundForwards()
				}
				if needExit {
					ectx, ecancel := context.WithTimeout(n.ctx, 5*time.Second)
					if err := n.SetExitNode(ectx, exitTarget, allowLAN); err == nil {
						n.mu.Lock()
						n.exitApplied = true
						n.mu.Unlock()
					}
					ecancel()
				}
			}
			n.updateFromIPNStatus(st)
		}
	}
}

func (n *Node) updateFromIPNStatus(st *ipnstate.Status) {
	converted := Status{
		BackendState:   st.BackendState,
		AuthURL:        st.AuthURL,
		MagicDNSSuffix: strings.TrimSuffix(st.MagicDNSSuffix, "."),
	}
	if converted.AuthURL == "" {
		n.mu.RLock()
		if st.BackendState == "NeedsLogin" {
			converted.AuthURL = n.status.AuthURL
		}
		n.mu.RUnlock()
	}
	for _, ip := range st.TailscaleIPs {
		converted.SelfIPs = append(converted.SelfIPs, ip.String())
	}
	if st.ExitNodeStatus != nil {
		converted.ExitNodeID = string(st.ExitNodeStatus.ID)
	}
	subnetSeen := make(map[string]struct{})
	for _, p := range st.Peer {
		ps := PeerStatus{
			ID:             string(p.ID),
			Hostname:       p.HostName,
			DNSName:        strings.TrimSuffix(p.DNSName, "."),
			Online:         p.Online,
			ExitNodeOption: p.ExitNodeOption,
			ExitNode:       p.ExitNode,
			Relay:          p.Relay,
			CurAddr:        p.CurAddr,
		}
		for _, ip := range p.TailscaleIPs {
			ps.TailscaleIPs = append(ps.TailscaleIPs, ip.String())
		}
		if p.PrimaryRoutes != nil {
			for i := 0; i < p.PrimaryRoutes.Len(); i++ {
				pfx := p.PrimaryRoutes.At(i).Masked()
				if pfx.Bits() == 0 {
					continue
				}
				if pfx.Addr().Is4() && pfx.Bits() == 32 && IsTailnetIP(pfx.Addr()) {
					continue
				}
				if pfx.Addr().Is6() && pfx.Bits() == 128 && IsTailnetIP(pfx.Addr()) {
					continue
				}
				s := pfx.String()
				ps.Subnets = append(ps.Subnets, s)
				if n.cfg.AcceptRoutes {
					if _, dup := subnetSeen[s]; !dup {
						subnetSeen[s] = struct{}{}
						converted.AcceptedSubnets = append(converted.AcceptedSubnets, s)
					}
				}
			}
		}
		converted.Peers = append(converted.Peers, ps)
	}

	n.mu.Lock()
	n.status = converted
	n.broadcastStatusLocked()
	n.mu.Unlock()
}

func (n *Node) broadcastStatusLocked() {
	close(n.statusCh)
	n.statusCh = make(chan struct{})
}

// Status returns a snapshot of the node's live Tailnet status.
func (n *Node) Status() Status {
	n.mu.RLock()
	defer n.mu.RUnlock()
	cp := n.status
	if len(n.status.SelfIPs) > 0 {
		cp.SelfIPs = append([]string(nil), n.status.SelfIPs...)
	}
	if len(n.status.AcceptedSubnets) > 0 {
		cp.AcceptedSubnets = append([]string(nil), n.status.AcceptedSubnets...)
	}
	if len(n.status.Peers) > 0 {
		cp.Peers = append([]PeerStatus(nil), n.status.Peers...)
	}
	return cp
}

// DialContext opens a TCP or UDP connection through the embedded tsnet node.
func (n *Node) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return n.server.Dial(ctx, network, addr)
}

// ListenPacket binds an unconnected UDP PacketConn on the tailnet interface.
func (n *Node) ListenPacket(network, addr string) (net.PacketConn, error) {
	return n.server.ListenPacket(network, addr)
}

// Listen binds a TCP listener on the tailnet interface for two-way mesh traffic.
func (n *Node) Listen(network, addr string) (net.Listener, error) {
	return n.server.Listen(network, addr)
}

// LocalClient returns the embedded Tailscale local API client (nil before Start).
func (n *Node) LocalClient() *local.Client {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.lc
}

// SetExitNode updates the selected exit node (by IP, hostname, DNSName, or StableNodeID; "" clears).
func (n *Node) SetExitNode(ctx context.Context, exitNode string, allowLAN bool) error {
	lc := n.LocalClient()
	if lc == nil {
		return errors.New("tailnet: node not started")
	}
	exitNode = strings.TrimSpace(exitNode)
	mp := &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{
			ExitNodeAllowLANAccess: allowLAN,
		},
		ExitNodeIDSet:             true,
		ExitNodeIPSet:             true,
		ExitNodeAllowLANAccessSet: true,
	}
	if exitNode != "" {
		st, err := lc.Status(ctx)
		if err != nil {
			return fmt.Errorf("tailnet: status for exit node: %w", err)
		}
		if err := mp.Prefs.SetExitNodeIP(exitNode, st); err != nil {
			// Fall back to matching peer hostname/DNSName/StableNodeID.
			var matched tailcfg.StableNodeID
			want := strings.ToLower(strings.TrimSuffix(exitNode, "."))
			for _, p := range st.Peer {
				dns := strings.ToLower(strings.TrimSuffix(p.DNSName, "."))
				if string(p.ID) == exitNode || strings.ToLower(p.HostName) == want || dns == want || strings.HasPrefix(dns, want+".") {
					matched = p.ID
					break
				}
			}
			if matched == "" {
				return fmt.Errorf("tailnet: exit node %q not found: %w", exitNode, err)
			}
			mp.Prefs.ExitNodeID = matched
		}
	}
	if _, err := lc.EditPrefs(ctx, mp); err != nil {
		return fmt.Errorf("tailnet: set exit node: %w", err)
	}
	n.mu.Lock()
	n.cfg.ExitNode = exitNode
	n.cfg.ExitNodeAllowLANAccess = allowLAN
	n.exitApplied = true
	n.mu.Unlock()
	return nil
}

// SetRoutes updates accept_routes, advertise_routes, and advertise_exit_node at runtime.
func (n *Node) SetRoutes(ctx context.Context, acceptRoutes bool, advertise []string, advertiseExit bool) error {
	lc := n.LocalClient()
	if lc == nil {
		return errors.New("tailnet: node not started")
	}
	adv, err := buildAdvertiseRoutes(advertise, advertiseExit)
	if err != nil {
		return err
	}
	mp := &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{
			RouteAll:        acceptRoutes,
			AdvertiseRoutes: adv,
		},
		RouteAllSet:        true,
		AdvertiseRoutesSet: true,
	}
	if _, err := lc.EditPrefs(ctx, mp); err != nil {
		return fmt.Errorf("tailnet: set routes: %w", err)
	}
	n.mu.Lock()
	n.cfg.AcceptRoutes = acceptRoutes
	n.cfg.AdvertiseRoutes = append([]string(nil), advertise...)
	n.cfg.AdvertiseExitNode = advertiseExit
	n.mu.Unlock()
	return nil
}

// QueryDNS resolves a raw RFC 1035 DNS wire query through Tailscale's embedded MagicDNS
// resolver (LocalClient.QueryDNS, with LookupIP fallback for A/AAAA records).
func (n *Node) QueryDNS(ctx context.Context, wireQuery []byte) ([]byte, error) {
	qname, qtype, qend, err := parseDNSQuestion(wireQuery)
	if err != nil {
		return nil, err
	}
	lc := n.LocalClient()
	if lc != nil {
		if resp, _, qerr := lc.QueryDNS(ctx, qname, dnsTypeName(qtype)); qerr == nil && len(resp) >= 12 {
			out := append([]byte(nil), resp...)
			out[0], out[1] = wireQuery[0], wireQuery[1]
			return out, nil
		}
	}
	// Fallback for A/AAAA via tsnet.Server.LookupIP (handles MagicDNS, short peer names, ExtraRecords).
	var netFam string
	switch qtype {
	case 1:
		netFam = "ip4"
	case 28:
		netFam = "ip6"
	default:
		return nil, fmt.Errorf("tailnet: MagicDNS query failed for %s (%s)", qname, dnsTypeName(qtype))
	}
	ips, lerr := n.server.LookupIP(ctx, netFam, strings.TrimSuffix(qname, "."))
	if lerr != nil {
		return nil, fmt.Errorf("tailnet: MagicDNS lookup failed for %s: %w", qname, lerr)
	}
	return buildDNSIPResponse(wireQuery[:qend], qtype, ips), nil
}

func parseDNSQuestion(wire []byte) (qname string, qtype uint16, qend int, err error) {
	if len(wire) < 17 {
		return "", 0, 0, errors.New("tailnet: DNS query too short")
	}
	if binary.BigEndian.Uint16(wire[4:6]) == 0 {
		return "", 0, 0, errors.New("tailnet: DNS query has no questions")
	}
	pos := 12
	var labels []string
	for {
		if pos >= len(wire) {
			return "", 0, 0, errors.New("tailnet: truncated DNS QNAME")
		}
		l := int(wire[pos])
		pos++
		if l == 0 {
			break
		}
		if l > 63 || pos+l > len(wire) {
			return "", 0, 0, errors.New("tailnet: invalid DNS label")
		}
		labels = append(labels, string(wire[pos:pos+l]))
		pos += l
	}
	if pos+4 > len(wire) {
		return "", 0, 0, errors.New("tailnet: truncated DNS question footer")
	}
	qtype = binary.BigEndian.Uint16(wire[pos : pos+2])
	return strings.Join(labels, ".") + ".", qtype, pos + 4, nil
}

func dnsTypeName(qtype uint16) string {
	switch qtype {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 65:
		return "HTTPS"
	default:
		return "ANY"
	}
}

func buildDNSIPResponse(question []byte, qtype uint16, ips []netip.Addr) []byte {
	resp := make([]byte, len(question))
	copy(resp, question)
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, RCODE=0
	resp[4], resp[5] = 0x00, 0x01
	var anCount uint16
	resp[8], resp[9] = 0, 0
	resp[10], resp[11] = 0, 0
	for _, ip := range ips {
		ip = ip.Unmap()
		if qtype == 1 && ip.Is4() {
			a4 := ip.As4()
			resp = append(resp, 0xc0, 0x0c) // pointer to question QNAME
			resp = binary.BigEndian.AppendUint16(resp, 1)
			resp = binary.BigEndian.AppendUint16(resp, 1)
			resp = binary.BigEndian.AppendUint32(resp, 60)
			resp = binary.BigEndian.AppendUint16(resp, 4)
			resp = append(resp, a4[:]...)
			anCount++
		} else if qtype == 28 && ip.Is6() {
			a16 := ip.As16()
			resp = append(resp, 0xc0, 0x0c)
			resp = binary.BigEndian.AppendUint16(resp, 28)
			resp = binary.BigEndian.AppendUint16(resp, 1)
			resp = binary.BigEndian.AppendUint32(resp, 60)
			resp = binary.BigEndian.AppendUint16(resp, 16)
			resp = append(resp, a16[:]...)
			anCount++
		}
	}
	binary.BigEndian.PutUint16(resp[6:8], anCount)
	return resp
}

func (n *Node) startTCPInboundForwards() error {
	for _, fw := range n.cfg.EffectiveForwards() {
		if fw.Network != "tcp" {
			continue
		}
		ln, err := n.server.Listen("tcp", fw.Listen)
		if err != nil {
			return fmt.Errorf("tailnet: inbound tcp listen %s: %w", fw.Listen, err)
		}
		n.mu.Lock()
		n.listeners = append(n.listeners, ln)
		n.mu.Unlock()
		n.wg.Add(1)
		go n.serveInboundTCP(ln, fw.Target)
	}
	return nil
}

// tsnet.ListenPacket requires an explicit Tailscale IP rather than wildcard ":port".
func (n *Node) startUDPInboundForwards() {
	ip4, ip6 := n.server.TailscaleIPs()
	if !ip4.IsValid() && !ip6.IsValid() {
		return
	}
	n.mu.Lock()
	if n.udpForwardsStarted || n.closed {
		n.mu.Unlock()
		return
	}
	n.udpForwardsStarted = true
	n.mu.Unlock()

	for _, fw := range n.cfg.EffectiveForwards() {
		if fw.Network != "udp" {
			continue
		}
		host, port, err := net.SplitHostPort(fw.Listen)
		if err != nil {
			continue
		}
		bindAddr := fw.Listen
		if host == "" || host == "0.0.0.0" || host == "::" {
			if ip4.IsValid() {
				bindAddr = net.JoinHostPort(ip4.String(), port)
			} else {
				bindAddr = net.JoinHostPort(ip6.String(), port)
			}
		}
		pc, err := n.server.ListenPacket("udp", bindAddr)
		if err != nil {
			continue
		}
		n.mu.Lock()
		n.listeners = append(n.listeners, pc)
		n.mu.Unlock()
		n.wg.Add(1)
		go n.serveInboundUDP(pc, fw.Target)
	}
}

func (n *Node) serveInboundTCP(ln net.Listener, target string) {
	defer n.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			if n.ctx.Err() != nil {
				return
			}
			return
		}
		n.wg.Add(1)
		go func(src net.Conn) {
			defer n.wg.Done()
			defer src.Close()
			d := net.Dialer{Timeout: 10 * time.Second}
			dst, err := d.DialContext(n.ctx, "tcp", target)
			if err != nil {
				return
			}
			defer dst.Close()
			done := make(chan struct{}, 2)
			copyOne := func(w io.Writer, r io.Reader) {
				_, _ = io.Copy(w, r)
				if cw, ok := w.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				done <- struct{}{}
			}
			go copyOne(dst, src)
			go copyOne(src, dst)
			<-done
			<-done
		}(c)
	}
}

func (n *Node) serveInboundUDP(pc net.PacketConn, target string) {
	defer n.wg.Done()
	type udpEntry struct {
		conn *net.UDPConn
		last time.Time
	}
	dstAddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return
	}
	var mu sync.Mutex
	flows := make(map[string]*udpEntry)
	defer func() {
		mu.Lock()
		for _, e := range flows {
			_ = e.conn.Close()
		}
		mu.Unlock()
	}()

	buf := make([]byte, 4096)
	for {
		nr, peer, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		key := peer.String()
		mu.Lock()
		now := time.Now()
		for k, e := range flows {
			if now.Sub(e.last) > inboundIdleTimeout {
				_ = e.conn.Close()
				delete(flows, k)
			}
		}
		entry, ok := flows[key]
		if !ok {
			uc, derr := net.DialUDP("udp", nil, dstAddr)
			if derr != nil {
				mu.Unlock()
				continue
			}
			entry = &udpEntry{conn: uc, last: now}
			flows[key] = entry
			n.wg.Add(1)
			go func(peerAddr net.Addr, c *net.UDPConn, flowKey string) {
				defer n.wg.Done()
				rb := make([]byte, 4096)
				for {
					_ = c.SetReadDeadline(time.Now().Add(inboundIdleTimeout))
					m, rerr := c.Read(rb)
					if rerr != nil {
						mu.Lock()
						delete(flows, flowKey)
						mu.Unlock()
						_ = c.Close()
						return
					}
					_, _ = pc.WriteTo(rb[:m], peerAddr)
				}
			}(peer, uc, key)
		} else {
			entry.last = now
		}
		uc := entry.conn
		mu.Unlock()
		_, _ = uc.Write(buf[:nr])
	}
}

// Close shuts down all inbound listeners, background goroutines, and the embedded tsnet server.
func (n *Node) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	n.closed = true
	listeners := n.listeners
	n.listeners = nil
	n.broadcastStatusLocked()
	n.mu.Unlock()

	n.cancel()
	for _, l := range listeners {
		_ = l.Close()
	}
	err := n.server.Close()
	n.wg.Wait()
	return err
}
