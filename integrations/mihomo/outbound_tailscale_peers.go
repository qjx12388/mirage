//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/tailscale/ipn/ipnstate"
	"github.com/metacubex/tailscale/tailcfg"
)

var (
	tsCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")
	tsULAPrefix   = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// TailscalePeerInfo describes one Tailscale/Headscale machine visible in the netmap.
type TailscalePeerInfo struct {
	ID             string   `json:"id"`
	Hostname       string   `json:"hostname"`
	DNSName        string   `json:"dns_name"`
	TailscaleIPs   []string `json:"tailscale_ips"`
	Online         bool     `json:"online"`
	ExitNodeOption bool     `json:"exit_node_option"`
	ExitNode       bool     `json:"exit_node"`
	Relay          string   `json:"relay,omitempty"`
	CurAddr        string   `json:"cur_addr,omitempty"`
	OS             string   `json:"os,omitempty"`
	Subnets        []string `json:"subnets,omitempty"`
}

// TailscaleNodeSnapshot captures the live state and peer table of one Tailscale outbound.
type TailscaleNodeSnapshot struct {
	ProxyName      string              `json:"proxy_name"`
	BackendState   string              `json:"backend_state"`
	AuthURL        string              `json:"auth_url,omitempty"`
	SelfHostname   string              `json:"self_hostname,omitempty"`
	SelfDNSName    string              `json:"self_dns_name,omitempty"`
	SelfIPs        []string            `json:"self_ips,omitempty"`
	MagicDNSSuffix string              `json:"magic_dns_suffix,omitempty"`
	UpdatedAt      time.Time           `json:"updated_at"`
	Peers          []TailscalePeerInfo `json:"peers"`
}

var (
	tsRegistryMu sync.RWMutex
	tsRegistry   = make(map[string]*Tailscale)
)

func registerTailscale(name string, t *Tailscale) {
	if name == "" || t == nil {
		return
	}
	tsRegistryMu.Lock()
	tsRegistry[name] = t
	tsRegistryMu.Unlock()
}

func unregisterTailscale(name string, t *Tailscale) {
	if name == "" || t == nil {
		return
	}
	tsRegistryMu.Lock()
	if tsRegistry[name] == t {
		delete(tsRegistry, name)
	}
	tsRegistryMu.Unlock()
}

// GetTailscale returns the active Tailscale outbound registered under name (or the first one if name is empty).
func GetTailscale(name string) *Tailscale {
	tsRegistryMu.RLock()
	defer tsRegistryMu.RUnlock()
	if name != "" {
		return tsRegistry[name]
	}
	keys := make([]string, 0, len(tsRegistry))
	for k := range tsRegistry {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return nil
	}
	return tsRegistry[keys[0]]
}

// ListTailscaleSnapshots returns snapshots for all registered Tailscale outbounds sorted by name.
func ListTailscaleSnapshots(ctx context.Context, startIfNeeded bool) []TailscaleNodeSnapshot {
	tsRegistryMu.RLock()
	names := make([]string, 0, len(tsRegistry))
	for k := range tsRegistry {
		names = append(names, k)
	}
	sort.Strings(names)
	nodes := make([]*Tailscale, 0, len(names))
	for _, k := range names {
		nodes = append(nodes, tsRegistry[k])
	}
	tsRegistryMu.RUnlock()

	out := make([]TailscaleNodeSnapshot, 0, len(nodes))
	for _, t := range nodes {
		out = append(out, t.Snapshot(ctx, startIfNeeded))
	}
	return out
}

// EnsureStarted starts the embedded tsnet node lazily if it has not been started yet.
func (t *Tailscale) EnsureStarted(ctx context.Context) error {
	return t.ensureStarted(ctx)
}

// Snapshot queries the live tsnet peer status without starting tsnet unless startIfNeeded is true.
func (t *Tailscale) Snapshot(ctx context.Context, startIfNeeded bool) TailscaleNodeSnapshot {
	if !t.serverStarted.Load() && !startIfNeeded {
		return TailscaleNodeSnapshot{
			ProxyName:    t.Name(),
			BackendState: "Idle",
			UpdatedAt:    time.Now(),
		}
	}
	if startIfNeeded {
		if err := t.ensureStarted(ctx); err != nil {
			return TailscaleNodeSnapshot{
				ProxyName:    t.Name(),
				BackendState: "Error",
				UpdatedAt:    time.Now(),
			}
		}
	}
	lc, err := t.server.LocalClient()
	if err != nil {
		return TailscaleNodeSnapshot{
			ProxyName:    t.Name(),
			BackendState: "NoState",
			UpdatedAt:    time.Now(),
		}
	}
	st, err := lc.Status(ctx)
	if err != nil || st == nil {
		return TailscaleNodeSnapshot{
			ProxyName:    t.Name(),
			BackendState: "Starting",
			UpdatedAt:    time.Now(),
		}
	}
	return t.snapshotFromStatus(st)
}

func (t *Tailscale) snapshotFromStatus(st *ipnstate.Status) TailscaleNodeSnapshot {
	snap := TailscaleNodeSnapshot{
		ProxyName:      t.Name(),
		BackendState:   st.BackendState,
		AuthURL:        st.AuthURL,
		MagicDNSSuffix: strings.TrimSuffix(st.MagicDNSSuffix, "."),
		UpdatedAt:      time.Now(),
		Peers:          make([]TailscalePeerInfo, 0, len(st.Peer)),
	}
	if st.Self != nil {
		snap.SelfHostname = st.Self.HostName
		snap.SelfDNSName = strings.TrimSuffix(st.Self.DNSName, ".")
	}
	for _, ip := range st.TailscaleIPs {
		snap.SelfIPs = append(snap.SelfIPs, ip.String())
	}
	for _, p := range st.Peer {
		if p == nil {
			continue
		}
		info := TailscalePeerInfo{
			ID:             string(p.ID),
			Hostname:       p.HostName,
			DNSName:        strings.TrimSuffix(p.DNSName, "."),
			Online:         p.Online,
			ExitNodeOption: p.ExitNodeOption,
			ExitNode:       p.ExitNode,
			Relay:          p.Relay,
			CurAddr:        p.CurAddr,
			OS:             p.OS,
		}
		for _, ip := range p.TailscaleIPs {
			info.TailscaleIPs = append(info.TailscaleIPs, ip.String())
		}
		if p.PrimaryRoutes != nil {
			for i := 0; i < p.PrimaryRoutes.Len(); i++ {
				pfx := p.PrimaryRoutes.At(i).Masked()
				if pfx.Bits() == 0 {
					continue
				}
				if pfx.Addr().Is4() && pfx.Bits() == 32 && tsCGNATPrefix.Contains(pfx.Addr().Unmap()) {
					continue
				}
				if pfx.Addr().Is6() && pfx.Bits() == 128 && tsULAPrefix.Contains(pfx.Addr().Unmap()) {
					continue
				}
				info.Subnets = append(info.Subnets, pfx.String())
			}
		}
		snap.Peers = append(snap.Peers, info)
	}
	sort.Slice(snap.Peers, func(i, j int) bool {
		if snap.Peers[i].Online != snap.Peers[j].Online {
			return snap.Peers[i].Online
		}
		li := strings.ToLower(peerLabel(snap.Peers[i]))
		lj := strings.ToLower(peerLabel(snap.Peers[j]))
		if li != lj {
			return li < lj
		}
		return snap.Peers[i].ID < snap.Peers[j].ID
	})
	return snap
}

// ShortPeerName prefers the unique Tailscale MagicDNS short name (first label
// of dnsName) over the OS hostname, falling back to hostname then fallback.
func ShortPeerName(dnsName, hostname, fallback string) string {
	dnsName = strings.TrimSuffix(strings.TrimSpace(dnsName), ".")
	if dnsName != "" {
		if i := strings.IndexByte(dnsName, '.'); i > 0 {
			return dnsName[:i]
		}
		return dnsName
	}
	if hostname != "" {
		return hostname
	}
	return fallback
}

func peerLabel(p TailscalePeerInfo) string {
	fallback := p.ID
	if len(p.TailscaleIPs) > 0 {
		fallback = p.TailscaleIPs[0]
	}
	return ShortPeerName(p.DNSName, p.Hostname, fallback)
}

// PingPeer sends a Tailscale disco (or TSMP fallback) ping to ip and returns its RTT.
func (t *Tailscale) PingPeer(ctx context.Context, ip netip.Addr) (time.Duration, error) {
	if err := t.ensureStarted(ctx); err != nil {
		return 0, err
	}
	lc, err := t.server.LocalClient()
	if err != nil {
		return 0, err
	}
	pr, err := lc.Ping(ctx, ip, tailcfg.PingDisco)
	if err != nil {
		pr, err = lc.Ping(ctx, ip, tailcfg.PingTSMP)
		if err != nil {
			return 0, err
		}
	}
	if pr.Err != "" {
		return 0, fmt.Errorf("%s", pr.Err)
	}
	rtt := time.Duration(pr.LatencySeconds * float64(time.Second))
	if rtt < time.Millisecond {
		rtt = time.Millisecond
	}
	return rtt, nil
}

// SubscribePeerUpdates registers a callback notified whenever Tailscale peer state updates.
func (t *Tailscale) SubscribePeerUpdates(fn func(TailscaleNodeSnapshot)) func() {
	t.peerMu.Lock()
	if t.peerSubs == nil {
		t.peerSubs = make(map[uint64]func(TailscaleNodeSnapshot))
	}
	t.nextSubID++
	id := t.nextSubID
	t.peerSubs[id] = fn
	t.peerMu.Unlock()

	return func() {
		t.peerMu.Lock()
		delete(t.peerSubs, id)
		t.peerMu.Unlock()
	}
}

func (t *Tailscale) notifyPeerUpdates(snap TailscaleNodeSnapshot) {
	t.peerMu.Lock()
	if len(t.peerSubs) == 0 {
		t.peerMu.Unlock()
		return
	}
	cbs := make([]func(TailscaleNodeSnapshot), 0, len(t.peerSubs))
	for _, fn := range t.peerSubs {
		cbs = append(cbs, fn)
	}
	t.peerMu.Unlock()
	for _, fn := range cbs {
		fn(snap)
	}
}

func (t *Tailscale) handlePeerStateLog(st *ipnstate.Status) {
	if st == nil || st.BackendState != "Running" {
		return
	}
	snap := t.snapshotFromStatus(st)

	t.peerMu.Lock()
	defer t.peerMu.Unlock()
	if t.peerOnline == nil {
		t.peerOnline = make(map[string]bool, len(snap.Peers))
	}
	if !t.peersLoggedOnce {
		t.peersLoggedOnce = true
		onlineCount := 0
		parts := make([]string, 0, len(snap.Peers))
		for _, p := range snap.Peers {
			t.peerOnline[p.ID] = p.Online
			state := "offline"
			if p.Online {
				state = "online"
				onlineCount++
			}
			ipStr := ""
			if len(p.TailscaleIPs) > 0 {
				ipStr = p.TailscaleIPs[0]
			}
			if ipStr != "" {
				parts = append(parts, fmt.Sprintf("%s (%s): %s", peerLabel(p), ipStr, state))
			} else {
				parts = append(parts, fmt.Sprintf("%s: %s", peerLabel(p), state))
			}
		}
		selfIP := ""
		if len(snap.SelfIPs) > 0 {
			selfIP = snap.SelfIPs[0]
		}
		if len(parts) == 0 {
			log.Infoln("[Tailscale](%s) connected (%s): 0 peers", t.Name(), selfIP)
		} else {
			log.Infoln("[Tailscale](%s) connected (%s): %d/%d peers online — %s", t.Name(), selfIP, onlineCount, len(snap.Peers), strings.Join(parts, ", "))
		}
		return
	}

	seen := make(map[string]struct{}, len(snap.Peers))
	for _, p := range snap.Peers {
		seen[p.ID] = struct{}{}
		prev, existed := t.peerOnline[p.ID]
		if !existed || prev != p.Online {
			t.peerOnline[p.ID] = p.Online
			state := "offline"
			if p.Online {
				state = "online"
			}
			ipStr := ""
			if len(p.TailscaleIPs) > 0 {
				ipStr = p.TailscaleIPs[0]
			}
			if ipStr != "" {
				log.Infoln("[Tailscale](%s) peer %s (%s) is now %s", t.Name(), peerLabel(p), ipStr, state)
			} else {
				log.Infoln("[Tailscale](%s) peer %s is now %s", t.Name(), peerLabel(p), state)
			}
		}
	}
	for id := range t.peerOnline {
		if _, ok := seen[id]; !ok {
			delete(t.peerOnline, id)
		}
	}
}
