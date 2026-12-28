//go:build with_gvisor && !no_tailscale

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/queue"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

const (
	defaultTailscalePollInterval = 30 * time.Second
	peerHistoryLimit             = 10
)

// TailscaleProvider exposes every Tailscale/Headscale machine as an individual
// proxy card inside Clash Verge Rev's Proxies tab (online/offline + RTT ping).
type TailscaleProvider struct {
	baseProvider
	proxyName string
	interval  time.Duration
	updatedAt time.Time

	startOnce sync.Once
	ctx       context.Context
	cancel    context.CancelFunc

	subMu sync.Mutex
	unsub func()
}

// NewTailscaleProvider constructs a lazy in-process proxy-provider backed by a
// named `type: tailscale` outbound (or the first registered one if proxyName is empty).
// It does not start tsnet during parsing so `mihomo -t` remains fast and offline.
func NewTailscaleProvider(name, proxyName string, interval time.Duration, hc *HealthCheck) (P.ProxyProvider, error) {
	if interval <= 0 {
		interval = defaultTailscalePollInterval
	}
	ctx, cancel := context.WithCancel(context.Background())
	label := proxyName
	if label == "" {
		label = "tailscale"
	}
	p := &TailscaleProvider{
		baseProvider: baseProvider{
			name:        name,
			healthCheck: hc,
		},
		proxyName: proxyName,
		interval:  interval,
		ctx:       ctx,
		cancel:    cancel,
	}
	initial := []C.Proxy{
		newTailscalePeerProxy(name, label+" (connecting...)", nil, outbound.TailscalePeerInfo{
			Hostname: label,
			Online:   false,
		}),
	}
	p.mutex.Lock()
	p.proxies = initial
	p.version = 1
	if p.healthCheck != nil {
		p.healthCheck.setProxies(initial)
	}
	p.mutex.Unlock()
	return p, nil
}

func (p *TailscaleProvider) VehicleType() P.VehicleType {
	// Return HTTP so Clash Verge Rev displays the provider card and Refresh button.
	return P.HTTP
}

func (p *TailscaleProvider) MarshalJSON() ([]byte, error) {
	p.mutex.RLock()
	updatedAt := p.updatedAt
	proxies := append([]C.Proxy(nil), p.proxies...)
	p.mutex.RUnlock()

	return json.Marshal(providerForApi{
		Name:           p.Name(),
		Type:           p.Type().String(),
		VehicleType:    p.VehicleType().String(),
		Proxies:        proxies,
		TestUrl:        p.healthCheck.url,
		ExpectedStatus: p.healthCheck.expectedStatus.String(),
		UpdatedAt:      updatedAt,
	})
}

func (p *TailscaleProvider) Initial() error {
	p.startOnce.Do(func() {
		go p.runLoop()
	})
	return nil
}

func (p *TailscaleProvider) setUnsub(fn func()) {
	p.subMu.Lock()
	old := p.unsub
	p.unsub = fn
	closed := p.ctx.Err() != nil
	if closed {
		p.unsub = nil
	}
	p.subMu.Unlock()
	if old != nil {
		old()
	}
	if closed && fn != nil {
		fn()
	}
}

func (p *TailscaleProvider) runLoop() {
	var subscribed bool
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()

	for {
		if !subscribed {
			if ts := outbound.GetTailscale(p.proxyName); ts != nil {
				p.setUnsub(ts.SubscribePeerUpdates(func(snap outbound.TailscaleNodeSnapshot) {
					p.applySnapshot(ts, snap)
				}))
				subscribed = true
				ctx, cancel := context.WithTimeout(p.ctx, 30*time.Second)
				_ = ts.EnsureStarted(ctx)
				cancel()
				_ = p.Update()
			}
		}
		select {
		case <-p.ctx.Done():
			p.setUnsub(nil)
			return
		case <-ticker.C:
			if subscribed {
				_ = p.Update()
			}
		}
	}
}

func (p *TailscaleProvider) Update() error {
	ts := outbound.GetTailscale(p.proxyName)
	if ts == nil {
		return fmt.Errorf("tailscale proxy %q not found", p.proxyName)
	}
	ctx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	defer cancel()
	snap := ts.Snapshot(ctx, true)
	p.applySnapshot(ts, snap)
	return nil
}

func (p *TailscaleProvider) applySnapshot(ts *outbound.Tailscale, snap outbound.TailscaleNodeSnapshot) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	prevByID := make(map[string]*tailscalePeerProxy, len(p.proxies))
	for _, existing := range p.proxies {
		if tp, ok := existing.(*tailscalePeerProxy); ok && tp.peer.ID != "" {
			prevByID[tp.peer.ID] = tp
		}
	}

	items := make([]C.Proxy, 0, len(snap.Peers)+1)
	appendPeers := func() {
		for _, peer := range snap.Peers {
			icon := "🔴"
			if peer.Online {
				icon = "🟢"
			}
			host := outbound.ShortPeerName(peer.DNSName, peer.Hostname, peer.ID)
			ipStr := ""
			if len(peer.TailscaleIPs) > 0 {
				ipStr = " (" + peer.TailscaleIPs[0] + ")"
			}
			exitTag := ""
			if peer.ExitNode {
				exitTag = " [exit:active]"
			} else if peer.ExitNodeOption {
				exitTag = " [exit]"
			}
			label := fmt.Sprintf("%s %s%s%s", icon, host, ipStr, exitTag)
			card := newTailscalePeerProxy(p.name, label, ts, peer)
			if prev := prevByID[peer.ID]; prev != nil {
				card.inheritHistoryFrom(prev, peer.Online)
			}
			items = append(items, card)
		}
	}
	switch {
	case snap.BackendState == "NeedsLogin":
		label := fmt.Sprintf("🔑 Login Required (%s)", snap.ProxyName)
		items = append(items, newTailscalePeerProxy(p.name, label, ts, outbound.TailscalePeerInfo{
			Hostname: snap.ProxyName,
			Online:   false,
		}))
	case snap.BackendState == "Running":
		selfName := outbound.ShortPeerName(snap.SelfDNSName, snap.SelfHostname, snap.ProxyName)
		selfIP := ""
		if len(snap.SelfIPs) > 0 {
			selfIP = " (" + snap.SelfIPs[0] + ")"
		}
		label := fmt.Sprintf("🟢 %s%s [self]", selfName, selfIP)
		selfCard := newTailscalePeerProxy(p.name, label, ts, outbound.TailscalePeerInfo{
			ID:           "__self__",
			Hostname:     selfName,
			DNSName:      snap.SelfDNSName,
			TailscaleIPs: snap.SelfIPs,
			Online:       true,
		})
		selfCard.isSelf = true
		if prev := prevByID["__self__"]; prev != nil {
			selfCard.inheritHistoryFrom(prev, true)
		}
		items = append(items, selfCard)
		appendPeers()
	case len(snap.Peers) == 0:
		icon := "⏳"
		suffix := "connecting..."
		if snap.BackendState != "" && snap.BackendState != "Idle" && snap.BackendState != "Starting" {
			icon = "🔴"
			suffix = snap.BackendState
		}
		label := fmt.Sprintf("%s %s (%s)", icon, snap.ProxyName, suffix)
		items = append(items, newTailscalePeerProxy(p.name, label, ts, outbound.TailscalePeerInfo{
			Hostname: snap.ProxyName,
			Online:   false,
		}))
	default:
		appendPeers()
	}

	p.proxies = items
	p.version++
	p.updatedAt = time.Now()
	if p.healthCheck != nil {
		p.healthCheck.setProxies(items)
	}
}

func (p *TailscaleProvider) Close() error {
	p.cancel()
	p.setUnsub(nil)
	return p.baseProvider.Close()
}

type peerURLState struct {
	alive   bool
	history *queue.Queue[C.DelayHistory]
}

type tailscalePeerProxy struct {
	providerName string
	displayName  string
	parent       *outbound.Tailscale
	peer         outbound.TailscalePeerInfo
	isSelf       bool
	alive        atomic.Bool
	history      *queue.Queue[C.DelayHistory]

	extraMu sync.RWMutex
	extra   map[string]*peerURLState
}

func newTailscalePeerProxy(providerName, displayName string, parent *outbound.Tailscale, peer outbound.TailscalePeerInfo) *tailscalePeerProxy {
	h := queue.New[C.DelayHistory](peerHistoryLimit)
	return &tailscalePeerProxy{
		providerName: providerName,
		displayName:  displayName,
		parent:       parent,
		peer:         peer,
		alive:        atomic.NewBool(peer.Online),
		history:      h,
		extra:        make(map[string]*peerURLState),
	}
}

func (t *tailscalePeerProxy) inheritHistoryFrom(prev *tailscalePeerProxy, online bool) {
	for _, rec := range prev.history.Copy() {
		t.history.Put(rec)
		if t.history.Len() > peerHistoryLimit {
			t.history.Pop()
		}
	}
	prev.extraMu.RLock()
	copied := make(map[string]*peerURLState, len(prev.extra))
	for k, st := range prev.extra {
		q := queue.New[C.DelayHistory](peerHistoryLimit)
		for _, rec := range st.history.Copy() {
			q.Put(rec)
			if q.Len() > peerHistoryLimit {
				q.Pop()
			}
		}
		alive := st.alive
		if !online {
			alive = false
		}
		copied[k] = &peerURLState{
			alive:   alive,
			history: q,
		}
	}
	prev.extraMu.RUnlock()

	t.extraMu.Lock()
	t.extra = copied
	t.extraMu.Unlock()
	t.alive.Store(online)
}

func (t *tailscalePeerProxy) recordHistory(testURL string, rec C.DelayHistory, alive bool) {
	t.alive.Store(alive)
	t.history.Put(rec)
	if t.history.Len() > peerHistoryLimit {
		t.history.Pop()
	}
	if testURL == "" {
		return
	}
	t.extraMu.Lock()
	st := t.extra[testURL]
	if st == nil {
		st = &peerURLState{
			history: queue.New[C.DelayHistory](peerHistoryLimit),
		}
		t.extra[testURL] = st
	}
	st.alive = alive
	st.history.Put(rec)
	if st.history.Len() > peerHistoryLimit {
		st.history.Pop()
	}
	t.extraMu.Unlock()
}

func (t *tailscalePeerProxy) Adapter() C.ProxyAdapter { return t }
func (t *tailscalePeerProxy) Name() string          { return t.displayName }
func (t *tailscalePeerProxy) Type() C.AdapterType   { return C.Tailscale }
func (t *tailscalePeerProxy) SupportUDP() bool      { return true }
func (t *tailscalePeerProxy) SupportUOT() bool      { return false }
func (t *tailscalePeerProxy) Close() error          { return nil }

func (t *tailscalePeerProxy) Addr() string {
	if len(t.peer.TailscaleIPs) > 0 {
		return t.peer.TailscaleIPs[0]
	}
	return t.peer.DNSName
}

func (t *tailscalePeerProxy) ProxyInfo() C.ProxyInfo {
	return C.ProxyInfo{
		ProviderName: t.providerName,
	}
}

func (t *tailscalePeerProxy) IsL3Protocol(metadata *C.Metadata) bool {
	if t.parent != nil {
		return t.parent.IsL3Protocol(metadata)
	}
	return true
}

func (t *tailscalePeerProxy) Unwrap(*C.Metadata, bool) C.Proxy {
	return nil
}

func (t *tailscalePeerProxy) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if t.parent == nil {
		return nil, errors.New("tailscale proxy unavailable")
	}
	return t.parent.DialContext(ctx, metadata)
}

func (t *tailscalePeerProxy) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if t.parent == nil {
		return nil, errors.New("tailscale proxy unavailable")
	}
	return t.parent.ListenPacketContext(ctx, metadata)
}

func (t *tailscalePeerProxy) AliveForTestUrl(testURL string) bool {
	if testURL != "" {
		t.extraMu.RLock()
		st := t.extra[testURL]
		if st != nil {
			alive := st.alive
			t.extraMu.RUnlock()
			return alive
		}
		t.extraMu.RUnlock()
	}
	return t.alive.Load()
}

func (t *tailscalePeerProxy) DelayHistory() []C.DelayHistory {
	items := t.history.Copy()
	out := make([]C.DelayHistory, 0, len(items))
	for _, h := range items {
		out = append(out, h)
	}
	return out
}

func (t *tailscalePeerProxy) ExtraDelayHistories() map[string]C.ProxyState {
	t.extraMu.RLock()
	defer t.extraMu.RUnlock()
	out := make(map[string]C.ProxyState, len(t.extra))
	for k, st := range t.extra {
		items := st.history.Copy()
		hist := make([]C.DelayHistory, 0, len(items))
		for _, h := range items {
			hist = append(hist, h)
		}
		out[k] = C.ProxyState{
			Alive:   st.alive,
			History: hist,
		}
	}
	return out
}

func (t *tailscalePeerProxy) LastDelayForTestUrl(testURL string) uint16 {
	if testURL != "" {
		t.extraMu.RLock()
		st := t.extra[testURL]
		if st != nil {
			alive := st.alive
			last := st.history.Last()
			t.extraMu.RUnlock()
			if !alive || last.Delay == 0 {
				return 0xffff
			}
			return last.Delay
		}
		t.extraMu.RUnlock()
	}
	if !t.alive.Load() {
		return 0xffff
	}
	last := t.history.Last()
	if last.Delay == 0 {
		return 0xffff
	}
	return last.Delay
}

func (t *tailscalePeerProxy) URLTest(ctx context.Context, testURL string, _ utils.IntRanges[uint16]) (uint16, error) {
	rec := C.DelayHistory{Time: time.Now()}
	if t.isSelf {
		if t.parent == nil {
			t.recordHistory(testURL, rec, false)
			return 0, errors.New("tailscale proxy unavailable")
		}
		start := time.Now()
		snap := t.parent.Snapshot(ctx, false)
		if snap.BackendState != "Running" {
			t.recordHistory(testURL, rec, false)
			return 0, fmt.Errorf("tailscale node %s state is %s", t.peer.Hostname, snap.BackendState)
		}
		ms := uint16(time.Since(start).Milliseconds())
		if ms == 0 {
			ms = 1
		}
		rec.Delay = ms
		t.recordHistory(testURL, rec, true)
		return ms, nil
	}
	if !t.peer.Online || t.parent == nil || len(t.peer.TailscaleIPs) == 0 {
		t.recordHistory(testURL, rec, false)
		return 0, fmt.Errorf("tailscale peer %s is offline", outbound.ShortPeerName(t.peer.DNSName, t.peer.Hostname, t.peer.ID))
	}
	ip, err := netip.ParseAddr(t.peer.TailscaleIPs[0])
	if err != nil {
		t.recordHistory(testURL, rec, false)
		return 0, err
	}
	rtt, err := t.parent.PingPeer(ctx, ip)
	if err != nil {
		t.recordHistory(testURL, rec, false)
		return 0, err
	}
	ms := uint16(rtt.Milliseconds())
	if ms == 0 {
		ms = 1
	}
	if ms == 0xffff {
		ms = 0xfffe
	}
	rec.Delay = ms
	t.recordHistory(testURL, rec, true)
	return ms, nil
}

func (t *tailscalePeerProxy) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{
		"name":          t.Name(),
		"type":          t.Type().String(),
		"alive":         t.alive.Load(),
		"history":       t.DelayHistory(),
		"extra":         t.ExtraDelayHistories(),
		"udp":           t.SupportUDP(),
		"uot":           t.SupportUOT(),
		"xudp":          false,
		"tfo":           false,
		"mptcp":         false,
		"smux":          false,
		"interface":     "",
		"routing-mark":  0,
		"provider-name": t.providerName,
		"dialer-proxy":  "",
	})
}
