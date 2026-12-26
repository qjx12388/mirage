package mirage

import (
	"sync"
	"time"
)

type autoTransportState uint8

const (
	autoStateTCP autoTransportState = iota
	autoStateRUDP
)

type autoTransportConfig struct {
	stutterWindow    time.Duration
	stutterThreshold int
	slowDialThresh   time.Duration
	bulkWindowDur    time.Duration
	bulkMinBytes     int
	bulkWinMinBytes  int
	bulkWinMinReads  int
	bulkMaxWindow    time.Duration
	minBulkBPS       float64
	minRUDPHold      time.Duration
	cooldownIdle     time.Duration
	cooldownAckRate  float64
	udpBackoff       time.Duration
	rudpStallBackoff time.Duration
}

func defaultAutoTransportConfig() autoTransportConfig {
	return autoTransportConfig{
		stutterWindow:    30 * time.Second,
		stutterThreshold: 2,
		slowDialThresh:   1200 * time.Millisecond,
		bulkWindowDur:    2 * time.Second,
		bulkMinBytes:     64 * 1024,
		bulkWinMinBytes:  32 * 1024,
		bulkWinMinReads:  3,
		bulkMaxWindow:    8 * time.Second,
		minBulkBPS:       2_500_000.0,
		minRUDPHold:      10 * time.Minute,
		cooldownIdle:     2 * time.Minute,
		cooldownAckRate:  0.97,
		udpBackoff:       60 * time.Second,
		rudpStallBackoff: 2 * time.Minute,
	}
}

type autoTransport struct {
	cfg              autoTransportConfig
	mu               sync.Mutex
	state            autoTransportState
	stutters         []time.Time
	promotedAt       time.Time
	lastRUDPActivity time.Time
	udpBackoffUntil  time.Time
}

func newAutoTransport(cfg autoTransportConfig) *autoTransport {
	return &autoTransport{cfg: cfg}
}

func (a *autoTransport) isRUDP() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state == autoStateRUDP
}

func (a *autoTransport) useRUDP(now time.Time, sess *rudpSession) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state != autoStateRUDP {
		return false
	}
	if now.Sub(a.promotedAt) >= a.cfg.minRUDPHold {
		idleCool := now.Sub(a.lastRUDPActivity) >= a.cfg.cooldownIdle
		lossCool := sess != nil && sess.hasAckSamples() && sess.recentAckRate() >= a.cfg.cooldownAckRate
		if idleCool || lossCool {
			a.state = autoStateTCP
			a.stutters = a.stutters[:0]
			return false
		}
	}
	a.lastRUDPActivity = now
	return true
}

func (a *autoTransport) recordDial(dur time.Duration, err, ctxErr error, now time.Time) bool {
	if (err != nil && ctxErr == nil) || dur >= a.cfg.slowDialThresh {
		return a.recordStutter(now)
	}
	return false
}

func (a *autoTransport) recordStutter(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state == autoStateRUDP || now.Before(a.udpBackoffUntil) {
		return false
	}
	cutoff := now.Add(-a.cfg.stutterWindow)
	kept := a.stutters[:0]
	for _, ts := range a.stutters {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	a.stutters = append(kept, now)
	if len(a.stutters) >= a.cfg.stutterThreshold {
		a.state = autoStateRUDP
		a.promotedAt = now
		a.lastRUDPActivity = now
		a.stutters = a.stutters[:0]
		return true
	}
	return false
}

func (a *autoTransport) recordRUDPFailure(now time.Time, backoff time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.state = autoStateTCP
	a.udpBackoffUntil = now.Add(backoff)
	a.stutters = a.stutters[:0]
}

type tcpStutterTracker struct {
	auto      *autoTransport
	onPromote func()

	mu         sync.Mutex
	totalBytes int
	winStart   time.Time
	winBytes   int
	winReads   int
}

func newTCPStutterTracker(auto *autoTransport, onPromote func()) *tcpStutterTracker {
	return &tcpStutterTracker{auto: auto, onPromote: onPromote}
}

func (t *tcpStutterTracker) onRead(n int, now time.Time) {
	if t == nil || n <= 0 {
		return
	}
	cfg := t.auto.cfg
	t.mu.Lock()
	t.totalBytes += n
	if t.totalBytes < cfg.bulkMinBytes {
		t.mu.Unlock()
		return
	}
	if t.winStart.IsZero() {
		t.winStart = now
		t.winBytes = 0
		t.winReads = 0
		t.mu.Unlock()
		return
	}
	t.winBytes += n
	t.winReads++
	dt := now.Sub(t.winStart)
	if dt < cfg.bulkWindowDur {
		t.mu.Unlock()
		return
	}
	slow := t.winBytes >= cfg.bulkWinMinBytes &&
		t.winReads >= cfg.bulkWinMinReads &&
		dt <= cfg.bulkMaxWindow &&
		float64(t.winBytes*8)/dt.Seconds() < cfg.minBulkBPS
	t.winStart = now
	t.winBytes = 0
	t.winReads = 0
	t.mu.Unlock()
	if slow && t.auto.recordStutter(now) && t.onPromote != nil {
		t.onPromote()
	}
}
