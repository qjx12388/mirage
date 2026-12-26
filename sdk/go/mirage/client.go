package mirage

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const hedgedDialDelay = 1200 * time.Millisecond

var udpRecvBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

type idleSession struct {
	conn      *Conn
	createdAt time.Time
}

type Client struct {
	cfg        *Config
	portRanges []PortRange
	dialer     net.Dialer
	udpCache   *udpEpochCache
	mux        *muxPool
	rudp       *rudpClient
	auto       *autoTransport

	poolMu        sync.Mutex
	poolIdle      []idleSession
	poolRefilling bool
	poolBackoff   time.Duration
	poolNext      time.Time
	poolCtx       context.Context
	poolCancel    context.CancelFunc
}

func NewClient(cfg *Config) (*Client, error) {
	if cfg == nil {
		return nil, errors.New("mirage: nil config")
	}
	cp := *cfg
	if cp.Camouflage == "" {
		cp.Camouflage = ModeTLS
	}
	if cp.TLSSNI == "" {
		cp.TLSSNI = "www.example.com"
	}
	if cp.UDPMode == "" {
		cp.UDPMode = UDPAuto
	}
	if cp.Transport == "" {
		cp.Transport = TransportAuto
	}
	if cp.FEC == "" {
		cp.FEC = "auto"
	}
	if cp.MaxClockSkewSecs == 0 {
		cp.MaxClockSkewSecs = 60
	}
	if cp.Shaping == (ShapingConfig{}) {
		sc, err := ShapingConfigForProfile(cp.ShapingProfile)
		if err != nil {
			return nil, err
		}
		cp.Shaping = sc
	}
	if cp.UDPPort == 0 {
		cp.UDPPort = cp.TCPPort
	}
	if cp.Pool.MinIdle > 0 && cp.Pool.IdleTTL == 0 {
		cp.Pool.IdleTTL = 35 * time.Second
	}
	if cp.Mux.MaxConns > 0 {
		if cp.Mux.MaxStreams == 0 {
			cp.Mux.MaxStreams = 32
		}
		if cp.Mux.MaxLifetime == 0 {
			cp.Mux.MaxLifetime = 600 * time.Second
		}
		if cp.Mux.IdleTimeout == 0 {
			cp.Mux.IdleTimeout = 180 * time.Second
		}
	}
	if err := cp.Validate(); err != nil {
		return nil, err
	}
	var portRanges []PortRange
	if cp.MultiPortEnabled() {
		var err error
		portRanges, err = ParsePortRanges(cp.Ports)
		if err != nil {
			return nil, err
		}
		if cp.HopInterval == 0 {
			cp.HopInterval = 30 * time.Second
		}
	}
	poolCtx, poolCancel := context.WithCancel(context.Background())
	client := &Client{
		cfg:        &cp,
		portRanges: portRanges,
		dialer:     net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
		udpCache:   newUDPEpochCache(cp.PSK),
		poolCtx:    poolCtx,
		poolCancel: poolCancel,
	}
	if cp.Mux.MaxConns > 0 {
		client.mux = newMuxPool(client, cp.Mux)
	}
	if cp.Transport == TransportRUDP || cp.Transport == TransportAuto {
		client.rudp = newRUDPClient(client)
	}
	if cp.Transport == TransportAuto {
		client.auto = newAutoTransport(defaultAutoTransportConfig())
	}
	return client, nil
}

func tuneTCPConn(conn net.Conn) {
	cur := conn
	for i := 0; i < 8 && cur != nil; i++ {
		if tc, ok := cur.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(30 * time.Second)
			return
		}
		if u, ok := cur.(interface{ NetConn() net.Conn }); ok {
			next := u.NetConn()
			if next == cur {
				return
			}
			cur = next
			continue
		}
		return
	}
}

func (c *Client) pickTCPAddr() string {
	p := PickPort(c.portRanges, c.cfg.TCPPort)
	return net.JoinHostPort(c.cfg.ServerHost, strconv.Itoa(int(p)))
}

func (c *Client) pickUDPAddr() string {
	base := c.cfg.UDPPort
	if base == 0 {
		base = c.cfg.TCPPort
	}
	p := PickPort(c.portRanges, base)
	return net.JoinHostPort(c.cfg.ServerHost, strconv.Itoa(int(p)))
}

func (c *Client) dialNativeUDP(ctx context.Context) (net.Conn, error) {
	addr := c.pickUDPAddr()
	if c.cfg.DialContext != nil {
		conn, err := c.cfg.DialContext(ctx, "udp", addr)
		if err != nil {
			return nil, err
		}
		if conn == nil {
			return nil, errors.New("mirage: dialer returned nil udp conn")
		}
		return conn, nil
	}
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	network := "udp6"
	if raddr.IP.To4() != nil {
		network = "udp4"
	}
	return net.DialUDP(network, nil, raddr)
}

func jitteredHop(interval time.Duration) time.Duration {
	if interval < time.Second {
		interval = time.Second
	}
	delta := interval / 5
	minD := interval - delta
	if minD < time.Second {
		minD = time.Second
	}
	maxD := interval + delta
	ms, err := randomRangeInt(int(minD/time.Millisecond), int(maxD/time.Millisecond))
	if err != nil {
		return interval
	}
	return time.Duration(ms) * time.Millisecond
}

// Warmup asynchronously pre-warms 1 mux session and/or triggers pool refill.
// Safe to call repeatedly; never blocks or fails NewClient.
func (c *Client) prewarmRUDP() {
	if c.rudp == nil || c.poolCtx.Err() != nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(c.poolCtx, 5*time.Second)
		defer cancel()
		if _, err := c.rudp.getOrConnect(ctx); err != nil && c.auto != nil && ctx.Err() == nil {
			c.auto.recordRUDPFailure(time.Now(), c.auto.cfg.udpBackoff)
		}
	}()
}

// Warmup asynchronously pre-warms RUDP (when transport=rudp) or TCP mux/pool.
// Safe to call repeatedly; never blocks or fails NewClient.
func (c *Client) Warmup() {
	if c.rudp != nil && c.cfg.Transport == TransportRUDP {
		c.prewarmRUDP()
	}
	if c.mux != nil {
		c.mux.warmupOne()
	}
	if c.cfg.Pool.MinIdle > 0 {
		c.schedulePoolRefill()
	}
}

// Close stops background pool refills and closes RUDP, mux, and idle pooled connections.
func (c *Client) Close() error {
	c.poolCancel()
	if c.rudp != nil {
		c.rudp.Close()
	}
	if c.mux != nil {
		_ = c.mux.Close()
	}
	c.poolMu.Lock()
	idle := c.poolIdle
	c.poolIdle = nil
	c.poolMu.Unlock()
	for _, s := range idle {
		_ = s.conn.Close()
	}
	return nil
}

func (c *Client) poolIdleLen() int {
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	return len(c.poolIdle)
}

func (c *Client) schedulePoolRefill() {
	if c.cfg.Pool.MinIdle <= 0 || c.poolCtx.Err() != nil {
		return
	}
	c.poolMu.Lock()
	if c.poolRefilling {
		c.poolMu.Unlock()
		return
	}
	c.poolRefilling = true
	nextAttempt := c.poolNext
	c.poolMu.Unlock()

	go func() {
		defer func() {
			c.poolMu.Lock()
			c.poolRefilling = false
			c.poolMu.Unlock()
		}()
		jitterMS, err := randomRangeInt(100, 600)
		if err != nil {
			jitterMS = 250
		}
		waitUntil := time.Now().Add(time.Duration(jitterMS) * time.Millisecond)
		if nextAttempt.After(waitUntil) {
			waitUntil = nextAttempt
		}
		if d := time.Until(waitUntil); d > 0 {
			timer := time.NewTimer(d)
			select {
			case <-c.poolCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}

		ttl := c.cfg.Pool.IdleTTL
		c.poolMu.Lock()
		now := time.Now()
		kept := c.poolIdle[:0]
		for _, s := range c.poolIdle {
			if now.Sub(s.createdAt) < ttl {
				kept = append(kept, s)
			} else {
				_ = s.conn.Close()
			}
		}
		c.poolIdle = kept
		needed := c.cfg.Pool.MinIdle - len(c.poolIdle)
		c.poolMu.Unlock()

		for needed > 0 && c.poolCtx.Err() == nil {
			ctx, cancel := context.WithTimeout(c.poolCtx, 10*time.Second)
			conn, err := c.openStream(ctx, flagPooledTCP, TargetAddr{None: true})
			cancel()
			if err != nil {
				c.poolMu.Lock()
				if c.poolBackoff == 0 {
					c.poolBackoff = time.Second
				} else {
					c.poolBackoff *= 2
					if c.poolBackoff > 30*time.Second {
						c.poolBackoff = 30 * time.Second
					}
				}
				c.poolNext = time.Now().Add(c.poolBackoff)
				c.poolMu.Unlock()
				return
			}
			c.poolMu.Lock()
			c.poolBackoff = 0
			c.poolNext = time.Time{}
			if c.poolCtx.Err() != nil || len(c.poolIdle) >= c.cfg.Pool.MinIdle {
				c.poolMu.Unlock()
				_ = conn.Close()
				return
			}
			c.poolIdle = append(c.poolIdle, idleSession{conn: conn, createdAt: time.Now()})
			needed--
			c.poolMu.Unlock()
		}
	}()
}

type dialResult struct {
	conn *Conn
	err  error
}

func (c *Client) openStream(ctx context.Context, flags byte, target TargetAddr) (*Conn, error) {
	if flags != flagTCPStream && flags != flagMux {
		return c.openStreamOnce(ctx, flags, target)
	}
	return c.openStreamHedged(ctx, flags, target, hedgedDialDelay)
}

func (c *Client) openStreamHedged(ctx context.Context, flags byte, target TargetAddr, delay time.Duration) (*Conn, error) {
	hedgeCtx, cancel := context.WithCancel(ctx)
	results := make(chan dialResult, 2)
	launch := func() {
		go func() {
			conn, err := c.openStreamOnce(hedgeCtx, flags, target)
			results <- dialResult{conn: conn, err: err}
		}()
	}
	drainRemaining := func(rem int) {
		if rem <= 0 {
			return
		}
		go func() {
			for i := 0; i < rem; i++ {
				if late := <-results; late.conn != nil {
					_ = late.conn.Close()
				}
			}
		}()
	}

	launch()
	inFlight := 1
	startedSecond := false
	timer := time.NewTimer(delay)
	defer timer.Stop()
	timerCh := timer.C

	var lastErr error
	for {
		select {
		case res := <-results:
			inFlight--
			if res.err == nil {
				cancel()
				drainRemaining(inFlight)
				return res.conn, nil
			}
			lastErr = res.err
			if !startedSecond && ctx.Err() == nil {
				startedSecond = true
				timerCh = nil
				timer.Stop()
				inFlight++
				launch()
				continue
			}
			if inFlight == 0 {
				cancel()
				return nil, lastErr
			}
		case <-timerCh:
			timerCh = nil
			if !startedSecond && ctx.Err() == nil {
				startedSecond = true
				inFlight++
				launch()
			}
		case <-ctx.Done():
			cancel()
			drainRemaining(inFlight)
			return nil, ctx.Err()
		}
	}
}

func (c *Client) openStreamOnce(ctx context.Context, flags byte, target TargetAddr) (*Conn, error) {
	dialStart := time.Now()
	reportDial := func(err error) {
		if c.auto != nil {
			now := time.Now()
			if c.auto.recordDial(now.Sub(dialStart), err, ctx.Err(), now) {
				c.prewarmRUDP()
			}
		}
	}
	addr := c.pickTCPAddr()
	var raw net.Conn
	var err error
	if c.cfg.DialContext != nil {
		raw, err = c.cfg.DialContext(ctx, "tcp", addr)
	} else {
		raw, err = c.dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		reportDial(err)
		return nil, err
	}
	if raw == nil {
		err = errors.New("mirage: dialer returned nil conn")
		reportDial(err)
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() {
		_ = raw.Close()
	})
	closeOnErr := func() {
		stop()
		_ = raw.Close()
	}
	tuneTCPConn(raw)
	wire, state, err := buildClientInit(c.cfg.PSK, flags, target, c.cfg.Camouflage, c.cfg.TLSSNI, c.cfg.Cipher)
	if err != nil {
		closeOnErr()
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	if _, err := raw.Write(wire); err != nil {
		closeOnErr()
		reportDial(err)
		return nil, err
	}
	keys, suite, err := readServerInit(raw, state, c.cfg.PSK, c.cfg.Camouflage)
	if err != nil {
		closeOnErr()
		reportDial(err)
		return nil, err
	}
	conn, err := newMirageConn(raw, keys, suite, c.cfg.Camouflage, c.cfg.Shaping)
	if err != nil {
		closeOnErr()
		return nil, err
	}
	if !stop() {
		_ = raw.Close()
		reportDial(ctx.Err())
		return nil, ctx.Err()
	}
	_ = raw.SetDeadline(time.Time{})
	reportDial(nil)
	return conn, nil
}

func (c *Client) DialTCP(ctx context.Context, targetAddr string) (*Conn, error) {
	target, err := ParseTargetAddr(targetAddr)
	if err != nil {
		return nil, err
	}
	useRUDP := c.rudp != nil && (c.cfg.Transport == TransportRUDP || (c.auto != nil && c.auto.useRUDP(time.Now(), c.rudp.current())))
	if useRUDP {
		sess, err := c.rudp.getOrConnect(ctx)
		if err == nil {
			st, serr := sess.openStream(target)
			if serr == nil {
				return &Conn{
					rudp:        st,
					mode:        c.cfg.Camouflage,
					cipherSuite: sess.cipherSuite,
				}, nil
			}
			err = serr
		}
		if c.cfg.Transport == TransportRUDP || ctx.Err() != nil {
			return nil, err
		}
		if c.auto != nil {
			c.auto.recordRUDPFailure(time.Now(), c.auto.cfg.udpBackoff)
		}
		// TransportAuto falls back to mux / warm pool / direct TCP when RUDP is unavailable.
	}
	attachStutter := func(conn *Conn) *Conn {
		if c.auto != nil && conn != nil {
			conn.stutter = newTCPStutterTracker(c.auto, c.prewarmRUDP)
		}
		return conn
	}
	if c.mux != nil {
		ms, err := c.mux.openStream(ctx, target)
		if err == nil {
			return attachStutter(&Conn{
				mux:         ms,
				mode:        ms.sess.conn.mode,
				cipherSuite: ms.sess.conn.cipherSuite,
			}), nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		// Automatic fallback to warm pool / direct TCP on mux dial failure.
	}
	if c.cfg.Pool.MinIdle > 0 {
		ttl := c.cfg.Pool.IdleTTL
		for {
			c.poolMu.Lock()
			var picked *Conn
			now := time.Now()
			for len(c.poolIdle) > 0 {
				last := len(c.poolIdle) - 1
				sess := c.poolIdle[last]
				c.poolIdle[last] = idleSession{}
				c.poolIdle = c.poolIdle[:last]
				if now.Sub(sess.createdAt) < ttl {
					picked = sess.conn
					break
				}
				_ = sess.conn.Close()
			}
			c.poolMu.Unlock()
			if picked == nil {
				break
			}
			if !isIdleConnAlive(picked.raw) {
				_ = picked.Close()
				continue
			}
			if dl, ok := ctx.Deadline(); ok {
				_ = picked.SetWriteDeadline(dl)
			}
			if err := picked.writeConnect(target); err == nil {
				_ = picked.SetWriteDeadline(time.Time{})
				c.schedulePoolRefill()
				return attachStutter(newPooledConn(picked, c, target)), nil
			}
			_ = picked.Close()
		}
		c.schedulePoolRefill()
	}
	conn, err := c.openStream(ctx, flagTCPStream, target)
	if err != nil {
		return nil, err
	}
	return attachStutter(conn), nil
}

type udpReply struct {
	payload []byte
	src     net.Addr
}

// PacketConn implements net.PacketConn over Mirage v2 native UDP and/or UDP-over-TCP.
type PacketConn struct {
	client    *Client
	sessionID uint64
	rng       *udpNonceGen
	mu        sync.Mutex
	seq       uint64
	window    slidingWindow
	closed    bool

	useOverTCP      bool
	unansweredCount int
	unansweredSince time.Time
	nextNativeProbe time.Time
	nextHop         time.Time

	nativeConn net.Conn
	draining   map[net.Conn]struct{}
	uotConn    *Conn
	rudpSess   *rudpSession
	rudpSID    uint32
	replyCh    chan udpReply
	done       chan struct{}
	dlWake     chan struct{}
	readDL     time.Time
}

func (c *Client) DialUDP(ctx context.Context) (*PacketConn, error) {
	var sidBuf [8]byte
	if err := fillRandom(sidBuf[:]); err != nil {
		return nil, err
	}
	sid := binary.LittleEndian.Uint64(sidBuf[:])
	if sid == 0 {
		sid = 1
	}
	rng, err := newUDPNonceGen()
	if err != nil {
		return nil, err
	}
	pc := &PacketConn{
		client:    c,
		sessionID: sid,
		rng:       rng,
		draining:  make(map[net.Conn]struct{}),
		replyCh:   make(chan udpReply, 512),
		done:      make(chan struct{}),
		dlWake:    make(chan struct{}),
	}

	if c.cfg.UDPMode == UDPOverTCP {
		pc.useOverTCP = true
		if err := pc.ensureUoT(ctx); err != nil {
			return nil, err
		}
		return pc, nil
	}

	if c.rudp != nil && (c.cfg.Transport == TransportRUDP || (c.auto != nil && c.auto.useRUDP(time.Now(), c.rudp.current()))) {
		sess, err := c.rudp.getOrConnect(ctx)
		if err == nil {
			rsid := c.rudp.udpSeq.Add(1)
			if rsid == 0 {
				rsid = c.rudp.udpSeq.Add(1)
			}
			sess.registerUDP(rsid, pc.replyCh)
			pc.rudpSess = sess
			pc.rudpSID = rsid
			return pc, nil
		}
		if c.cfg.Transport == TransportRUDP {
			return nil, err
		}
		if c.auto != nil {
			c.auto.recordRUDPFailure(time.Now(), c.auto.cfg.udpBackoff)
		}
	}

	nativeConn, err := c.dialNativeUDP(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	pc.nativeConn = nativeConn
	pc.nextNativeProbe = now.Add(120 * time.Second)
	if len(c.portRanges) > 0 {
		pc.nextHop = now.Add(jitteredHop(c.cfg.HopInterval))
	}
	go pc.nativeRecvLoop(nativeConn)
	return pc, nil
}

func (p *PacketConn) ensureUoT(ctx context.Context) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return net.ErrClosed
	}
	if p.uotConn != nil {
		p.mu.Unlock()
		return nil
	}
	p.mu.Unlock()

	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	conn, err := p.client.openStream(ctx, flagUDPOverTCP, TargetAddr{None: true})
	if err != nil {
		return err
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = conn.Close()
		return net.ErrClosed
	}
	if p.uotConn != nil {
		p.mu.Unlock()
		_ = conn.Close()
		return nil
	}
	p.uotConn = conn
	p.mu.Unlock()

	go p.uotRecvLoop(conn)
	return nil
}

func (p *PacketConn) nativeRecvLoop(conn net.Conn) {
	bufPtr := udpRecvBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer udpRecvBufPool.Put(bufPtr)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			// Treat ICMP Port Unreachable as silent drop so spoofed ICMP cannot kill the loop.
			if errors.Is(err, syscall.ECONNREFUSED) {
				continue
			}
			return
		}
		pkt, err := decodeUDPDatagramCached(p.client.udpCache, buf[:n], uint64(time.Now().Unix()), p.client.cfg.MaxClockSkewSecs)
		if err != nil || pkt.direction != udpDirS2C || pkt.sessionID != p.sessionID || pkt.addr.IP == nil {
			continue
		}
		p.mu.Lock()
		ok := p.window.checkAndMark(pkt.seq)
		if ok {
			p.unansweredCount = 0
			p.unansweredSince = time.Time{}
			if p.client.cfg.UDPMode == UDPAuto && p.useOverTCP {
				p.useOverTCP = false
			}
		}
		p.mu.Unlock()
		if !ok {
			continue
		}
		src := &net.UDPAddr{IP: pkt.addr.IP, Port: int(pkt.addr.Port)}
		select {
		case p.replyCh <- udpReply{payload: pkt.payload, src: src}:
		case <-p.done:
			return
		default:
		}
	}
}

func (p *PacketConn) uotRecvLoop(conn *Conn) {
	for {
		ftype, data, eof, err := conn.readFrame()
		if err != nil || eof {
			p.mu.Lock()
			if p.uotConn == conn {
				p.uotConn = nil
			}
			p.mu.Unlock()
			_ = conn.Close()
			return
		}
		if ftype != frameUDPOverTCP {
			continue
		}
		pkt, err := decodeUDPOverTCPPacket(data)
		if err != nil || pkt.sessionID != p.sessionID || pkt.addr.IP == nil {
			continue
		}
		src := &net.UDPAddr{IP: pkt.addr.IP, Port: int(pkt.addr.Port)}
		select {
		case p.replyCh <- udpReply{payload: pkt.payload, src: src}:
		case <-p.done:
			return
		default:
		}
	}
}

func (p *PacketConn) WriteTo(payload []byte, addr net.Addr) (int, error) {
	target, err := ParseTargetAddr(addr.String())
	if err != nil {
		return 0, err
	}
	return p.WriteToTarget(payload, target)
}

func (p *PacketConn) WriteToTarget(payload []byte, target TargetAddr) (int, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return 0, net.ErrClosed
	}
	if p.rudpSess != nil {
		rs := p.rudpSess
		rsid := p.rudpSID
		p.mu.Unlock()
		if err := rs.sendUDP(rsid, target, payload); err != nil {
			return 0, err
		}
		return len(payload), nil
	}
	p.seq++
	seq := p.seq
	mode := p.client.cfg.UDPMode
	sendNative := false
	sendTCP := false
	rotateNative := false
	hopNative := false
	hasPorts := len(p.client.portRanges) > 0
	now := time.Now()
	switch mode {
	case UDPNative:
		sendNative = true
		if hasPorts && !now.Before(p.nextHop) {
			p.nextHop = now.Add(jitteredHop(p.client.cfg.HopInterval))
			hopNative = true
		}
	case UDPOverTCP:
		sendTCP = true
	case UDPAuto:
		if !p.useOverTCP {
			p.unansweredCount++
			if p.unansweredSince.IsZero() {
				p.unansweredSince = now
			}
			if p.unansweredCount >= 5 && now.Sub(p.unansweredSince) >= 5*time.Second {
				p.useOverTCP = true
				p.nextNativeProbe = now.Add(120 * time.Second)
				sendTCP = true
			} else {
				sendNative = true
				if hasPorts && !now.Before(p.nextHop) {
					p.nextHop = now.Add(jitteredHop(p.client.cfg.HopInterval))
					hopNative = true
				}
			}
		} else {
			sendTCP = true
			if !now.Before(p.nextNativeProbe) {
				p.nextNativeProbe = now.Add(120 * time.Second)
				if hasPorts {
					p.nextHop = now.Add(jitteredHop(p.client.cfg.HopInterval))
				}
				sendNative = true
				rotateNative = true
			}
		}
	}
	nativeConn := p.nativeConn
	p.mu.Unlock()

	if rotateNative || hopNative {
		dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		newConn, err := p.client.dialNativeUDP(dialCtx)
		cancel()
		if err == nil && newConn != nil {
			p.mu.Lock()
			if p.closed {
				p.mu.Unlock()
				_ = newConn.Close()
				return 0, net.ErrClosed
			}
			oldConn := p.nativeConn
			p.nativeConn = newConn
			nativeConn = newConn
			if hopNative && oldConn != nil {
				p.draining[oldConn] = struct{}{}
			}
			p.mu.Unlock()
			if oldConn != nil {
				if hopNative {
					go func(c net.Conn) {
						timer := time.NewTimer(3 * time.Second)
						defer timer.Stop()
						select {
						case <-timer.C:
						case <-p.done:
						}
						p.mu.Lock()
						_, still := p.draining[c]
						delete(p.draining, c)
						p.mu.Unlock()
						if still {
							_ = c.Close()
						}
					}(oldConn)
				} else {
					_ = oldConn.Close()
				}
			}
			go p.nativeRecvLoop(newConn)
		}
	}

	if sendNative && nativeConn != nil {
		wire, err := encodeUDPDatagramWithRandom(
			p.client.udpCache,
			udpPacket{
				direction: udpDirC2S,
				sessionID: p.sessionID,
				seq:       seq,
				timestamp: uint64(now.Unix()),
				addr:      target,
				payload:   payload,
			},
			uint64(now.Unix()),
			p.client.cfg.Shaping.UDPMaxWireSize,
			p.client.cfg.Shaping.UDPPadMax,
			p.rng.next26(),
		)
		if err != nil {
			if !sendTCP {
				return 0, err
			}
		} else if _, err := nativeConn.Write(wire); err != nil {
			if errors.Is(err, syscall.ECONNREFUSED) {
				// Retry once to clear a queued ICMP Port Unreachable error; treat repeated ECONNREFUSED as silent drop.
				if _, err2 := nativeConn.Write(wire); err2 != nil && !errors.Is(err2, syscall.ECONNREFUSED) {
					if mode == UDPAuto && !sendTCP {
						p.mu.Lock()
						if !p.closed {
							p.useOverTCP = true
							p.nextNativeProbe = now.Add(120 * time.Second)
						}
						p.mu.Unlock()
						sendTCP = true
					} else if !sendTCP {
						return 0, err2
					}
				}
			} else if mode == UDPAuto && !sendTCP {
				p.mu.Lock()
				if !p.closed {
					p.useOverTCP = true
					p.nextNativeProbe = now.Add(120 * time.Second)
				}
				p.mu.Unlock()
				sendTCP = true
			} else if !sendTCP {
				return 0, err
			}
		}
	}
	if sendTCP {
		enc, err := (udpOverTCPPacket{sessionID: p.sessionID, addr: target, payload: payload}).encode()
		if err != nil {
			return 0, err
		}
		if len(enc) > maxFramePayload {
			return 0, errors.New("mirage: UDP-over-TCP datagram exceeds max frame payload")
		}
		var lastErr error
		for attempt := 0; attempt < 2; attempt++ {
			if err := p.ensureUoT(context.Background()); err != nil {
				return 0, err
			}
			p.mu.Lock()
			conn := p.uotConn
			p.mu.Unlock()
			if conn == nil {
				lastErr = errors.New("mirage: UDP-over-TCP tunnel unavailable")
				continue
			}
			if err := conn.writeFrame(frameUDPOverTCP, enc); err != nil {
				lastErr = err
				p.mu.Lock()
				if p.uotConn == conn {
					p.uotConn = nil
				}
				p.mu.Unlock()
				_ = conn.Close()
				continue
			}
			lastErr = nil
			break
		}
		if lastErr != nil {
			return 0, lastErr
		}
	}
	return len(payload), nil
}

func (p *PacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	for {
		p.mu.Lock()
		dl := p.readDL
		wake := p.dlWake
		p.mu.Unlock()

		var t *time.Timer
		var timer <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, nil, &net.OpError{Op: "read", Net: "mirage-udp", Err: os.ErrDeadlineExceeded}
			}
			t = time.NewTimer(d)
			timer = t.C
		}

		var sessDone <-chan struct{}
		if p.rudpSess != nil {
			sessDone = p.rudpSess.done
		}
		select {
		case rep := <-p.replyCh:
			if t != nil {
				t.Stop()
			}
			n := copy(buf, rep.payload)
			return n, rep.src, nil
		case <-timer:
			return 0, nil, &net.OpError{Op: "read", Net: "mirage-udp", Err: os.ErrDeadlineExceeded}
		case <-wake:
			if t != nil {
				t.Stop()
			}
			continue
		case <-sessDone:
			if t != nil {
				t.Stop()
			}
			return 0, nil, errRUDPClosed
		case <-p.done:
			if t != nil {
				t.Stop()
			}
			return 0, nil, net.ErrClosed
		}
	}
}

func (p *PacketConn) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	nc := p.nativeConn
	uc := p.uotConn
	p.uotConn = nil
	rs := p.rudpSess
	rsid := p.rudpSID
	p.rudpSess = nil
	var draining []net.Conn
	for c := range p.draining {
		draining = append(draining, c)
		delete(p.draining, c)
	}
	close(p.done)
	p.mu.Unlock()

	if rs != nil {
		rs.unregisterUDP(rsid)
	}
	if nc != nil {
		_ = nc.Close()
	}
	for _, c := range draining {
		_ = c.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	return nil
}

func (p *PacketConn) LocalAddr() net.Addr {
	p.mu.Lock()
	nc := p.nativeConn
	p.mu.Unlock()
	if nc != nil {
		return nc.LocalAddr()
	}
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

func (p *PacketConn) SetDeadline(t time.Time) error      { return p.SetReadDeadline(t) }
func (p *PacketConn) SetWriteDeadline(_ time.Time) error { return nil }
func (p *PacketConn) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	p.readDL = t
	close(p.dlWake)
	p.dlWake = make(chan struct{})
	p.mu.Unlock()
	return nil
}
