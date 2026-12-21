package mirage

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

type Client struct {
	cfg    *Config
	dialer net.Dialer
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
	if cp.MaxClockSkewSecs == 0 {
		cp.MaxClockSkewSecs = 60
	}
	if cp.Shaping == (ShapingConfig{}) {
		cp.Shaping = DefaultShapingConfig()
	}
	if cp.UDPPort == 0 {
		cp.UDPPort = cp.TCPPort
	}
	if err := cp.Validate(); err != nil {
		return nil, err
	}
	return &Client{cfg: &cp}, nil
}

func (c *Client) openStream(ctx context.Context, flags byte, target TargetAddr) (*Conn, error) {
	raw, err := c.dialer.DialContext(ctx, "tcp", c.cfg.TCPAddr())
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	wire, state, err := buildClientInit(c.cfg.PSK, flags, target, c.cfg.Camouflage, c.cfg.TLSSNI)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
		defer raw.SetDeadline(time.Time{})
	}
	if _, err := raw.Write(wire); err != nil {
		_ = raw.Close()
		return nil, err
	}
	keys, err := readServerInit(raw, state, c.cfg.PSK, c.cfg.Camouflage)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return newMirageConn(raw, keys, c.cfg.Camouflage, c.cfg.Shaping)
}

func (c *Client) DialTCP(ctx context.Context, targetAddr string) (*Conn, error) {
	target, err := ParseTargetAddr(targetAddr)
	if err != nil {
		return nil, err
	}
	return c.openStream(ctx, flagTCPStream, target)
}

type udpReply struct {
	payload []byte
	src     net.Addr
}

// PacketConn implements net.PacketConn over Mirage v1 native UDP and/or UDP-over-TCP.
type PacketConn struct {
	client    *Client
	sessionID uint64
	mu        sync.Mutex
	seq       uint64
	window    slidingWindow
	closed    bool

	useOverTCP      bool
	unansweredCount int
	unansweredSince time.Time
	nextNativeProbe time.Time

	nativeConn *net.UDPConn
	serverUDP  *net.UDPAddr
	uotConn    *Conn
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
	pc := &PacketConn{
		client:    c,
		sessionID: sid,
		replyCh:   make(chan udpReply, 128),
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

	serverUDP, err := net.ResolveUDPAddr("udp", c.cfg.UDPAddr())
	if err != nil {
		return nil, err
	}
	network := "udp6"
	if serverUDP.IP.To4() != nil {
		network = "udp4"
	}
	nativeConn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	pc.nativeConn = nativeConn
	pc.serverUDP = serverUDP
	pc.nextNativeProbe = time.Now().Add(120 * time.Second)
	go pc.nativeRecvLoop()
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

func (p *PacketConn) nativeRecvLoop() {
	buf := make([]byte, 8192)
	for {
		n, _, err := p.nativeConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt, err := decodeUDPDatagram(p.client.cfg.PSK, buf[:n], uint64(time.Now().Unix()), p.client.cfg.MaxClockSkewSecs)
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
	p.seq++
	seq := p.seq
	mode := p.client.cfg.UDPMode
	sendNative := false
	sendTCP := false
	now := time.Now()
	switch mode {
	case UDPNative:
		sendNative = true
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
			}
		} else {
			sendTCP = true
			if !now.Before(p.nextNativeProbe) {
				p.nextNativeProbe = now.Add(120 * time.Second)
				sendNative = true
			}
		}
	}
	p.mu.Unlock()

	if sendNative && p.nativeConn != nil {
		wire, err := encodeUDPDatagram(
			p.client.cfg.PSK,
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
		)
		if err != nil {
			if !sendTCP {
				return 0, err
			}
		} else if _, err := p.nativeConn.WriteToUDP(wire, p.serverUDP); err != nil && !sendTCP {
			return 0, err
		}
	}
	if sendTCP {
		if err := p.ensureUoT(context.Background()); err != nil {
			return 0, err
		}
		p.mu.Lock()
		conn := p.uotConn
		p.mu.Unlock()
		if conn == nil {
			return 0, errors.New("mirage: UDP-over-TCP tunnel unavailable")
		}
		enc, err := (udpOverTCPPacket{sessionID: p.sessionID, addr: target, payload: payload}).encode()
		if err != nil {
			return 0, err
		}
		if len(enc) > maxFramePayload {
			return 0, errors.New("mirage: UDP-over-TCP datagram exceeds max frame payload")
		}
		if err := conn.writeFrame(frameUDPOverTCP, enc); err != nil {
			p.mu.Lock()
			if p.uotConn == conn {
				p.uotConn = nil
			}
			p.mu.Unlock()
			_ = conn.Close()
			return 0, err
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
	close(p.done)
	p.mu.Unlock()

	if nc != nil {
		_ = nc.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	return nil
}

func (p *PacketConn) LocalAddr() net.Addr {
	if p.nativeConn != nil {
		return p.nativeConn.LocalAddr()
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
