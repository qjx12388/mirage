package mirage

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRUDPBrutalCCLossAndDelayGuard(t *testing.T) {
	t0 := time.Now()
	cc := newBrutalController(20_000, t0)
	t1 := t0.Add(time.Second)
	cc.updateRTT(200*time.Millisecond, t1)
	cc.recordAck(80, t1)
	cc.recordLoss(20, t1)
	if math.Abs(cc.ackRate(t1)-0.80) > 1e-6 {
		t.Fatalf("expected ackRate=0.80, got %f", cc.ackRate(t1))
	}
	pace := cc.paceBPS(t1)
	if math.Abs(pace-25_000_000) > 100_000 {
		t.Fatalf("expected pace~=25Mbps, got %f", pace)
	}
	if cc.fecK("auto", t1) != 4 {
		t.Fatalf("expected auto fecK=4 at 20%% loss, got %d", cc.fecK("auto", t1))
	}
	cc.recordAck(10, t1)
	cc.recordLoss(90, t1)
	if cc.ackRate(t1) < 0.60 {
		t.Fatalf("expected ackRate clamped to >=0.60, got %f", cc.ackRate(t1))
	}
	for i := 0; i < 8; i++ {
		cc.updateRTT(500*time.Millisecond, t1)
	}
	if ds := cc.delayScale(); ds >= 0.85 || ds < 0.25 {
		t.Fatalf("expected delayScale in [0.25, 0.85), got %f", ds)
	}
}

func TestRUDPBrutalCCRollingMinRTTNoAmplifyAndCwndCap(t *testing.T) {
	t0 := time.Now()
	cc := newBrutalController(50_000, t0)
	cc.updateRTT(200*time.Millisecond, t0)
	// Sustained congestion past 60s must not overwrite rolling minRTT.
	for s := 1; s <= 90; s++ {
		cc.updateRTT(550*time.Millisecond, t0.Add(time.Duration(s)*time.Second))
	}
	t90 := t0.Add(90 * time.Second)
	if cc.minRTT() != 200*time.Millisecond {
		t.Fatalf("expected rolling minRTT=200ms, got %v", cc.minRTT())
	}
	cc.recordAck(60, t90)
	cc.recordLoss(40, t90)
	ds := cc.delayScale()
	if ds >= 0.50 {
		t.Fatalf("expected ds < 0.50, got %f", ds)
	}
	if pace := cc.paceBPS(t90); pace > 50_000_000*ds+1 {
		t.Fatalf("expected no loss amplification while bloated, got pace=%f ds=%f", pace, ds)
	}
	if cwnd := cc.cwndBytes(t90); cwnd > rudpMaxCwndBytes {
		t.Fatalf("cwnd=%d exceeds cap=%d", cwnd, rudpMaxCwndBytes)
	}
	cc2 := newBrutalController(20_000, t0)
	t2 := t0.Add(time.Second)
	cc2.updateRTT(200*time.Millisecond, t2)
	cc2.recordAck(60, t2)
	cc2.recordLoss(40, t2)
	if math.Abs(cc2.paceBPS(t2)-20_000_000/0.75) > 100_000 {
		t.Fatalf("expected loss comp capped at 1/0.75, got %f", cc2.paceBPS(t2))
	}
}

func TestRUDPPrioritySchedulingAndTimeBasedLoss(t *testing.T) {
	now := time.Now()
	sess := &rudpSession{
		cc:         newBrutalController(20_000, now),
		fecMode:    "auto",
		streams:    make(map[uint32]*rudpStream),
		winUpdates: make(map[uint32]uint64),
		inFlight:   make(map[uint64]rudpInFlight),
		recvSet:    make(map[uint64]struct{}),
		startedAt:  now,
	}
	sess.streams[1] = &rudpStream{
		sess:       sess,
		id:         1,
		writeCh:    make(chan struct{}, 1),
		readCh:     make(chan struct{}, 1),
		dlWake:     make(chan struct{}),
		pending:    bytes.Repeat([]byte{'B'}, 100*1024),
		maxSendOff: rudpServerInitWin,
	}
	sess.streams[3] = &rudpStream{
		sess:       sess,
		id:         3,
		writeCh:    make(chan struct{}, 1),
		readCh:     make(chan struct{}, 1),
		dlWake:     make(chan struct{}),
		pending:    bytes.Repeat([]byte{'I'}, 512),
		maxSendOff: rudpServerInitWin,
	}
	sess.sendRR = []uint32{1, 3}
	sess.ctrlQ = append(sess.ctrlQ, rudpFrame{
		typ:      frameStreamOpen,
		streamID: 5,
		target:   TargetAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443},
	})
	frames, _ := sess.collectPacket(now)
	if len(frames) < 2 || frames[0].typ != frameStreamOpen || frames[0].streamID != 5 {
		t.Fatalf("expected StreamOpen sid=5 first, got %+v", frames)
	}
	if frames[1].typ != frameStreamData || frames[1].streamID != 3 {
		t.Fatalf("expected interactive StreamData sid=3 second, got %+v", frames[1])
	}

	sess.cc.updateRTT(80*time.Millisecond, now)
	sess.inFlight[1] = rudpInFlight{sentAt: now.Add(-120 * time.Millisecond), size: 1000, frames: []rudpFrame{{typ: framePing, tsMS: 1}}}
	sess.inFlight[2] = rudpInFlight{sentAt: now.Add(-80 * time.Millisecond), size: 1000, frames: []rudpFrame{{typ: framePing, tsMS: 2}}}
	sess.bytesInFly = 2000
	sess.processACK(rudpAckFrame{largestAcked: 2}, now)
	if _, ok := sess.inFlight[1]; ok {
		t.Fatal("expected pkt 1 declared lost by RFC 9002 time threshold")
	}
	if len(sess.retransQ) == 0 {
		t.Fatal("expected lost pkt 1 frame queued for retransmit")
	}
}

func TestRUDPACKFrameRoundTripAndIntervals(t *testing.T) {
	recv := map[uint64]struct{}{1: {}, 2: {}, 3: {}, 6: {}, 7: {}, 10: {}, 11: {}, 12: {}}
	ack := buildACKFrame(12, recv, 4, 8, 4)
	enc := ack.encode(nil)
	dec, n, err := decodeACKFrame(enc[1:])
	if err != nil {
		t.Fatalf("decodeACKFrame: %v", err)
	}
	if n != len(enc)-1 {
		t.Fatalf("consumed=%d want=%d", n, len(enc)-1)
	}
	ivs := dec.intervals()
	contains := func(pn uint64) bool {
		for _, iv := range ivs {
			if pn >= iv[0] && pn <= iv[1] {
				return true
			}
		}
		return false
	}
	for pn := uint64(1); pn <= 12; pn++ {
		_, want := recv[pn]
		if got := contains(pn); got != want {
			t.Fatalf("pn=%d got=%v want=%v ivs=%v", pn, got, want, ivs)
		}
	}
}

func TestRUDPXORFECExactRecovery(t *testing.T) {
	var enc rudpFECEncoder
	dec := newRUDPFECDecoder()
	pkts := [][]byte{
		[]byte("hello world 0"),
		[]byte("longer packet payload 11111111"),
		[]byte("short"),
		[]byte("last pkt 3"),
	}
	var tagged [4][]byte
	var parity []byte
	for i, p := range pkts {
		tg, pr := enc.push(p, 4)
		tagged[i] = tg
		if pr != nil {
			parity = pr
		}
	}
	if parity == nil {
		t.Fatal("expected parity packet on 4th packet")
	}
	for _, i := range []int{0, 2, 3} {
		tg := tagged[i]
		gid := uint32(tg[1])<<24 | uint32(tg[2])<<16 | uint32(tg[3])<<8 | uint32(tg[4])
		if rec := dec.insertData(gid, tg[5], tg[6], tg[7:]); rec != nil {
			t.Fatalf("unexpected early recovery at idx=%d", i)
		}
	}
	gid := uint32(parity[1])<<24 | uint32(parity[2])<<16 | uint32(parity[3])<<8 | uint32(parity[4])
	xlen := int(parity[6])<<8 | int(parity[7])
	rec := dec.insertParity(gid, parity[5], parity[8:8+xlen])
	if !bytes.Equal(rec, pkts[1]) {
		t.Fatalf("recovered=%q want=%q", rec, pkts[1])
	}
}

type lossyUDPProxy struct {
	addrA, addrB string
	hitsA, hitsB atomic.Int64
	stop         chan struct{}
	conns        []net.PacketConn
}

func startLossyUDPProxy(t *testing.T, serverUDPPort uint16, dropPct uint64, delay time.Duration) *lossyUDPProxy {
	t.Helper()
	srvAddr, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("127.0.0.1:%d", serverUDPPort))
	if err != nil {
		t.Fatalf("resolve server udp: %v", err)
	}
	fa, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen front A: %v", err)
	}
	fb, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		_ = fa.Close()
		t.Fatalf("listen front B: %v", err)
	}
	back, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		_ = fa.Close()
		_ = fb.Close()
		t.Fatalf("listen back: %v", err)
	}
	p := &lossyUDPProxy{
		addrA: fa.LocalAddr().String(),
		addrB: fb.LocalAddr().String(),
		stop:  make(chan struct{}),
		conns: []net.PacketConn{fa, fb, back},
	}
	t.Cleanup(func() {
		close(p.stop)
		for _, c := range p.conns {
			_ = c.Close()
		}
	})

	var mu sync.Mutex
	lastFront := fa
	var lastCli net.Addr
	nextRand := func(s *uint64) uint64 {
		x := *s
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		*s = x
		return x
	}

	forwardFront := func(front net.PacketConn, hits *atomic.Int64, seed uint64) {
		go func() {
			rng := seed
			buf := make([]byte, 2048)
			for {
				n, cli, err := front.ReadFrom(buf)
				if err != nil {
					return
				}
				hits.Add(1)
				mu.Lock()
				lastFront = front
				lastCli = cli
				mu.Unlock()
				if nextRand(&rng)%100 < dropPct {
					continue
				}
				cp := make([]byte, n)
				copy(cp, buf[:n])
				d := delay + time.Duration(nextRand(&rng)%12)*time.Millisecond
				go func() {
					tm := time.NewTimer(d)
					defer tm.Stop()
					select {
					case <-p.stop:
					case <-tm.C:
						_, _ = back.WriteTo(cp, srvAddr)
					}
				}()
			}
		}()
	}
	forwardFront(fa, &p.hitsA, 0x9E3779B97F4A7C15)
	forwardFront(fb, &p.hitsB, 0xBF58476D1CE4E5B9)

	go func() {
		rng := uint64(0xD1B54A32D192ED03)
		buf := make([]byte, 2048)
		for {
			n, _, err := back.ReadFrom(buf)
			if err != nil {
				return
			}
			if nextRand(&rng)%100 < dropPct {
				continue
			}
			mu.Lock()
			f := lastFront
			c := lastCli
			mu.Unlock()
			if c == nil {
				continue
			}
			cp := make([]byte, n)
			copy(cp, buf[:n])
			d := delay + time.Duration(nextRand(&rng)%12)*time.Millisecond
			go func() {
				tm := time.NewTimer(d)
				defer tm.Stop()
				select {
				case <-p.stop:
				case <-tm.C:
					_, _ = f.WriteTo(cp, c)
				}
			}()
		}
	}()
	return p
}

func TestRUDPInteropLossyMultiStreamHopUDPAndAutoFallback(t *testing.T) {
	pskB64 := "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
	psk, err := DecodePSK(pskB64)
	if err != nil {
		t.Fatalf("DecodePSK: %v", err)
	}
	tcpEcho := startTCPEcho(t)
	udpEcho := startUDPEcho(t)
	tcpPort, udpPort := startRustServer(t, ModeTLS, pskB64)

	proxy := startLossyUDPProxy(t, udpPort, 15, 10*time.Millisecond)
	_, pAStr, _ := net.SplitHostPort(proxy.addrA)
	_, pBStr, _ := net.SplitHostPort(proxy.addrB)
	var pAPort uint16
	fmt.Sscanf(pAStr, "%d", &pAPort)
	multiTrue := true

	cli, err := NewClient(&Config{
		ServerHost:       "127.0.0.1",
		TCPPort:          tcpPort,
		UDPPort:          pAPort,
		MultiPort:        &multiTrue,
		Ports:            fmt.Sprintf("%s,%s", pAStr, pBStr),
		HopInterval:      5 * time.Second,
		PSK:              psk,
		Camouflage:       ModeTLS,
		TLSSNI:           "www.example.com",
		UDPMode:          UDPNative,
		Transport:        TransportRUDP,
		UpMbps:           50,
		DownMbps:         50,
		FEC:              "auto",
		MaxClockSkewSecs: 60,
		ShapingProfile:   "fast",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()
	cli.Warmup()

	// 1. 4 concurrent streams x 256 KiB = 1 MiB over 15% packet loss.
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := make([]byte, 256*1024)
			for j := range payload {
				payload[j] = byte((j*13 + idx*17) % 251)
			}
			conn, err := cli.DialTCP(ctx, tcpEcho)
			if err != nil {
				errCh <- fmt.Errorf("stream %d dial: %w", idx, err)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(35 * time.Second))
			wDone := make(chan error, 1)
			go func() {
				if _, err := conn.Write(payload); err != nil {
					wDone <- err
					return
				}
				wDone <- conn.CloseWrite()
			}()
			got, err := io.ReadAll(conn)
			if err != nil {
				errCh <- fmt.Errorf("stream %d read: %w", idx, err)
				return
			}
			if werr := <-wDone; werr != nil {
				errCh <- fmt.Errorf("stream %d write: %w", idx, werr)
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- fmt.Errorf("stream %d payload mismatch: got %d want %d", idx, len(got), len(payload))
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	// 2. UDP_DATAGRAM over RUDP round-trip.
	pc, err := cli.DialUDP(ctx)
	if err != nil {
		t.Fatalf("DialUDP over RUDP: %v", err)
	}
	defer pc.Close()
	echoUDPAddr, err := net.ResolveUDPAddr("udp4", udpEcho)
	if err != nil {
		t.Fatalf("resolve udp echo: %v", err)
	}
	udpMsg := []byte("mirage-v2.2-rudp-udp-echo")
	gotUDP := make([]byte, 256)
	okUDP := false
	for try := 0; try < 5 && !okUDP; try++ {
		if _, err := pc.WriteTo(udpMsg, echoUDPAddr); err != nil {
			t.Fatalf("WriteTo over RUDP: %v", err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := pc.ReadFrom(gotUDP)
		if err == nil && bytes.Equal(gotUDP[:n], udpMsg) {
			okUDP = true
		}
	}
	if !okUDP {
		t.Fatal("failed to receive UDP echo over RUDP within 5 tries")
	}

	// 3. Mid-session timer-driven UDP port hop (HopInterval = 5s).
	time.Sleep(5300 * time.Millisecond)
	conn2, err := cli.DialTCP(ctx, tcpEcho)
	if err != nil {
		t.Fatalf("post-hop DialTCP: %v", err)
	}
	_ = conn2.SetDeadline(time.Now().Add(35 * time.Second))
	msg2 := []byte("post-hop-ok")
	_, err = conn2.Write(msg2)
	if err != nil {
		t.Fatalf("post-hop Write: %v", err)
	}
	_ = conn2.CloseWrite()
	got2, err := io.ReadAll(conn2)
	_ = conn2.Close()
	if err != nil || !bytes.Equal(got2, msg2) {
		t.Fatalf("post-hop echo=%q err=%v", got2, err)
	}
	if proxy.hitsA.Load() == 0 && proxy.hitsB.Load() == 0 {
		t.Fatal("expected traffic on lossy proxy")
	}

	// 4. TransportAuto falls back cleanly to TCP when UDP is blackholed.
	deadPort := reserveUDPPort(t)
	autoCli, err := NewClient(&Config{
		ServerHost:       "127.0.0.1",
		TCPPort:          tcpPort,
		UDPPort:          deadPort,
		PSK:              psk,
		Camouflage:       ModeTLS,
		TLSSNI:           "www.example.com",
		UDPMode:          UDPOverTCP,
		Transport:        TransportAuto,
		UpMbps:           20,
		DownMbps:         20,
		FEC:              "auto",
		MaxClockSkewSecs: 60,
		ShapingProfile:   "fast",
	})
	if err != nil {
		t.Fatalf("NewClient auto: %v", err)
	}
	defer autoCli.Close()
	fbCtx, fbCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer fbCancel()
	fbConn, err := autoCli.DialTCP(fbCtx, tcpEcho)
	if err != nil {
		t.Fatalf("auto fallback DialTCP: %v", err)
	}
	defer fbConn.Close()
	_ = fbConn.SetDeadline(time.Now().Add(35 * time.Second))
	fbMsg := []byte("go-auto-tcp-fallback")
	if _, err := fbConn.Write(fbMsg); err != nil {
		t.Fatalf("auto fallback write: %v", err)
	}
	if err := fbConn.CloseWrite(); err != nil {
		t.Fatalf("auto fallback CloseWrite: %v", err)
	}
	fbGot, err := io.ReadAll(fbConn)
	if err != nil || !bytes.Equal(fbGot, fbMsg) {
		t.Fatalf("auto fallback echo=%q err=%v", fbGot, err)
	}
}

func TestAutoTransportStateMachine(t *testing.T) {
	cfg := defaultAutoTransportConfig()
	a := newAutoTransport(cfg)
	t0 := time.Now()

	// TCP-first initially
	if a.useRUDP(t0, nil) {
		t.Fatal("expected TCP-first in auto mode")
	}
	// Fast dial does not stutter
	if a.recordDial(200*time.Millisecond, nil, nil, t0) || a.isRUDP() {
		t.Fatal("fast dial must not promote")
	}
	// Canceled dial does not stutter
	if a.recordDial(50*time.Millisecond, context.Canceled, context.Canceled, t0) {
		t.Fatal("canceled dial must not stutter")
	}
	// Idle WebSocket-style reads after initial burst must NOT promote
	tr := newTCPStutterTracker(a, nil)
	tr.onRead(70*1024, t0)
	tr.onRead(1024, t0.Add(time.Second))
	tr.onRead(1024, t0.Add(2500*time.Millisecond))
	tr.onRead(1024, t0.Add(3*time.Second))
	if a.isRUDP() {
		t.Fatal("idle keepalive reads must not promote")
	}
	// Two slow dials within stutterWindow promote TCP -> RUDP
	if a.recordDial(1500*time.Millisecond, nil, nil, t0.Add(4*time.Second)) {
		t.Fatal("first slow dial should not promote yet")
	}
	if !a.recordDial(1500*time.Millisecond, nil, nil, t0.Add(5*time.Second)) || !a.isRUDP() {
		t.Fatal("second slow dial must promote to RUDP")
	}
	// Anti-flapping hold under evening-peak 6.7% loss (ackRate ~0.933)
	fakeSess := &rudpSession{}
	fakeSess.lastAckRate.Store(math.Float64bits(0.933))
	fakeSess.hasAckSamp.Store(true)
	if !a.useRUDP(t0.Add(9*time.Minute), fakeSess) {
		t.Fatal("must stay on RUDP during minRUDPHold")
	}
	if !a.useRUDP(t0.Add(10*time.Minute+30*time.Second), fakeSess) {
		t.Fatal("must stay on RUDP while loss is >= 3% (evening peak)")
	}
	// Cool-down back to TCP once loss drops < 3% after minRUDPHold
	fakeSess.lastAckRate.Store(math.Float64bits(0.99))
	if a.useRUDP(t0.Add(11*time.Minute), fakeSess) || a.isRUDP() {
		t.Fatal("must cool down to TCP when loss < 3% after minRUDPHold")
	}
	// Promote again and test idle cool-down
	a.recordStutter(t0.Add(14 * time.Minute))
	if !a.recordStutter(t0.Add(14*time.Minute + time.Second)) {
		t.Fatal("expected re-promotion")
	}
	if a.useRUDP(t0.Add(25*time.Minute), nil) || a.isRUDP() {
		t.Fatal("must cool down to TCP when idle past cooldownIdle + minRUDPHold")
	}
	// UDP failure enforces backoff
	a.recordRUDPFailure(t0.Add(26*time.Minute), 60*time.Second)
	if a.recordStutter(t0.Add(26*time.Minute+5*time.Second)) || a.recordStutter(t0.Add(26*time.Minute+10*time.Second)) || a.isRUDP() {
		t.Fatal("must not promote during UDP backoff")
	}
}

func startThrottledTCPProxy(t *testing.T, targetPort uint16, chunkBytes int, chunkDelay time.Duration) (uint16, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen throttled tcp proxy: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var hits atomic.Int64
	go func() {
		for {
			cli, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				up, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", targetPort), 5*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				go func() {
					_, _ = io.Copy(up, c)
					if tc, ok := up.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				buf := make([]byte, chunkBytes)
				for {
					n, err := up.Read(buf)
					if n > 0 {
						time.Sleep(chunkDelay)
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(cli)
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port), &hits
}

func TestAutoTransportStutterPromotesToRUDPAndRecovers(t *testing.T) {
	pskB64 := "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
	psk, err := DecodePSK(pskB64)
	if err != nil {
		t.Fatalf("DecodePSK: %v", err)
	}
	tcpEcho := startTCPEcho(t)
	tcpPort, udpPort := startRustServer(t, ModeTLS, pskB64)
	// ~120 KiB/s (~0.96 Mbps) server->client throttle
	throttledPort, tcpHits := startThrottledTCPProxy(t, tcpPort, 16*1024, 130*time.Millisecond)

	cli, err := NewClient(&Config{
		ServerHost:       "127.0.0.1",
		TCPPort:          throttledPort,
		UDPPort:          udpPort,
		PSK:              psk,
		Camouflage:       ModeTLS,
		TLSSNI:           "www.example.com",
		UDPMode:          UDPNative,
		Transport:        TransportAuto,
		UpMbps:           50,
		DownMbps:         50,
		FEC:              "auto",
		MaxClockSkewSecs: 60,
		ShapingProfile:   "fast",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()
	cli.auto.cfg.bulkWindowDur = 400 * time.Millisecond
	cli.auto.cfg.bulkMinBytes = 32 * 1024
	cli.auto.cfg.bulkWinMinBytes = 16 * 1024
	cli.auto.cfg.bulkWinMinReads = 2

	// 1. Stream 1 starts on TCP (TCP-first) and triggers stutter promotion to RUDP.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c1, err := cli.DialTCP(ctx, tcpEcho)
	if err != nil {
		t.Fatalf("stream 1 dial: %v", err)
	}
	if c1.rudp != nil {
		t.Fatal("stream 1 must start on TCP")
	}
	_ = c1.SetDeadline(time.Now().Add(15 * time.Second))
	p1 := bytes.Repeat([]byte("A"), 240*1024)
	go func() {
		_, _ = c1.Write(p1)
		_ = c1.CloseWrite()
	}()
	got1, err := io.ReadAll(c1)
	_ = c1.Close()
	if err != nil || !bytes.Equal(got1, p1) {
		t.Fatalf("stream 1 len=%d err=%v", len(got1), err)
	}
	if !cli.auto.isRUDP() {
		t.Fatal("expected throttled TCP stream 1 to promote auto transport to RUDP")
	}
	hitsAfter1 := tcpHits.Load()
	if hitsAfter1 == 0 {
		t.Fatal("expected stream 1 to traverse throttled TCP proxy")
	}

	// 2. Stream 2 automatically uses RUDP with zero extra TCP proxy connections.
	c2, err := cli.DialTCP(ctx, tcpEcho)
	if err != nil {
		t.Fatalf("stream 2 dial: %v", err)
	}
	defer c2.Close()
	if c2.rudp == nil {
		t.Fatal("expected stream 2 to automatically use RUDP after promotion")
	}
	_ = c2.SetDeadline(time.Now().Add(15 * time.Second))
	p2 := bytes.Repeat([]byte("B"), 512*1024)
	go func() {
		_, _ = c2.Write(p2)
		_ = c2.CloseWrite()
	}()
	got2, err := io.ReadAll(c2)
	if err != nil || !bytes.Equal(got2, p2) {
		t.Fatalf("stream 2 len=%d err=%v", len(got2), err)
	}
	if tcpHits.Load() != hitsAfter1 {
		t.Fatalf("expected no new TCP hits after RUDP promotion: before=%d after=%d", hitsAfter1, tcpHits.Load())
	}

	// 3. When UDP is blackholed, auto backs off cleanly and keeps serving TCP.
	deadPort := reserveUDPPort(t)
	bhCli, err := NewClient(&Config{
		ServerHost:       "127.0.0.1",
		TCPPort:          tcpPort,
		UDPPort:          deadPort,
		PSK:              psk,
		Camouflage:       ModeTLS,
		TLSSNI:           "www.example.com",
		UDPMode:          UDPOverTCP,
		Transport:        TransportAuto,
		UpMbps:           20,
		DownMbps:         20,
		FEC:              "auto",
		MaxClockSkewSecs: 60,
		ShapingProfile:   "fast",
	})
	if err != nil {
		t.Fatalf("NewClient blackhole: %v", err)
	}
	defer bhCli.Close()
	t0 := time.Now()
	bhCli.auto.recordStutter(t0)
	bhCli.auto.recordStutter(t0.Add(time.Second))
	fbConn, err := bhCli.DialTCP(ctx, tcpEcho)
	if err != nil {
		t.Fatalf("blackhole auto fallback dial: %v", err)
	}
	defer fbConn.Close()
	if fbConn.rudp != nil || bhCli.auto.isRUDP() {
		t.Fatal("expected UDP-blackholed auto client to demote back to TCP")
	}
	_, _ = fbConn.Write([]byte("bh-ok"))
	_ = fbConn.CloseWrite()
	gotBH, err := io.ReadAll(fbConn)
	if err != nil || string(gotBH) != "bh-ok" {
		t.Fatalf("blackhole fallback=%q err=%v", gotBH, err)
	}
}

func TestDefaultTransportIsAuto(t *testing.T) {
	pskB64 := "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
	psk, err := DecodePSK(pskB64)
	if err != nil {
		t.Fatalf("DecodePSK: %v", err)
	}
	cli, err := NewClient(&Config{
		ServerHost: "203.0.113.10",
		TCPPort:    30443,
		PSK:        psk,
		Camouflage: ModeTLS,
		TLSSNI:     "www.example.com",
		UDPMode:    UDPAuto,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()
	if cli.cfg.Transport != TransportAuto || cli.auto == nil || cli.rudp == nil {
		t.Fatalf("expected default transport=auto with auto+rudp initialized, got %q auto=%v rudp=%v", cli.cfg.Transport, cli.auto != nil, cli.rudp != nil)
	}
	defURI := cli.cfg.EncodeURI()
	if bytes.Contains([]byte(defURI), []byte("transport=")) {
		t.Fatalf("expected default auto URI to omit transport param, got %s", defURI)
	}
	parsedDef, err := ParseURI(defURI)
	if err != nil || parsedDef.Transport != "" {
		t.Fatalf("parsed default URI transport=%q err=%v", parsedDef.Transport, err)
	}

	tcpCfg := *cli.cfg
	tcpCfg.Transport = TransportTCP
	tcpURI := tcpCfg.EncodeURI()
	if !bytes.Contains([]byte(tcpURI), []byte("transport=tcp")) {
		t.Fatalf("expected explicit TCP URI to include transport=tcp, got %s", tcpURI)
	}
	parsedTCP, err := ParseURI(tcpURI)
	if err != nil || parsedTCP.Transport != TransportTCP {
		t.Fatalf("parsed TCP URI transport=%q err=%v", parsedTCP.Transport, err)
	}

	rudpCfg := *cli.cfg
	rudpCfg.Transport = TransportRUDP
	rudpCfg.UpMbps = 25
	rudpCfg.DownMbps = 80
	rudpURI := rudpCfg.EncodeURI()
	if !bytes.Contains([]byte(rudpURI), []byte("transport=rudp")) {
		t.Fatalf("expected explicit RUDP URI to include transport=rudp, got %s", rudpURI)
	}
	parsedRUDP, err := ParseURI(rudpURI)
	if err != nil || parsedRUDP.Transport != TransportRUDP || parsedRUDP.UpMbps != 25 || parsedRUDP.DownMbps != 80 {
		t.Fatalf("parsed RUDP URI=%+v err=%v", parsedRUDP, err)
	}
}
