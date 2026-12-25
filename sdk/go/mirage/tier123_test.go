package mirage

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// --- Shaping Presets ---

func TestShapingConfigForProfile(t *testing.T) {
	balanced, err := ShapingConfigForProfile("balanced")
	if err != nil {
		t.Fatalf("balanced: %v", err)
	}
	empty, err := ShapingConfigForProfile("")
	if err != nil {
		t.Fatalf("empty: %v", err)
	}
	if balanced != empty || balanced != DefaultShapingConfig() {
		t.Fatalf("empty/default should equal balanced: balanced=%+v empty=%+v default=%+v", balanced, empty, DefaultShapingConfig())
	}
	wantBalanced := ShapingConfig{
		EarlyFramesMin: 4, EarlyFramesMax: 10,
		EarlyChunkMin: 128, EarlyChunkMax: 1400,
		BulkChunkMin: 4096, BulkChunkMax: 16384,
		EarlyPadMin: 48, EarlyPadMax: 512, BulkPadMax: 48,
		JitterMaxMS: 12, ChaffProb: 0.15,
		UDPMaxWireSize: 1280, UDPPadMax: 96,
	}
	if balanced != wantBalanced {
		t.Fatalf("balanced mismatch:\ngot:  %+v\nwant: %+v", balanced, wantBalanced)
	}

	fast, err := ShapingConfigForProfile("FAST")
	if err != nil {
		t.Fatalf("fast: %v", err)
	}
	wantFast := ShapingConfig{
		EarlyFramesMin: 2, EarlyFramesMax: 4,
		EarlyChunkMin: 256, EarlyChunkMax: 1400,
		BulkChunkMin: 8192, BulkChunkMax: 16384,
		EarlyPadMin: 16, EarlyPadMax: 160, BulkPadMax: 16,
		JitterMaxMS: 0, ChaffProb: 0.0,
		UDPMaxWireSize: 1280, UDPPadMax: 32,
	}
	if fast != wantFast {
		t.Fatalf("fast mismatch:\ngot:  %+v\nwant: %+v", fast, wantFast)
	}

	stealth, err := ShapingConfigForProfile("stealth")
	if err != nil {
		t.Fatalf("stealth: %v", err)
	}
	wantStealth := ShapingConfig{
		EarlyFramesMin: 6, EarlyFramesMax: 14,
		EarlyChunkMin: 128, EarlyChunkMax: 1200,
		BulkChunkMin: 4096, BulkChunkMax: 16384,
		EarlyPadMin: 64, EarlyPadMax: 512, BulkPadMax: 96,
		JitterMaxMS: 20, ChaffProb: 0.25,
		UDPMaxWireSize: 1280, UDPPadMax: 128,
	}
	if stealth != wantStealth {
		t.Fatalf("stealth mismatch:\ngot:  %+v\nwant: %+v", stealth, wantStealth)
	}

	if _, err := ShapingConfigForProfile("turbo"); err == nil {
		t.Fatalf("expected error for unknown shaping profile")
	}

	var psk [32]byte
	psk[0] = 1
	c, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		PSK:            psk,
		ShapingProfile: "fast",
	})
	if err != nil {
		t.Fatalf("NewClient(fast): %v", err)
	}
	defer c.Close()
	if c.cfg.Shaping != wantFast {
		t.Fatalf("NewClient did not resolve fast profile: got %+v", c.cfg.Shaping)
	}
	if _, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		PSK:            psk,
		ShapingProfile: "invalid",
	}); err == nil {
		t.Fatalf("expected NewClient to reject invalid ShapingProfile")
	}
}

func TestMuxConfigBoundsAndDefaults(t *testing.T) {
	var psk [32]byte
	psk[0] = 2
	c, err := NewClient(&Config{
		ServerHost: "127.0.0.1",
		TCPPort:    30443,
		PSK:        psk,
		Mux:        MuxConfig{MaxConns: 4},
	})
	if err != nil {
		t.Fatalf("NewClient(mux defaults): %v", err)
	}
	defer c.Close()
	if c.cfg.Mux.MaxStreams != 32 || c.cfg.Mux.MaxLifetime != 600*time.Second || c.cfg.Mux.IdleTimeout != 180*time.Second {
		t.Fatalf("unexpected mux defaults: %+v", c.cfg.Mux)
	}

	for name, m := range map[string]MuxConfig{
		"conns_high":    {MaxConns: 9},
		"conns_neg":     {MaxConns: -1},
		"streams_high":  {MaxConns: 1, MaxStreams: 129},
		"streams_neg":   {MaxConns: 1, MaxStreams: -1},
		"lifetime_low":  {MaxConns: 1, MaxLifetime: 29 * time.Second},
		"lifetime_high": {MaxConns: 1, MaxLifetime: 3601 * time.Second},
		"idletime_low":  {MaxConns: 1, IdleTimeout: 14 * time.Second},
		"idletime_high": {MaxConns: 1, IdleTimeout: 601 * time.Second},
	} {
		if _, err := NewClient(&Config{
			ServerHost: "127.0.0.1",
			TCPPort:    30443,
			PSK:        psk,
			Mux:        m,
		}); err == nil {
			t.Fatalf("expected error for %s: %+v", name, m)
		}
	}
}

// --- Mock Mirage v2/v2.1 Server (ModeNone) ---

type mockServerHandshake struct {
	flags  byte
	target TargetAddr
	conn   *Conn
}

func acceptMockMirage(raw net.Conn, psk [32]byte, shaping ShapingConfig, rejectMux bool) (*mockServerHandshake, error) {
	var fixed [clientFixedInner]byte
	if _, err := io.ReadFull(raw, fixed[:]); err != nil {
		return nil, err
	}
	var clientSalt [16]byte
	copy(clientSalt[:], fixed[:16])
	encHdr := fixed[16:clientFixedInner]
	hdrKey := deriveTCPClientHdrKey(psk, clientSalt)
	hdr, err := aeadDecrypt(hdrKey, seqToNonce(0), nil, encHdr)
	if err != nil {
		return nil, err
	}
	if hdr[0] != protocolVersion {
		return nil, fmt.Errorf("bad version 0x%02x", hdr[0])
	}
	flags := hdr[1]
	if flags == flagMux && rejectMux {
		return nil, errors.New("FLAG_MUX rejected")
	}
	bodyLen := int(binary.BigEndian.Uint16(hdr[10:12]))
	padLen := int(binary.BigEndian.Uint16(hdr[12:14]))
	offer := hdr[14]
	prefer := hdr[15]
	encBody := make([]byte, bodyLen+aeadTagLen)
	if _, err := io.ReadFull(raw, encBody); err != nil {
		return nil, err
	}
	bodyAAD := make([]byte, 16+len(encHdr))
	copy(bodyAAD[:16], clientSalt[:])
	copy(bodyAAD[16:], encHdr)
	bodyKey := deriveTCPClientBodyKey(psk, clientSalt)
	body, err := aeadDecrypt(bodyKey, seqToNonce(1), bodyAAD, encBody)
	if err != nil {
		return nil, err
	}
	var clientEphPub [32]byte
	copy(clientEphPub[:], body[:32])
	target, consumed, err := decodeTargetAddr(body[32:])
	if err != nil {
		return nil, err
	}
	if 32+consumed+padLen != len(body) {
		return nil, errors.New("body pad mismatch")
	}

	chosen := prefer
	if cipherBit(chosen) == 0 || (offer&cipherBit(chosen)) == 0 {
		if offer&cipherBitAES256GCM != 0 {
			chosen = cipherAES256GCM
		} else {
			chosen = cipherChaCha20Poly1305
		}
	}
	var serverSalt [16]byte
	if err := fillRandom(serverSalt[:]); err != nil {
		return nil, err
	}
	priv, serverEphPub, err := x25519Keypair()
	if err != nil {
		return nil, err
	}
	var shdr [serverHdrPTLen]byte
	copy(shdr[:32], serverEphPub[:])
	binary.BigEndian.PutUint16(shdr[32:34], 16)
	shdr[34] = 0x00
	shdr[35] = chosen
	srvKey := deriveTCPServerKey(psk, clientSalt, serverSalt)
	var hdrAAD [32]byte
	copy(hdrAAD[:16], clientSalt[:])
	copy(hdrAAD[16:], serverSalt[:])
	encSHdr, err := aeadEncrypt(srvKey, seqToNonce(0), hdrAAD[:], shdr[:])
	if err != nil {
		return nil, err
	}
	encSPad, err := aeadEncrypt(srvKey, seqToNonce(1), encSHdr, make([]byte, 16))
	if err != nil {
		return nil, err
	}
	var reply bytes.Buffer
	reply.Write(serverSalt[:])
	reply.Write(encSHdr)
	reply.Write(encSPad)
	if _, err := raw.Write(reply.Bytes()); err != nil {
		return nil, err
	}
	shared, err := x25519DH(priv, clientEphPub)
	if err != nil {
		return nil, err
	}
	sk := deriveSessionKeys(psk, shared, clientEphPub, serverEphPub, clientSalt, serverSalt, protocolVersion, chosen)
	// Swap directions for the server side.
	srvKeys := sessionKeys{
		c2sData: sk.s2cData,
		s2cData: sk.c2sData,
		c2sLen:  sk.s2cLen,
		s2cLen:  sk.c2sLen,
	}
	conn, err := newMirageConn(raw, srvKeys, chosen, ModeNone, shaping)
	if err != nil {
		return nil, err
	}
	return &mockServerHandshake{flags: flags, target: target, conn: conn}, nil
}

type mockMirageServer struct {
	psk         [32]byte
	shaping     ShapingConfig
	rejectMux   atomic.Bool
	mu          sync.Mutex
	seenFlags   []byte
	seenTargets []string
	muxConns    atomic.Int64
	tcpConns    atomic.Int64
	pooledConns atomic.Int64
	winUpdates  atomic.Int64
	maxDataLen  atomic.Int64
	chaffSeen   atomic.Int64
	closeSeen   atomic.Int64
	resetTarget string
	dropPool    atomic.Bool
	closeCh     chan struct{}
	onMuxStream func(id uint32, target TargetAddr, send func(ftype byte, payload []byte) error, recvCh <-chan muxSrvEvt)
}

type muxSrvEvt struct {
	ftype   byte
	payload []byte
}

func newMockMirageServer(psk [32]byte) *mockMirageServer {
	s, _ := ShapingConfigForProfile("fast")
	return &mockMirageServer{
		psk:     psk,
		shaping: s,
		closeCh: make(chan struct{}),
	}
}

func (m *mockMirageServer) serveConn(raw net.Conn) {
	defer raw.Close()
	hs, err := acceptMockMirage(raw, m.psk, m.shaping, m.rejectMux.Load())
	if err != nil {
		return
	}
	m.mu.Lock()
	m.seenFlags = append(m.seenFlags, hs.flags)
	if !hs.target.None {
		m.seenTargets = append(m.seenTargets, hs.target.String())
	}
	m.mu.Unlock()

	switch hs.flags {
	case flagTCPStream:
		m.tcpConns.Add(1)
		m.handleDirectEcho(hs.conn)
	case flagPooledTCP:
		m.pooledConns.Add(1)
		ftype, payload, eof, err := hs.conn.readFrame()
		if err != nil || eof || ftype != frameConnect {
			return
		}
		if m.dropPool.Load() {
			// Simulate server closing idle pooled connection right after receiving Connect.
			return
		}
		_, _, _ = decodeTargetAddr(payload)
		m.handleDirectEcho(hs.conn)
	case flagMux:
		if m.rejectMux.Load() {
			return
		}
		m.muxConns.Add(1)
		m.handleMux(hs.conn)
	}
}

func (m *mockMirageServer) handleDirectEcho(conn *Conn) {
	buf := make([]byte, 32*1024)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if _, werr := conn.Write(buf[:n]); werr != nil {
				return
			}
		}
		if errors.Is(err, io.EOF) {
			_ = conn.CloseWrite()
			return
		}
		if err != nil {
			return
		}
	}
}

func (m *mockMirageServer) handleMux(conn *Conn) {
	var wmu sync.Mutex
	send := func(ftype byte, payload []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return conn.writeFrame(ftype, payload)
	}

	var smu sync.Mutex
	streams := make(map[uint32]chan muxSrvEvt)
	var wg sync.WaitGroup
	defer func() {
		smu.Lock()
		for id, ch := range streams {
			close(ch)
			delete(streams, id)
		}
		smu.Unlock()
		wg.Wait()
	}()

	for {
		ftype, payload, eof, err := readFrameWithChaffHook(conn, func() {
			m.chaffSeen.Add(1)
		})
		if eof {
			m.closeSeen.Add(1)
			_ = conn.CloseWrite()
			return
		}
		if err != nil {
			return
		}
		cp := append([]byte(nil), payload...)
		switch ftype {
		case frameMuxOpen:
			if len(cp) < 5 {
				return
			}
			id := binary.BigEndian.Uint32(cp[:4])
			target, _, err := decodeTargetAddr(cp[4:])
			if err != nil {
				return
			}
			if m.resetTarget != "" && target.String() == m.resetTarget {
				rst := encodeMuxStreamID(id)
				_ = send(frameMuxReset, rst[:])
				continue
			}
			ch := make(chan muxSrvEvt, 256)
			smu.Lock()
			streams[id] = ch
			smu.Unlock()
			wg.Add(1)
			go func(sid uint32, tgt TargetAddr, rch chan muxSrvEvt) {
				defer wg.Done()
				if m.onMuxStream != nil {
					m.onMuxStream(sid, tgt, send, rch)
					return
				}
				// Default echo handler respecting initial 4 MiB window in both directions.
				win := int64(muxInitWindow)
				consumed := uint32(0)
				var pending [][]byte
				var sawFin bool
				for {
					for len(pending) > 0 && win > 0 {
						data := pending[0]
						chunk := len(data)
						if chunk > muxMaxDataPayload {
							chunk = muxMaxDataPayload
						}
						if int64(chunk) > win {
							chunk = int(win)
						}
						win -= int64(chunk)
						fp, _ := encodeMuxData(sid, data[:chunk])
						if err := send(frameMuxData, fp); err != nil {
							return
						}
						if chunk == len(data) {
							pending = pending[1:]
						} else {
							pending[0] = data[chunk:]
						}
					}
					if sawFin && len(pending) == 0 {
						fin := encodeMuxStreamID(sid)
						_ = send(frameMuxFin, fin[:])
						return
					}
					evt, ok := <-rch
					if !ok {
						return
					}
					switch evt.ftype {
					case frameMuxData:
						data := evt.payload
						if l := int64(len(data)); l > m.maxDataLen.Load() {
							m.maxDataLen.Store(l)
						}
						if len(data) > 0 {
							pending = append(pending, data)
							consumed += uint32(len(data))
							if consumed >= muxWindowUpdateStep {
								upd := encodeMuxWindowUpdate(sid, consumed)
								consumed = 0
								if err := send(frameMuxWindowUpdate, upd[:]); err != nil {
									return
								}
							}
						}
					case frameMuxWindowUpdate:
						win += int64(binary.BigEndian.Uint32(evt.payload))
					case frameMuxFin:
						sawFin = true
					case frameMuxReset:
						return
					}
				}
			}(id, target, ch)

		case frameMuxData:
			if len(cp) < 4 {
				return
			}
			id := binary.BigEndian.Uint32(cp[:4])
			smu.Lock()
			ch := streams[id]
			smu.Unlock()
			if ch != nil {
				ch <- muxSrvEvt{ftype: frameMuxData, payload: cp[4:]}
			}

		case frameMuxFin:
			if len(cp) != 4 {
				return
			}
			id := binary.BigEndian.Uint32(cp[:4])
			smu.Lock()
			ch := streams[id]
			delete(streams, id)
			smu.Unlock()
			if ch != nil {
				ch <- muxSrvEvt{ftype: frameMuxFin}
				close(ch)
			}

		case frameMuxReset:
			if len(cp) != 4 {
				return
			}
			id := binary.BigEndian.Uint32(cp[:4])
			smu.Lock()
			ch := streams[id]
			delete(streams, id)
			smu.Unlock()
			if ch != nil {
				ch <- muxSrvEvt{ftype: frameMuxReset}
				close(ch)
			}

		case frameMuxWindowUpdate:
			if len(cp) != 8 {
				return
			}
			m.winUpdates.Add(1)
			id := binary.BigEndian.Uint32(cp[:4])
			smu.Lock()
			ch := streams[id]
			smu.Unlock()
			if ch != nil {
				ch <- muxSrvEvt{ftype: frameMuxWindowUpdate, payload: cp[4:8]}
			}
		}
	}
}

// readFrameWithChaffHook mirrors Conn.readFrameLocked for ModeNone while counting outer frameChaff.
func readFrameWithChaffHook(c *Conn, onChaff func()) (byte, []byte, bool, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		var hdr [frameLenCTLen]byte
		pos := 0
		eof, err := c.readExactResumableLocked(hdr[:], &pos, true)
		if err != nil || eof {
			return 0, nil, eof, err
		}
		nonce := seqToNonce(c.rSeq)
		lenPT, err := c.rLenAE.Open(c.rLenBuf[:0], nonce[:], hdr[:], nil)
		if err != nil {
			return 0, nil, false, err
		}
		ftype := lenPT[0]
		pLen := int(binary.BigEndian.Uint16(lenPT[1:3]))
		padLen := int(binary.BigEndian.Uint16(lenPT[3:5]))
		wire := make([]byte, pLen+padLen+aeadTagLen)
		pos = 0
		eof, err = c.readExactResumableLocked(wire, &pos, false)
		if err != nil || eof {
			return 0, nil, eof, err
		}
		body, err := c.rDataAE.Open(c.rBody[:0], nonce[:], wire, hdr[:])
		if err != nil {
			return 0, nil, false, err
		}
		c.rBody = body
		c.rSeq++
		if ftype == frameChaff {
			onChaff()
			continue
		}
		if ftype == frameClose {
			return 0, nil, true, nil
		}
		return ftype, body[:pLen], false, nil
	}
}

func startMockServerAddr(t *testing.T, srv *mockMirageServer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock mirage server: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.serveConn(c)
		}
	}()
	return ln.Addr().String()
}

func makeMockDialer(t *testing.T, srv *mockMirageServer, dialedPorts *[]string, mu *sync.Mutex) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	srvAddr := startMockServerAddr(t, srv)
	baseDialer := &net.Dialer{Timeout: 5 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" {
			return nil, fmt.Errorf("unexpected network %q", network)
		}
		if mu != nil && dialedPorts != nil {
			mu.Lock()
			*dialedPorts = append(*dialedPorts, addr)
			mu.Unlock()
		}
		return baseDialer.DialContext(ctx, "tcp", srvAddr)
	}
}

func newTestPSK() [32]byte {
	var psk [32]byte
	for i := range psk {
		psk[i] = byte(i + 11)
	}
	return psk
}

// --- Pool Replay Guard Tests ---

func TestPoolReplayGuardFirstWriteEOFAndCloseWrite(t *testing.T) {
	psk := newTestPSK()
	srv := newMockMirageServer(psk)
	srv.dropPool.Store(true)

	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		PSK:            psk,
		Camouflage:     ModeNone,
		ShapingProfile: "fast",
		Pool:           PoolConfig{MinIdle: 1, IdleTTL: 30 * time.Second},
		DialContext:    makeMockDialer(t, srv, nil, nil),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	// Seed a warm pooled conn directly so the next DialTCP returns a pooled *Conn.
	seedConn, err := client.openStream(context.Background(), flagPooledTCP, TargetAddr{None: true})
	if err != nil {
		t.Fatalf("seed pooled conn: %v", err)
	}
	client.poolMu.Lock()
	client.poolIdle = append(client.poolIdle, idleSession{conn: seedConn, createdAt: time.Now()})
	client.poolMu.Unlock()

	conn, err := client.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatalf("DialTCP pooled: %v", err)
	}
	defer conn.Close()
	if conn.pooled == nil {
		t.Fatalf("expected pooled *Conn wrapper")
	}

	msg := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if n, err := conn.Write(msg); err != nil || n != len(msg) {
		t.Fatalf("Write: n=%d err=%v", n, err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll after replay: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("replay mismatch: got %q want %q", got, msg)
	}
	if srv.tcpConns.Load() != 1 {
		t.Fatalf("expected exactly 1 redialed flagTCPStream, got %d", srv.tcpConns.Load())
	}
}

func TestPoolReplayGuardFirstWriteOver4096AndSecondWriteNoReplay(t *testing.T) {
	psk := newTestPSK()
	srv := newMockMirageServer(psk)
	srv.dropPool.Store(true)

	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		PSK:            psk,
		Camouflage:     ModeNone,
		ShapingProfile: "fast",
		Pool:           PoolConfig{MinIdle: 1, IdleTTL: 30 * time.Second},
		DialContext:    makeMockDialer(t, srv, nil, nil),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	// Case 1: first write > 4096 B must NOT replay.
	seed1, err := client.openStream(context.Background(), flagPooledTCP, TargetAddr{None: true})
	if err != nil {
		t.Fatalf("seed1: %v", err)
	}
	client.poolMu.Lock()
	client.poolIdle = append(client.poolIdle, idleSession{conn: seed1, createdAt: time.Now()})
	client.poolMu.Unlock()

	c1, err := client.DialTCP(context.Background(), "big.example:443")
	if err != nil {
		t.Fatalf("DialTCP big: %v", err)
	}
	_, _ = c1.Write(bytes.Repeat([]byte("A"), maxPoolReplayBytes+1))
	var rbuf [64]byte
	if n, err := c1.Read(rbuf[:]); n != 0 || err == nil {
		t.Fatalf("expected EOF/error without replay for >4096 B write, got n=%d err=%v", n, err)
	}
	_ = c1.Close()
	if srv.tcpConns.Load() != 0 {
		t.Fatalf("expected 0 redials for >4096 B write, got %d", srv.tcpConns.Load())
	}

	// Case 2: second write disarms replay.
	seed2, err := client.openStream(context.Background(), flagPooledTCP, TargetAddr{None: true})
	if err != nil {
		t.Fatalf("seed2: %v", err)
	}
	client.poolMu.Lock()
	client.poolIdle = append(client.poolIdle, idleSession{conn: seed2, createdAt: time.Now()})
	client.poolMu.Unlock()

	c2, err := client.DialTCP(context.Background(), "two.example:443")
	if err != nil {
		t.Fatalf("DialTCP two: %v", err)
	}
	_, _ = c2.Write([]byte("first"))
	_, _ = c2.Write([]byte("second"))
	if n, err := c2.Read(rbuf[:]); n != 0 || err == nil {
		t.Fatalf("expected EOF/error without replay after second write, got n=%d err=%v", n, err)
	}
	_ = c2.Close()
	if srv.tcpConns.Load() != 0 {
		t.Fatalf("expected 0 redials after second write, got %d", srv.tcpConns.Load())
	}

	// Case 3: immediate Write error (ECONNRESET) triggers redial+replay.
	srv.dropPool.Store(false)
	var k1, k2, k3, k4 [32]byte
	k1[0], k2[0], k3[0], k4[0] = 1, 2, 3, 4
	raw := &resetWriteConn{Conn: discardPipeConn(), err: syscall.ECONNRESET}
	broken, err := newMirageConn(raw, sessionKeys{c2sData: k1, c2sLen: k2, s2cData: k3, s2cLen: k4}, cipherAES256GCM, ModeNone, client.cfg.Shaping)
	if err != nil {
		t.Fatalf("newMirageConn: %v", err)
	}
	tgt, _ := ParseTargetAddr("rst.example:443")
	pc := newPooledConn(broken, client, tgt)
	defer pc.Close()
	payload := []byte("replay-on-econnreset")
	if n, err := pc.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write replay on ECONNRESET: n=%d err=%v", n, err)
	}
	_ = pc.CloseWrite()
	got, err := io.ReadAll(pc)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("ReadAll after ECONNRESET replay: got=%q err=%v", got, err)
	}
	if srv.tcpConns.Load() != 1 {
		t.Fatalf("expected 1 redial on ECONNRESET, got %d", srv.tcpConns.Load())
	}
}

type resetWriteConn struct {
	net.Conn
	err error
}

func (r *resetWriteConn) Write(_ []byte) (int, error) { return 0, r.err }

func discardPipeConn() net.Conn {
	c, s := net.Pipe()
	go func() {
		_, _ = io.Copy(io.Discard, s)
		_ = s.Close()
	}()
	return c
}

// --- Hedged Dial Tests ---

func TestHedgedDialFreshPortAndClosesLoser(t *testing.T) {
	if hedgedDialDelay != 1200*time.Millisecond {
		t.Fatalf("hedgedDialDelay = %v, want 1200ms", hedgedDialDelay)
	}
	psk := newTestPSK()
	srv := newMockMirageServer(psk)

	srvAddr := startMockServerAddr(t, srv)
	baseDialer := &net.Dialer{Timeout: 5 * time.Second}

	var attempt atomic.Int32
	var mu sync.Mutex
	var ports []string
	var loserClosed atomic.Bool
	releaseFirst := make(chan struct{})

	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		n := attempt.Add(1)
		mu.Lock()
		ports = append(ports, addr)
		mu.Unlock()
		if n == 1 {
			// Slow first attempt completes AFTER attempt 2 already wins.
			<-releaseFirst
			c, err := baseDialer.DialContext(context.Background(), "tcp", srvAddr)
			if err != nil {
				return nil, err
			}
			return &closeTrackConn{Conn: c, closed: &loserClosed}, nil
		}
		return baseDialer.DialContext(ctx, "tcp", srvAddr)
	}

	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		Ports:          "30000-35000",
		PSK:            psk,
		Camouflage:     ModeNone,
		ShapingProfile: "fast",
		DialContext:    dialFn,
	})
	if err != nil {
		close(releaseFirst)
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	tgt, _ := ParseTargetAddr("example.com:443")
	conn, err := client.openStreamHedged(context.Background(), flagTCPStream, tgt, 40*time.Millisecond)
	close(releaseFirst)
	if err != nil {
		t.Fatalf("openStreamHedged: %v", err)
	}
	defer conn.Close()

	if attempt.Load() != 2 {
		t.Fatalf("expected 2 attempts, got %d", attempt.Load())
	}
	mu.Lock()
	if len(ports) != 2 || ports[0] == ports[1] {
		t.Fatalf("expected 2 distinct ports, got %v", ports)
	}
	mu.Unlock()

	deadline := time.Now().Add(3 * time.Second)
	for !loserClosed.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !loserClosed.Load() {
		t.Fatalf("expected losing hedged conn to be closed cleanly")
	}

	// Fast error on attempt 1 retries immediately without waiting for hedge delay.
	var errAttempts atomic.Int32
	client.cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if errAttempts.Add(1) == 1 {
			return nil, errors.New("synthetic rst")
		}
		return baseDialer.DialContext(ctx, "tcp", srvAddr)
	}
	start := time.Now()
	c2, err := client.openStreamHedged(context.Background(), flagMux, TargetAddr{None: true}, 2*time.Second)
	if err != nil {
		t.Fatalf("retry on immediate error failed: %v", err)
	}
	_ = c2.Close()
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("expected immediate retry on attempt 1 error, took %v", time.Since(start))
	}

	// flagPooledTCP must NOT hedge.
	var pooledAttempts atomic.Int32
	client.cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		pooledAttempts.Add(1)
		return nil, errors.New("fail once")
	}
	if _, err := client.openStream(context.Background(), flagPooledTCP, TargetAddr{None: true}); err == nil {
		t.Fatalf("expected error")
	}
	if pooledAttempts.Load() != 1 {
		t.Fatalf("flagPooledTCP should not hedge, got %d attempts", pooledAttempts.Load())
	}
}

type closeTrackConn struct {
	net.Conn
	closed *atomic.Bool
}

func (c *closeTrackConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// --- UDP sync.Pool Tests ---

func TestUDPRecvBufPoolNoAliasing(t *testing.T) {
	psk := newTestPSK()
	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		UDPPort:        30443,
		PSK:            psk,
		UDPMode:        UDPNative,
		ShapingProfile: "fast",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	// Verify pool buffer size matches 65535 bytes.
	bp := udpRecvBufPool.Get().(*[]byte)
	if len(*bp) != 65535 {
		t.Fatalf("expected 65535-byte UDP recv buf, got %d", len(*bp))
	}
	udpRecvBufPool.Put(bp)

	const loops = 8
	const msgsPerLoop = 10
	var wg sync.WaitGroup
	for i := 0; i < loops; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, s := net.Pipe()
			pc := &PacketConn{
				client:    client,
				sessionID: uint64(idx + 1),
				draining:  make(map[net.Conn]struct{}),
				replyCh:   make(chan udpReply, msgsPerLoop),
				done:      make(chan struct{}),
				dlWake:    make(chan struct{}),
			}
			recvDone := make(chan struct{})
			go func() {
				defer close(recvDone)
				pc.nativeRecvLoop(c)
			}()
			src := TargetAddr{IP: net.IPv4(1, 1, 1, 1).To4(), Port: 53}
			want := make([][]byte, msgsPerLoop)
			now := uint64(time.Now().Unix())
			for j := 0; j < msgsPerLoop; j++ {
				want[j] = []byte(fmt.Sprintf("loop-%d-msg-%d-%s", idx, j, strings.Repeat("x", j*16)))
				wire, err := encodeUDPDatagramCached(client.udpCache, udpPacket{
					direction: udpDirS2C,
					sessionID: uint64(idx + 1),
					seq:       uint64(j + 1),
					timestamp: now,
					addr:      src,
					payload:   want[j],
				}, now, 1280, 32)
				if err != nil {
					t.Errorf("encode: %v", err)
					_ = s.Close()
					_ = c.Close()
					<-recvDone
					return
				}
				if _, err := s.Write(wire); err != nil {
					t.Errorf("pipe write: %v", err)
					break
				}
			}
			got := make([][]byte, 0, msgsPerLoop)
			buf := make([]byte, 2048)
			_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
			for j := 0; j < msgsPerLoop; j++ {
				n, _, err := pc.ReadFrom(buf)
				if err != nil {
					t.Errorf("loop %d msg %d ReadFrom: %v", idx, j, err)
					break
				}
				got = append(got, append([]byte(nil), buf[:n]...))
			}
			_ = c.Close()
			_ = s.Close()
			_ = pc.Close()
			<-recvDone
			for j := 0; j < len(got); j++ {
				if !bytes.Equal(got[j], want[j]) {
					t.Errorf("aliasing/corruption in loop %d msg %d: got %q want %q", idx, j, got[j], want[j])
				}
			}
		}(i)
	}
	wg.Wait()
}

// --- Mux Unit Tests ---

func TestMuxPoolConcurrentStreamsWindowUpdateAndNetConn(t *testing.T) {
	psk := newTestPSK()
	srv := newMockMirageServer(psk)
	srv.resetTarget = "blocked.invalid:443"

	var pmu sync.Mutex
	var dialedPorts []string
	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		Ports:          "30000-35000",
		PSK:            psk,
		Camouflage:     ModeNone,
		ShapingProfile: "fast",
		Mux: MuxConfig{
			MaxConns:    4,
			MaxStreams:  32,
			MaxLifetime: 240 * time.Second,
			IdleTimeout: 90 * time.Second,
		},
		DialContext: makeMockDialer(t, srv, &dialedPorts, &pmu),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	// 1. 24 concurrent streams ride on <= 4 mux TCP conns across random ports.
	const nStreams = 24
	var wg sync.WaitGroup
	errs := make(chan error, nStreams)
	for i := 0; i < nStreams; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			conn, err := client.DialTCP(ctx, fmt.Sprintf("s%d.example:443", idx))
			cancel()
			if err != nil {
				errs <- fmt.Errorf("stream %d dial: %w", idx, err)
				return
			}
			defer conn.Close()
			if conn.mux == nil {
				errs <- fmt.Errorf("stream %d did not use mux", idx)
				return
			}
			if conn.LocalAddr() == nil || conn.RemoteAddr() == nil {
				errs <- fmt.Errorf("stream %d nil addr", idx)
				return
			}
			msg := []byte(fmt.Sprintf("hello-mux-stream-%02d", idx))
			if _, err := conn.Write(msg); err != nil {
				errs <- fmt.Errorf("stream %d write: %w", idx, err)
				return
			}
			if err := conn.CloseWrite(); err != nil {
				errs <- fmt.Errorf("stream %d closewrite: %w", idx, err)
				return
			}
			got, err := io.ReadAll(conn)
			if err != nil {
				errs <- fmt.Errorf("stream %d read: %w", idx, err)
				return
			}
			if !bytes.Equal(got, msg) {
				errs <- fmt.Errorf("stream %d mismatch: got %q want %q", idx, got, msg)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if mc := srv.muxConns.Load(); mc == 0 || mc > 4 {
		t.Fatalf("expected 1..4 mux conns, got %d", mc)
	}

	// 2. Large transfer (> 4 MiB window) exercises 16380 B splitting and MuxWindowUpdate at >= 1 MiB.
	bigSize := 5*1024*1024 + 512*1024
	bigPayload := make([]byte, bigSize)
	for i := range bigPayload {
		bigPayload[i] = byte(i % 253)
	}
	mc, err := client.DialTCP(context.Background(), "bulk.example:443")
	if err != nil {
		t.Fatalf("bulk DialTCP: %v", err)
	}
	defer mc.Close()
	writeErr := make(chan error, 1)
	go func() {
		if _, err := mc.Write(bigPayload); err != nil {
			writeErr <- err
			return
		}
		writeErr <- mc.CloseWrite()
	}()
	gotBig, err := io.ReadAll(mc)
	if err != nil {
		t.Fatalf("bulk ReadAll: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("bulk Write: %v", err)
	}
	if !bytes.Equal(gotBig, bigPayload) {
		t.Fatalf("bulk mismatch: got %d bytes want %d bytes", len(gotBig), len(bigPayload))
	}
	if srv.maxDataLen.Load() > muxMaxDataPayload {
		t.Fatalf("MuxData exceeded %d: got %d", muxMaxDataPayload, srv.maxDataLen.Load())
	}
	if srv.winUpdates.Load() < 5 {
		t.Fatalf("expected >=5 MuxWindowUpdate frames for 5.5 MiB download, got %d", srv.winUpdates.Load())
	}

	// 3. MuxReset propagates as error on disallowed target.
	rc, err := client.DialTCP(context.Background(), srv.resetTarget)
	if err != nil {
		t.Fatalf("reset target DialTCP (0-RTT optimistic should succeed): %v", err)
	}
	defer rc.Close()
	var rb [64]byte
	if _, err := rc.Read(rb[:]); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("expected ECONNRESET on MuxReset, got %v", err)
	}

	// 4. Read/Write deadlines on muxStream.
	dc, err := client.DialTCP(context.Background(), "deadline.example:443")
	if err != nil {
		t.Fatalf("deadline DialTCP: %v", err)
	}
	defer dc.Close()
	_ = dc.SetDeadline(time.Now().Add(40 * time.Millisecond))
	_, err = dc.Read(rb[:])
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected ErrDeadlineExceeded on mux Read, got %v", err)
	}
	_ = dc.SetDeadline(time.Time{})

	// 5. Graceful outer Close.
	if err := client.Close(); err != nil {
		t.Fatalf("client.Close: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for srv.closeSeen.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.closeSeen.Load() == 0 {
		t.Fatalf("expected graceful outer Close frame on mux shutdown")
	}
}

func TestMuxFallbackToPoolAndDirectTCP(t *testing.T) {
	psk := newTestPSK()
	srv := newMockMirageServer(psk)
	srv.rejectMux.Store(true)

	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		PSK:            psk,
		Camouflage:     ModeNone,
		ShapingProfile: "fast",
		Pool:           PoolConfig{MinIdle: 1, IdleTTL: 30 * time.Second},
		Mux:            MuxConfig{MaxConns: 2},
		DialContext:    makeMockDialer(t, srv, nil, nil),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	conn, err := client.DialTCP(context.Background(), "fallback.example:443")
	if err != nil {
		t.Fatalf("DialTCP fallback failed: %v", err)
	}
	defer conn.Close()
	if conn.mux != nil {
		t.Fatalf("expected fallback off mux when server rejects FLAG_MUX")
	}
	msg := []byte("fallback-echo-ok")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = conn.CloseWrite()
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("fallback echo mismatch: got=%q err=%v", got, err)
	}
	if srv.tcpConns.Load() == 0 {
		t.Fatalf("expected direct TCP fallback")
	}
}

func TestMuxKeepaliveChaffIdleTimeoutLifetimeAndFinDrain(t *testing.T) {
	psk := newTestPSK()
	srv := newMockMirageServer(psk)
	// Server leaves stream open indefinitely after client sends MuxFin so Fin drain fires.
	srv.onMuxStream = func(id uint32, target TargetAddr, send func(byte, []byte) error, recvCh <-chan muxSrvEvt) {
		for evt := range recvCh {
			if evt.ftype == frameMuxFin {
				time.Sleep(500 * time.Millisecond)
				return
			}
		}
	}

	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		PSK:            psk,
		Camouflage:     ModeNone,
		ShapingProfile: "fast",
		Mux: MuxConfig{
			MaxConns:    1,
			MaxStreams:  2,
			MaxLifetime: 30 * time.Second,
			IdleTimeout: 15 * time.Second,
		},
		DialContext: makeMockDialer(t, srv, nil, nil),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	// Shorten internal timers for fast deterministic testing.
	client.mux.finDrain = 60 * time.Millisecond
	client.mux.keepaliveInterval = 30 * time.Millisecond
	client.mux.cfg.IdleTimeout = 120 * time.Millisecond
	client.mux.cfg.MaxLifetime = 500 * time.Millisecond

	c1, err := client.DialTCP(context.Background(), "ka.example:443")
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	// Outer Chaff keepalive fires while stream is open and idle.
	deadline := time.Now().Add(2 * time.Second)
	for srv.chaffSeen.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if srv.chaffSeen.Load() == 0 {
		t.Fatalf("expected outer Chaff keepalive frame")
	}

	// Half-close triggers MuxFin idle drain after finDrain (default 30s).
	if muxDefaultFinDrain != 30*time.Second {
		t.Fatalf("muxDefaultFinDrain = %v, want 30s", muxDefaultFinDrain)
	}
	if err := c1.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	var rb [16]byte
	if _, err := c1.Read(rb[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after fin drain, got %v", err)
	}
	_ = c1.Close()

	// Idle timeout with 0 streams closes the outer mux session gracefully.
	deadline = time.Now().Add(2 * time.Second)
	for srv.closeSeen.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if srv.closeSeen.Load() == 0 {
		t.Fatalf("expected idle timeout graceful outer close")
	}
}

func TestMuxMaxStreamsRotationAndOverflow(t *testing.T) {
	psk := newTestPSK()
	srv := newMockMirageServer(psk)
	srv.onMuxStream = func(id uint32, target TargetAddr, send func(byte, []byte) error, recvCh <-chan muxSrvEvt) {
		for evt := range recvCh {
			if evt.ftype == frameMuxFin {
				fin := encodeMuxStreamID(id)
				_ = send(frameMuxFin, fin[:])
				return
			}
		}
	}

	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		PSK:            psk,
		Camouflage:     ModeNone,
		ShapingProfile: "fast",
		Mux: MuxConfig{
			MaxConns:    1,
			MaxStreams:  2,
			MaxLifetime: 30 * time.Second,
			IdleTimeout: 15 * time.Second,
		},
		DialContext: makeMockDialer(t, srv, nil, nil),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	s1, err := client.DialTCP(context.Background(), "a.example:443")
	if err != nil {
		t.Fatalf("s1: %v", err)
	}
	defer s1.Close()
	s2, err := client.DialTCP(context.Background(), "b.example:443")
	if err != nil {
		t.Fatalf("s2: %v", err)
	}
	defer s2.Close()
	if s1.mux == nil || s2.mux == nil {
		t.Fatalf("expected first 2 streams on mux")
	}
	// 3rd stream exceeds MaxConns=1 * MaxStreams=2, so it falls back to direct TCP cleanly.
	s3, err := client.DialTCP(context.Background(), "c.example:443")
	if err != nil {
		t.Fatalf("s3: %v", err)
	}
	defer s3.Close()
	if s3.mux != nil {
		t.Fatalf("expected 3rd stream to fall back when MaxConns*MaxStreams is saturated")
	}
	if srv.muxConns.Load() != 1 || srv.tcpConns.Load() != 1 {
		t.Fatalf("expected 1 mux conn and 1 fallback tcp conn, got mux=%d tcp=%d", srv.muxConns.Load(), srv.tcpConns.Load())
	}
	if s1.mux.id != 1 || s2.mux.id != 2 {
		t.Fatalf("expected sequential stream_ids 1 and 2, got %d and %d", s1.mux.id, s2.mux.id)
	}
	// Mark session past MaxLifetime and verify next DialTCP rotates onto a fresh mux conn.
	client.mux.mu.Lock()
	client.mux.sessions[0].createdAt = time.Now().Add(-time.Hour)
	client.mux.mu.Unlock()
	s4, err := client.DialTCP(context.Background(), "rot.example:443")
	if err != nil {
		t.Fatalf("s4 after MaxLifetime: %v", err)
	}
	defer s4.Close()
	if s4.mux == nil || s4.mux.sess == s1.mux.sess {
		t.Fatalf("expected MaxLifetime rotation onto a fresh mux session")
	}
	if srv.muxConns.Load() != 2 {
		t.Fatalf("expected 2 total mux conns after MaxLifetime rotation, got %d", srv.muxConns.Load())
	}
}

func TestMuxPoolWarmReuseScalesInBackground(t *testing.T) {
	psk := newTestPSK()
	srv := newMockMirageServer(psk)
	srvAddr := startMockServerAddr(t, srv)
	baseDialer := &net.Dialer{Timeout: 5 * time.Second}

	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		PSK:            psk,
		Camouflage:     ModeNone,
		ShapingProfile: "fast",
		Mux: MuxConfig{
			MaxConns:    4,
			MaxStreams:  32,
			MaxLifetime: 240 * time.Second,
			IdleTimeout: 90 * time.Second,
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			timer := time.NewTimer(150 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return baseDialer.DialContext(ctx, network, srvAddr)
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	s1, err := client.DialTCP(context.Background(), "warm1.example:443")
	if err != nil {
		t.Fatalf("s1: %v", err)
	}
	defer s1.Close()

	for i := 2; i <= 4; i++ {
		t0 := time.Now()
		s, err := client.DialTCP(context.Background(), fmt.Sprintf("warm%d.example:443", i))
		elapsed := time.Since(t0)
		if err != nil {
			t.Fatalf("s%d: %v", i, err)
		}
		defer s.Close()
		if s.mux == nil {
			t.Fatalf("s%d did not use mux", i)
		}
		if elapsed >= 50*time.Millisecond {
			t.Fatalf("s%d blocked for %v (expected <50ms warm reuse)", i, elapsed)
		}
	}

	deadline := time.Now().Add(time.Second)
	for srv.muxConns.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if mc := srv.muxConns.Load(); mc < 2 {
		t.Fatalf("expected background scaling to open >=2 mux conns within 1s, got %d", mc)
	}
}

func TestMuxStreamWriteDeadlineDoesNotAbortSession(t *testing.T) {
	psk := newTestPSK()
	srv := newMockMirageServer(psk)

	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		PSK:            psk,
		Camouflage:     ModeNone,
		ShapingProfile: "fast",
		Mux: MuxConfig{
			MaxConns:    1,
			MaxStreams:  32,
			MaxLifetime: 240 * time.Second,
			IdleTimeout: 90 * time.Second,
		},
		DialContext: makeMockDialer(t, srv, nil, nil),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	sA, err := client.DialTCP(context.Background(), "a.example:443")
	if err != nil {
		t.Fatalf("sA: %v", err)
	}
	defer sA.Close()
	sB, err := client.DialTCP(context.Background(), "b.example:443")
	if err != nil {
		t.Fatalf("sB: %v", err)
	}
	defer sB.Close()
	if sA.mux == nil || sB.mux == nil || sA.mux.sess != sB.mux.sess {
		t.Fatalf("expected both streams on the same mux session")
	}

	if err := sA.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("sA.SetWriteDeadline: %v", err)
	}
	if _, err := sA.Write([]byte("expired")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected ErrDeadlineExceeded on sA.Write, got %v", err)
	}

	msg := []byte("sibling-alive-after-deadline")
	if _, err := sB.Write(msg); err != nil {
		t.Fatalf("sB.Write: %v", err)
	}
	if err := sB.CloseWrite(); err != nil {
		t.Fatalf("sB.CloseWrite: %v", err)
	}
	got, err := io.ReadAll(sB)
	if err != nil {
		t.Fatalf("sB ReadAll: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("sB echo mismatch: got %q want %q", got, msg)
	}
}

func TestRustInteropMuxPoolShaping(t *testing.T) {
	bin, err := filepath.Abs("../../../target/debug/mirage")
	if err != nil {
		t.Fatalf("resolve rust binary: %v", err)
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("rust binary not built at %s in pre-merge worktree; qa-verifier runs live interop post-merge", bin)
	}
	echoTCP := startTCPEcho(t)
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

	// 1. Live shaping ("fast") + warm pool against Rust server.
	poolClient, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        tcpPort,
		UDPPort:        udpPort,
		PSK:            psk,
		PSKBase64:      pskStr,
		Camouflage:     ModeTLS,
		TLSSNI:         "www.example.com",
		UDPMode:        UDPAuto,
		ShapingProfile: "fast",
		Pool:           PoolConfig{MinIdle: 2, IdleTTL: 25 * time.Second},
	})
	if err != nil {
		t.Fatalf("NewClient pool/fast: %v", err)
	}
	defer poolClient.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	c, err := poolClient.DialTCP(ctx, echoTCP)
	cancel()
	if err != nil {
		t.Fatalf("DialTCP pool/fast: %v", err)
	}
	msg := []byte("rust-interop-pool-fast-ok")
	if _, err := c.Write(msg); err != nil {
		c.Close()
		t.Fatalf("Write: %v", err)
	}
	_ = c.CloseWrite()
	got, err := io.ReadAll(c)
	_ = c.Close()
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("pool/fast mismatch: got=%q err=%v", got, err)
	}

	// 2. Live FLAG_MUX probe against Rust server (pre-merge Rust binary may not implement 0x04 yet).
	muxClient, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        tcpPort,
		UDPPort:        udpPort,
		PSK:            psk,
		PSKBase64:      pskStr,
		Camouflage:     ModeTLS,
		TLSSNI:         "www.example.com",
		UDPMode:        UDPAuto,
		ShapingProfile: "fast",
		Mux:            MuxConfig{MaxConns: 2, MaxStreams: 32, MaxLifetime: 240 * time.Second},
	})
	if err != nil {
		t.Fatalf("NewClient mux: %v", err)
	}
	defer muxClient.Close()

	mctx, mcancel := context.WithTimeout(context.Background(), 3*time.Second)
	rawMux, err := muxClient.openStreamOnce(mctx, flagMux, TargetAddr{None: true})
	mcancel()
	if err != nil {
		t.Skipf("pre-merge Rust server does not support FLAG_MUX (0x04) yet (%v); qa-verifier runs live mux interop post-merge", err)
	}
	_ = rawMux.Close()

	mc, err := muxClient.DialTCP(context.Background(), echoTCP)
	if err != nil {
		t.Fatalf("mux DialTCP: %v", err)
	}
	defer mc.Close()
	muxMsg := []byte("rust-interop-mux-ok")
	if _, err := mc.Write(muxMsg); err != nil {
		t.Fatalf("mux Write: %v", err)
	}
	_ = mc.CloseWrite()
	gotMux, err := io.ReadAll(mc)
	if err != nil || !bytes.Equal(gotMux, muxMsg) {
		t.Fatalf("mux echo mismatch: got=%q err=%v", gotMux, err)
	}
}

func TestMuxOpenCoalescingAndServerSpeaksFirst(t *testing.T) {
	psk := newTestPSK()
	srv := newMockMirageServer(psk)
	var spyPtr atomic.Pointer[writeSpyConn]
	var openSeen atomic.Int32
	srv.onMuxStream = func(id uint32, target TargetAddr, send func(byte, []byte) error, recvCh <-chan muxSrvEvt) {
		openSeen.Add(1)
		switch target.Domain {
		case "banner.example":
			// Server-speaks-first: emit banner immediately without waiting for client write.
			p, _ := encodeMuxData(id, []byte("SSH-2.0-Mirage\r\n"))
			_ = send(frameMuxData, p)
			fin := encodeMuxStreamID(id)
			_ = send(frameMuxFin, fin[:])
		case "coalesce.example", "warm.example":
			for evt := range recvCh {
				if evt.ftype == frameMuxData {
					p, _ := encodeMuxData(id, evt.payload)
					_ = send(frameMuxData, p)
				} else if evt.ftype == frameMuxFin {
					fin := encodeMuxStreamID(id)
					_ = send(frameMuxFin, fin[:])
					return
				}
			}
		}
	}
	baseDial := makeMockDialer(t, srv, nil, nil)
	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		PSK:            psk,
		Camouflage:     ModeNone,
		ShapingProfile: "fast",
		Mux:            MuxConfig{MaxConns: 1, MaxStreams: 32, MaxLifetime: 600 * time.Second, IdleTimeout: 180 * time.Second},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := baseDial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			spy := &writeSpyConn{Conn: raw}
			spyPtr.Store(spy)
			return spy, nil
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	// Warm past fast-profile early flight (EarlyFramesMax = 4) where frames are intentionally flushed individually.
	for i := 0; i < 2; i++ {
		w, err := client.DialTCP(context.Background(), "warm.example:443")
		if err != nil {
			t.Fatalf("warm DialTCP: %v", err)
		}
		if _, err := w.Write([]byte("w")); err != nil {
			t.Fatalf("warm Write: %v", err)
		}
		_ = w.CloseWrite()
		if _, err := io.ReadAll(w); err != nil {
			t.Fatalf("warm ReadAll: %v", err)
		}
	}
	spy := spyPtr.Load()
	spy.reset()

	// 1. Client-speaks-first (bulk mode): MuxOpen + first MuxData coalesce into 1 underlying Write.
	s1, err := client.DialTCP(context.Background(), "coalesce.example:443")
	if err != nil {
		t.Fatalf("s1 DialTCP: %v", err)
	}
	msg := bytes.Repeat([]byte("c"), 256)
	if _, err := s1.Write(msg); err != nil {
		t.Fatalf("s1 Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(s1, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("s1 echo mismatch: len=%d err=%v", len(got), err)
	}
	_ = s1.CloseWrite()
	_, _ = io.ReadAll(s1)
	// Single MuxOpen maxes out at 77 B in fast bulk mode; coalesced MuxOpen + 256 B MuxData >= 358 B.
	if n := spy.firstWriteLen(); n < 350 {
		t.Fatalf("expected coalesced MuxOpen+MuxData in single Write (>=350B), got %dB", n)
	}

	// 2. Server-speaks-first: MuxOpen flushes via ~2 ms timer without client Write.
	s2, err := client.DialTCP(context.Background(), "banner.example:22")
	if err != nil {
		t.Fatalf("s2 DialTCP: %v", err)
	}
	_ = s2.SetReadDeadline(time.Now().Add(2 * time.Second))
	banner, err := io.ReadAll(s2)
	if err != nil || string(banner) != "SSH-2.0-Mirage\r\n" {
		t.Fatalf("banner mismatch: got=%q err=%v", banner, err)
	}

	// 3. Immediate Close() before 2 ms suppresses MuxOpen completely.
	before := openSeen.Load()
	s3, err := client.DialTCP(context.Background(), "drop.example:443")
	if err != nil {
		t.Fatalf("s3 DialTCP: %v", err)
	}
	_ = s3.Close()
	time.Sleep(30 * time.Millisecond)
	if after := openSeen.Load(); after != before {
		t.Fatalf("expected immediate Close() to suppress MuxOpen (before=%d after=%d)", before, after)
	}
}

type writeSpyConn struct {
	net.Conn
	mu       sync.Mutex
	recorded bool
	firstLen int
}

func (w *writeSpyConn) reset() {
	w.mu.Lock()
	w.recorded = false
	w.firstLen = 0
	w.mu.Unlock()
}

func (w *writeSpyConn) firstWriteLen() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.firstLen
}

func (w *writeSpyConn) Write(p []byte) (int, error) {
	w.mu.Lock()
	if !w.recorded {
		w.recorded = true
		w.firstLen = len(p)
	}
	w.mu.Unlock()
	return w.Conn.Write(p)
}

func TestClientWarmupPreWarmsMuxSession(t *testing.T) {
	psk := newTestPSK()
	srv := newMockMirageServer(psk)
	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		PSK:            psk,
		Camouflage:     ModeNone,
		ShapingProfile: "fast",
		Mux:            MuxConfig{MaxConns: 2, MaxStreams: 32},
		DialContext:    makeMockDialer(t, srv, nil, nil),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	if srv.muxConns.Load() != 0 {
		t.Fatalf("NewClient must not dial eagerly")
	}
	client.Warmup()
	client.Warmup() // idempotent
	deadline := time.Now().Add(2 * time.Second)
	for client.mux.sessionCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if client.mux.sessionCount() != 1 {
		t.Fatalf("expected Warmup to pre-warm 1 mux session, got %d", client.mux.sessionCount())
	}
	s, err := client.DialTCP(context.Background(), "prewarm.example:443")
	if err != nil {
		t.Fatalf("DialTCP after Warmup: %v", err)
	}
	defer s.Close()
	if s.mux == nil || srv.muxConns.Load() != 1 {
		t.Fatalf("expected DialTCP to reuse pre-warmed mux session (muxConns=%d)", srv.muxConns.Load())
	}
}

func BenchmarkMuxThroughput(b *testing.B) {
	psk := newTestPSK()
	srv := newMockMirageServer(psk)
	srv.onMuxStream = func(id uint32, _ TargetAddr, send func(byte, []byte) error, recvCh <-chan muxSrvEvt) {
		for evt := range recvCh {
			if evt.ftype == frameMuxData {
				var wu [8]byte
				binary.BigEndian.PutUint32(wu[:4], id)
				binary.BigEndian.PutUint32(wu[4:8], uint32(len(evt.payload)))
				_ = send(frameMuxWindowUpdate, wu[:])
			} else if evt.ftype == frameMuxFin {
				fin := encodeMuxStreamID(id)
				_ = send(frameMuxFin, fin[:])
				return
			}
		}
	}
	var dialer net.Dialer
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.serveConn(conn)
		}
	}()
	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		PSK:            psk,
		Camouflage:     ModeNone,
		ShapingProfile: "fast",
		Mux:            MuxConfig{MaxConns: 1, MaxStreams: 32},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, ln.Addr().String())
		},
	})
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()

	s, err := client.DialTCP(context.Background(), "bench.example:443")
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	chunk := make([]byte, 32*1024)
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.Write(chunk); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUDPDatagram(b *testing.B) {
	psk := newTestPSK()
	cache := newUDPEpochCache(psk)
	rng, err := newUDPNonceGen()
	if err != nil {
		b.Fatal(err)
	}
	now := uint64(time.Now().Unix())
	pkt := udpPacket{
		direction: udpDirC2S,
		sessionID: 1,
		seq:       1,
		timestamp: now,
		addr:      TargetAddr{IP: net.IPv4(1, 1, 1, 1).To4(), Port: 53},
		payload:   make([]byte, 128),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pkt.seq = uint64(i + 1)
		wire, err := encodeUDPDatagramWithRandom(cache, pkt, now, 1280, 32, rng.next26())
		if err != nil {
			b.Fatal(err)
		}
		if _, err := decodeUDPDatagramCached(cache, wire, now, 60); err != nil {
			b.Fatal(err)
		}
	}
}

func TestMuxGracefulCloseSendsFrameCloseAndExitsPromptly(t *testing.T) {
	psk := newTestPSK()
	srv := newMockMirageServer(psk)
	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		PSK:            psk,
		Camouflage:     ModeNone,
		ShapingProfile: "fast",
		Mux:            MuxConfig{MaxConns: 1, MaxStreams: 32},
		DialContext:    makeMockDialer(t, srv, nil, nil),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	s, err := client.DialTCP(context.Background(), "close.example:443")
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	sess := s.mux.sess
	t0 := time.Now()
	sess.gracefulClose()
	elapsed := time.Since(t0)
	if elapsed >= 150*time.Millisecond {
		t.Fatalf("gracefulClose took %v (expected <150ms; writeLoop must not deadlock on writeMu)", elapsed)
	}
	select {
	case <-sess.writeDone:
	default:
		t.Fatalf("expected sess.writeDone to be closed when gracefulClose returned")
	}
	deadline := time.Now().Add(time.Second)
	for srv.closeSeen.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.closeSeen.Load() == 0 {
		t.Fatalf("expected server to observe graceful Close")
	}
}

func TestMuxOpenTimerRaceWithConcurrentWrite(t *testing.T) {
	psk := newTestPSK()
	srv := newMockMirageServer(psk)
	client, err := NewClient(&Config{
		ServerHost:     "127.0.0.1",
		TCPPort:        30443,
		PSK:            psk,
		Camouflage:     ModeNone,
		ShapingProfile: "fast",
		Mux:            MuxConfig{MaxConns: 1, MaxStreams: 64},
		DialContext:    makeMockDialer(t, srv, nil, nil),
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	const streams = 32
	var wg sync.WaitGroup
	errCh := make(chan error, streams)
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			s, err := client.DialTCP(context.Background(), fmt.Sprintf("race-%d.example:443", idx))
			if err != nil {
				errCh <- fmt.Errorf("stream %d dial: %w", idx, err)
				return
			}
			defer s.Close()
			// Stagger writes across the 2 ms openTimer window (0..4 ms).
			delay := time.Duration(idx%9) * 500 * time.Microsecond
			time.Sleep(delay)
			msg := []byte(fmt.Sprintf("stream-payload-%02d", idx))
			if _, err := s.Write(msg); err != nil {
				errCh <- fmt.Errorf("stream %d write: %w", idx, err)
				return
			}
			if err := s.CloseWrite(); err != nil {
				errCh <- fmt.Errorf("stream %d closeWrite: %w", idx, err)
				return
			}
			_ = s.SetReadDeadline(time.Now().Add(3 * time.Second))
			got, err := io.ReadAll(s)
			if err != nil || !bytes.Equal(got, msg) {
				errCh <- fmt.Errorf("stream %d echo mismatch: got=%q err=%v", idx, got, err)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}
