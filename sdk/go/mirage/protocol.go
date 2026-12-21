package mirage

import (
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	protocolVersion    = 0x01
	flagTCPStream      = 0x01
	flagUDPOverTCP     = 0x02
	clientHdrPTLen     = 32
	clientFixedInner   = salt16Len + clientHdrPTLen + aeadTagLen
	serverHdrPTLen     = 40
	serverFixedInner   = salt16Len + serverHdrPTLen + aeadTagLen
	frameLenPTLen      = 5
	frameLenCTLen      = frameLenPTLen + aeadTagLen
	maxHandshakePad    = 512
	maxBodyLen         = 1024
	maxFramePayload    = 16384
	maxFramePad        = 1024
	maxFrameWire       = frameLenCTLen + maxFramePayload + maxFramePad + aeadTagLen
	rekeyInterval      = uint64(1 << 20)
	udpEpochSecs       = uint64(3600)
	udpDirC2S          = byte(0x01)
	udpDirS2C          = byte(0x02)
	udpDirChaff        = byte(0x03)
	slidingWindowWords = 32
	slidingWindowBits  = uint64(slidingWindowWords * 64)
)

const (
	frameData       byte = 0x01
	frameUDPOverTCP byte = 0x02
	frameChaff      byte = 0x03
	frameClose      byte = 0x04
)

type TargetAddr struct {
	None   bool
	IP     net.IP
	Domain string
	Port   uint16
}

func ParseTargetAddr(addr string) (TargetAddr, error) {
	if addr == "" {
		return TargetAddr{None: true}, nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return TargetAddr{}, err
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 {
		return TargetAddr{}, fmt.Errorf("mirage: invalid target port %q", portStr)
	}
	if ip := net.ParseIP(host); ip != nil {
		return TargetAddr{IP: ip, Port: uint16(p)}, nil
	}
	return TargetAddr{Domain: host, Port: uint16(p)}, nil
}

func (t TargetAddr) String() string {
	if t.None {
		return ""
	}
	if t.IP != nil {
		return net.JoinHostPort(t.IP.String(), strconv.Itoa(int(t.Port)))
	}
	return net.JoinHostPort(t.Domain, strconv.Itoa(int(t.Port)))
}

func (t TargetAddr) encode() ([]byte, error) {
	if t.None {
		return []byte{0x00}, nil
	}
	if t.IP != nil {
		if v4 := t.IP.To4(); v4 != nil {
			out := make([]byte, 7)
			out[0] = 0x01
			copy(out[1:5], v4)
			binary.BigEndian.PutUint16(out[5:7], t.Port)
			return out, nil
		}
		v6 := t.IP.To16()
		if v6 == nil {
			return nil, errors.New("mirage: invalid IP address")
		}
		out := make([]byte, 19)
		out[0] = 0x04
		copy(out[1:17], v6)
		binary.BigEndian.PutUint16(out[17:19], t.Port)
		return out, nil
	}
	if len(t.Domain) == 0 || len(t.Domain) > 255 {
		return nil, errors.New("mirage: invalid domain length")
	}
	out := make([]byte, 4+len(t.Domain))
	out[0] = 0x03
	out[1] = byte(len(t.Domain))
	copy(out[2:2+len(t.Domain)], t.Domain)
	binary.BigEndian.PutUint16(out[2+len(t.Domain):], t.Port)
	return out, nil
}

func decodeTargetAddr(b []byte) (TargetAddr, int, error) {
	if len(b) == 0 {
		return TargetAddr{}, 0, errors.New("mirage: missing addr_type")
	}
	switch b[0] {
	case 0x00:
		return TargetAddr{None: true}, 1, nil
	case 0x01:
		if len(b) < 7 {
			return TargetAddr{}, 0, errors.New("mirage: truncated IPv4 addr")
		}
		ip := net.IPv4(b[1], b[2], b[3], b[4]).To4()
		return TargetAddr{IP: ip, Port: binary.BigEndian.Uint16(b[5:7])}, 7, nil
	case 0x03:
		if len(b) < 2 {
			return TargetAddr{}, 0, errors.New("mirage: truncated domain len")
		}
		dlen := int(b[1])
		if dlen == 0 || len(b) < 2+dlen+2 {
			return TargetAddr{}, 0, errors.New("mirage: truncated domain addr")
		}
		host := string(b[2 : 2+dlen])
		port := binary.BigEndian.Uint16(b[2+dlen : 4+dlen])
		return TargetAddr{Domain: host, Port: port}, 4 + dlen, nil
	case 0x04:
		if len(b) < 19 {
			return TargetAddr{}, 0, errors.New("mirage: truncated IPv6 addr")
		}
		ip := make(net.IP, 16)
		copy(ip, b[1:17])
		return TargetAddr{IP: ip, Port: binary.BigEndian.Uint16(b[17:19])}, 19, nil
	default:
		return TargetAddr{}, 0, fmt.Errorf("mirage: unknown addr_type 0x%02x", b[0])
	}
}

type handshakeState struct {
	clientSalt   [16]byte
	clientPriv   *ecdh.PrivateKey
	clientEphPub [32]byte
}

func buildClientInit(psk [32]byte, flags byte, target TargetAddr, mode CamouflageMode, sni string) ([]byte, handshakeState, error) {
	var salt [16]byte
	if err := fillRandom(salt[:]); err != nil {
		return nil, handshakeState{}, err
	}
	priv, pub, err := x25519Keypair()
	if err != nil {
		return nil, handshakeState{}, err
	}
	padLen, err := randomRangeInt(16, 192)
	if err != nil {
		return nil, handshakeState{}, err
	}
	addrBytes, err := target.encode()
	if err != nil {
		return nil, handshakeState{}, err
	}
	body := make([]byte, 32+len(addrBytes)+padLen)
	copy(body[:32], pub[:])
	copy(body[32:], addrBytes)
	if err := fillRandom(body[32+len(addrBytes):]); err != nil {
		return nil, handshakeState{}, err
	}
	if len(body) > maxBodyLen {
		return nil, handshakeState{}, errors.New("mirage: ClientInit body exceeds max")
	}

	var hdr [clientHdrPTLen]byte
	hdr[0] = protocolVersion
	hdr[1] = flags
	binary.BigEndian.PutUint64(hdr[2:10], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(hdr[10:12], uint16(len(body)))
	binary.BigEndian.PutUint16(hdr[12:14], uint16(padLen))
	if err := fillRandom(hdr[14:]); err != nil {
		return nil, handshakeState{}, err
	}

	prefix, camAAD, err := prepareClientCamouflageAAD(mode, sni)
	if err != nil {
		return nil, handshakeState{}, err
	}
	hdrKey := deriveTCPClientHdrKey(psk, salt)
	bodyKey := deriveTCPClientBodyKey(psk, salt)
	encHdr, err := aeadEncrypt(hdrKey, seqToNonce(0), camAAD, hdr[:])
	if err != nil {
		return nil, handshakeState{}, err
	}
	bodyAAD := make([]byte, 16+len(encHdr))
	copy(bodyAAD[:16], salt[:])
	copy(bodyAAD[16:], encHdr)
	encBody, err := aeadEncrypt(bodyKey, seqToNonce(1), bodyAAD, body)
	if err != nil {
		return nil, handshakeState{}, err
	}

	inner := make([]byte, 0, clientFixedInner+len(encBody))
	inner = append(inner, salt[:]...)
	inner = append(inner, encHdr...)
	inner = append(inner, encBody...)

	wire, err := wrapClientInit(mode, inner, prefix, sni)
	if err != nil {
		return nil, handshakeState{}, err
	}
	return wire, handshakeState{clientSalt: salt, clientPriv: priv, clientEphPub: pub}, nil
}

func readServerInit(r io.Reader, state handshakeState, psk [32]byte, mode CamouflageMode) (sessionKeys, error) {
	var serverSalt [16]byte
	var encHdr []byte
	var hdr []byte
	var encPad []byte

	if mode == ModeTLS {
		inner, err := readServerInitTLS(r)
		if err != nil {
			return sessionKeys{}, err
		}
		if len(inner) < serverFixedInner+aeadTagLen {
			return sessionKeys{}, errors.New("mirage: ServerInit too short")
		}
		copy(serverSalt[:], inner[:16])
		encHdr = inner[16:serverFixedInner]
		srvKey := deriveTCPServerKey(psk, state.clientSalt, serverSalt)
		var hdrAAD [32]byte
		copy(hdrAAD[:16], state.clientSalt[:])
		copy(hdrAAD[16:], serverSalt[:])
		hdr, err = aeadDecrypt(srvKey, seqToNonce(0), hdrAAD[:], encHdr)
		if err != nil {
			return sessionKeys{}, err
		}
		padLen := int(binary.BigEndian.Uint16(hdr[32:34]))
		if padLen > maxHandshakePad || len(inner) != serverFixedInner+padLen+aeadTagLen {
			return sessionKeys{}, errors.New("mirage: ServerInit pad mismatch")
		}
		encPad = inner[serverFixedInner:]
	} else {
		var fixed [serverFixedInner]byte
		if _, err := io.ReadFull(r, fixed[:]); err != nil {
			return sessionKeys{}, err
		}
		copy(serverSalt[:], fixed[:16])
		encHdr = fixed[16:serverFixedInner]
		srvKey := deriveTCPServerKey(psk, state.clientSalt, serverSalt)
		var hdrAAD [32]byte
		copy(hdrAAD[:16], state.clientSalt[:])
		copy(hdrAAD[16:], serverSalt[:])
		var err error
		hdr, err = aeadDecrypt(srvKey, seqToNonce(0), hdrAAD[:], encHdr)
		if err != nil {
			return sessionKeys{}, err
		}
		padLen := int(binary.BigEndian.Uint16(hdr[32:34]))
		if padLen > maxHandshakePad {
			return sessionKeys{}, errors.New("mirage: ServerInit pad exceeds max")
		}
		encPad = make([]byte, padLen+aeadTagLen)
		if _, err := io.ReadFull(r, encPad); err != nil {
			return sessionKeys{}, err
		}
	}

	var serverEphPub [32]byte
	copy(serverEphPub[:], hdr[:32])
	if hdr[34] != 0x00 {
		return sessionKeys{}, errors.New("mirage: server rejected handshake")
	}
	srvKey := deriveTCPServerKey(psk, state.clientSalt, serverSalt)
	if _, err := aeadDecrypt(srvKey, seqToNonce(1), encHdr, encPad); err != nil {
		return sessionKeys{}, err
	}
	shared, err := x25519DH(state.clientPriv, serverEphPub)
	if err != nil {
		return sessionKeys{}, err
	}
	return deriveSessionKeys(psk, shared, state.clientEphPub, serverEphPub, state.clientSalt, serverSalt), nil
}

// Conn is an encrypted Mirage v1 stream implementing net.Conn and CloseWrite.
type Conn struct {
	raw     net.Conn
	mode    CamouflageMode
	writeMu sync.Mutex
	wData   [32]byte
	wLen    [32]byte
	wSeq    uint64
	shaper  sessionMorphProfile

	readMu  sync.Mutex
	rData   [32]byte
	rLen    [32]byte
	rSeq    uint64
	readBuf []byte
	eof     bool
}

func newMirageConn(raw net.Conn, keys sessionKeys, mode CamouflageMode, shaping ShapingConfig) (*Conn, error) {
	shaper, err := sampleMorphProfile(shaping)
	if err != nil {
		return nil, err
	}
	return &Conn{
		raw:    raw,
		mode:   mode,
		wData:  keys.c2sData,
		wLen:   keys.c2sLen,
		rData:  keys.s2cData,
		rLen:   keys.s2cLen,
		shaper: shaper,
	}, nil
}

func (c *Conn) writeFrameLocked(ftype byte, payload []byte) error {
	if len(payload) > maxFramePayload {
		return errors.New("mirage: frame payload exceeds max")
	}
	var padLen int
	var err error
	if ftype == frameClose {
		padLen, err = randomRangeInt(0, 64)
	} else {
		padLen, err = c.shaper.nextPadLen(len(payload))
	}
	if err != nil {
		return err
	}
	body := make([]byte, len(payload)+padLen)
	copy(body, payload)
	if padLen > 0 {
		if err := fillRandom(body[len(payload):]); err != nil {
			return err
		}
	}
	var lenPT [frameLenPTLen]byte
	lenPT[0] = ftype
	binary.BigEndian.PutUint16(lenPT[1:3], uint16(len(payload)))
	binary.BigEndian.PutUint16(lenPT[3:5], uint16(padLen))

	nonce := seqToNonce(c.wSeq)
	encLen, err := aeadEncrypt(c.wLen, nonce, nil, lenPT[:])
	if err != nil {
		return err
	}
	encBody, err := aeadEncrypt(c.wData, nonce, encLen, body)
	if err != nil {
		return err
	}
	frame := make([]byte, len(encLen)+len(encBody))
	copy(frame, encLen)
	copy(frame[len(encLen):], encBody)

	if c.mode == ModeTLS {
		err = writeTLSAppRecord(c.raw, frame)
	} else {
		_, err = c.raw.Write(frame)
	}
	if err != nil {
		return err
	}
	c.wSeq++
	if c.wSeq == rekeyInterval {
		rekeyDirection(&c.wData, &c.wLen)
		c.wSeq = 0
	}
	c.shaper.framesSent++
	return nil
}

func (c *Conn) writeFrame(ftype byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.writeFrameLocked(ftype, payload)
}

func (c *Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	offset := 0
	for offset < len(p) {
		if c.shaper.shouldEmitChaff() {
			chaffLen, err := randomRangeInt(16, 160)
			if err == nil {
				chaff := make([]byte, chaffLen)
				if fillRandom(chaff) == nil {
					if err := c.writeFrameLocked(frameChaff, chaff); err != nil {
						return offset, err
					}
				}
			}
		}
		chunkLen, err := c.shaper.nextChunkLen(len(p) - offset)
		if err != nil {
			return offset, err
		}
		c.shaper.maybeJitter()
		if err := c.writeFrameLocked(frameData, p[offset:offset+chunkLen]); err != nil {
			return offset, err
		}
		offset += chunkLen
	}
	return len(p), nil
}

func (c *Conn) readFrame() (byte, []byte, bool, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.readFrameLocked()
}

func (c *Conn) readFrameLocked() (byte, []byte, bool, error) {
	for {
		nonce := seqToNonce(c.rSeq)
		var encLen, lenPT, encBody []byte
		if c.mode == ModeTLS {
			rec, err := readTLSAppRecordOpt(c.raw, maxFrameWire)
			if err != nil {
				return 0, nil, false, err
			}
			if rec == nil {
				return 0, nil, true, nil
			}
			if len(rec) < frameLenCTLen+aeadTagLen {
				return 0, nil, false, errors.New("mirage: TLS Mirage frame too short")
			}
			encLen = rec[:frameLenCTLen]
			lenPT, err = aeadDecrypt(c.rLen, nonce, nil, encLen)
			if err != nil {
				return 0, nil, false, err
			}
			encBody = rec[frameLenCTLen:]
		} else {
			encLen = make([]byte, frameLenCTLen)
			if _, err := io.ReadFull(c.raw, encLen); err != nil {
				if errors.Is(err, io.EOF) {
					return 0, nil, true, nil
				}
				return 0, nil, false, err
			}
			var err error
			lenPT, err = aeadDecrypt(c.rLen, nonce, nil, encLen)
			if err != nil {
				return 0, nil, false, err
			}
			pLen := int(binary.BigEndian.Uint16(lenPT[1:3]))
			padLen := int(binary.BigEndian.Uint16(lenPT[3:5]))
			if pLen > maxFramePayload || padLen > maxFramePad {
				return 0, nil, false, errors.New("mirage: frame length out of bounds")
			}
			encBody = make([]byte, pLen+padLen+aeadTagLen)
			if _, err := io.ReadFull(c.raw, encBody); err != nil {
				return 0, nil, false, err
			}
		}

		ftype := lenPT[0]
		pLen := int(binary.BigEndian.Uint16(lenPT[1:3]))
		padLen := int(binary.BigEndian.Uint16(lenPT[3:5]))
		if pLen > maxFramePayload || padLen > maxFramePad {
			return 0, nil, false, errors.New("mirage: frame length out of bounds")
		}
		if len(encBody) != pLen+padLen+aeadTagLen {
			return 0, nil, false, errors.New("mirage: frame body size mismatch")
		}
		body, err := aeadDecrypt(c.rData, nonce, encLen, encBody)
		if err != nil {
			return 0, nil, false, err
		}
		c.rSeq++
		if c.rSeq == rekeyInterval {
			rekeyDirection(&c.rData, &c.rLen)
			c.rSeq = 0
		}
		switch ftype {
		case frameChaff:
			continue
		case frameClose:
			return 0, nil, true, nil
		case frameData, frameUDPOverTCP:
			return ftype, body[:pLen], false, nil
		default:
			return 0, nil, false, fmt.Errorf("mirage: unknown frame type 0x%02x", ftype)
		}
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		if len(c.readBuf) == 0 {
			c.readBuf = nil
		}
		return n, nil
	}
	if c.eof {
		return 0, io.EOF
	}
	for {
		_, data, eof, err := c.readFrameLocked()
		if err != nil {
			return 0, err
		}
		if eof {
			c.eof = true
			return 0, io.EOF
		}
		if len(data) == 0 {
			continue
		}
		n := copy(p, data)
		if n < len(data) {
			c.readBuf = append([]byte(nil), data[n:]...)
		}
		return n, nil
	}
}

func (c *Conn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	// Keep outer TCP full-duplex like TLS close_notify; only send encrypted FrameType::Close.
	return c.writeFrameLocked(frameClose, nil)
}

func (c *Conn) Close() error                       { return c.raw.Close() }
func (c *Conn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

type udpOverTCPPacket struct {
	sessionID uint64
	addr      TargetAddr
	payload   []byte
}

func (p udpOverTCPPacket) encode() ([]byte, error) {
	ab, err := p.addr.encode()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 8+len(ab)+len(p.payload))
	binary.BigEndian.PutUint64(out[:8], p.sessionID)
	copy(out[8:], ab)
	copy(out[8+len(ab):], p.payload)
	return out, nil
}

func decodeUDPOverTCPPacket(b []byte) (udpOverTCPPacket, error) {
	if len(b) < 9 {
		return udpOverTCPPacket{}, errors.New("mirage: UdpOverTcpPacket too short")
	}
	sid := binary.BigEndian.Uint64(b[:8])
	addr, consumed, err := decodeTargetAddr(b[8:])
	if err != nil {
		return udpOverTCPPacket{}, err
	}
	payload := append([]byte(nil), b[8+consumed:]...)
	return udpOverTCPPacket{sessionID: sid, addr: addr, payload: payload}, nil
}

type udpPacket struct {
	direction byte
	sessionID uint64
	seq       uint64
	timestamp uint64
	addr      TargetAddr
	payload   []byte
}

func encodeUDPDatagram(psk [32]byte, pkt udpPacket, now uint64, maxWire, maxPad int) ([]byte, error) {
	key := deriveUDPEpochKey(psk, now/udpEpochSecs)
	var nonce [nonce24Len]byte
	if err := fillRandom(nonce[:]); err != nil {
		return nil, err
	}
	ab, err := pkt.addr.encode()
	if err != nil {
		return nil, err
	}
	if len(pkt.payload) > 0xffff {
		return nil, errors.New("mirage: UDP payload too large")
	}
	ptLen := 1 + 8 + 8 + 8 + len(ab) + 2 + len(pkt.payload)
	available := maxWire - (nonce24Len + aeadTagLen + ptLen)
	if available < 0 {
		available = 0
	}
	padCap := available
	if padCap > maxPad {
		padCap = maxPad
	}
	padLen := 0
	if padCap > 0 {
		padLen, err = randomRangeInt(0, padCap)
		if err != nil {
			return nil, err
		}
	}
	pt := make([]byte, ptLen+padLen)
	pt[0] = pkt.direction
	binary.BigEndian.PutUint64(pt[1:9], pkt.sessionID)
	binary.BigEndian.PutUint64(pt[9:17], pkt.seq)
	binary.BigEndian.PutUint64(pt[17:25], pkt.timestamp)
	copy(pt[25:], ab)
	lenOff := 25 + len(ab)
	binary.BigEndian.PutUint16(pt[lenOff:lenOff+2], uint16(len(pkt.payload)))
	copy(pt[lenOff+2:], pkt.payload)
	if padLen > 0 {
		if err := fillRandom(pt[lenOff+2+len(pkt.payload):]); err != nil {
			return nil, err
		}
	}
	ct, err := xaeadEncrypt(key, nonce, nil, pt)
	if err != nil {
		return nil, err
	}
	wire := make([]byte, nonce24Len+len(ct))
	copy(wire[:nonce24Len], nonce[:])
	copy(wire[nonce24Len:], ct)
	return wire, nil
}

func decodeUDPDatagram(psk [32]byte, wire []byte, now, maxSkew uint64) (udpPacket, error) {
	if len(wire) < nonce24Len+28+aeadTagLen {
		return udpPacket{}, errors.New("mirage: UDP datagram too short")
	}
	var nonce [nonce24Len]byte
	copy(nonce[:], wire[:nonce24Len])
	ct := wire[nonce24Len:]
	epoch := now / udpEpochSecs
	rem := now % udpEpochSecs
	epochs := []uint64{epoch}
	if rem <= maxSkew && epoch > 0 {
		epochs = append(epochs, epoch-1)
	} else if udpEpochSecs-rem <= maxSkew {
		epochs = append(epochs, epoch+1)
	}
	var pt []byte
	for _, ep := range epochs {
		key := deriveUDPEpochKey(psk, ep)
		if dec, err := xaeadDecrypt(key, nonce, nil, ct); err == nil {
			pt = dec
			break
		}
	}
	if pt == nil || len(pt) < 28 {
		return udpPacket{}, errors.New("mirage: UDP authentication failed")
	}
	dir := pt[0]
	if dir != udpDirC2S && dir != udpDirS2C && dir != udpDirChaff {
		return udpPacket{}, errors.New("mirage: invalid UDP direction")
	}
	sid := binary.BigEndian.Uint64(pt[1:9])
	seq := binary.BigEndian.Uint64(pt[9:17])
	ts := binary.BigEndian.Uint64(pt[17:25])
	diff := now - ts
	if ts > now {
		diff = ts - now
	}
	if diff > maxSkew {
		return udpPacket{}, errors.New("mirage: UDP timestamp out of window")
	}
	addr, consumed, err := decodeTargetAddr(pt[25:])
	if err != nil {
		return udpPacket{}, err
	}
	lenOff := 25 + consumed
	if len(pt) < lenOff+2 {
		return udpPacket{}, errors.New("mirage: truncated UDP payload len")
	}
	pLen := int(binary.BigEndian.Uint16(pt[lenOff : lenOff+2]))
	if len(pt) < lenOff+2+pLen {
		return udpPacket{}, errors.New("mirage: truncated UDP payload")
	}
	payload := append([]byte(nil), pt[lenOff+2:lenOff+2+pLen]...)
	return udpPacket{direction: dir, sessionID: sid, seq: seq, timestamp: ts, addr: addr, payload: payload}, nil
}

type slidingWindow struct {
	highest     uint64
	initialized bool
	bitmap      [slidingWindowWords]uint64
}

func (w *slidingWindow) checkAndMark(seq uint64) bool {
	if !w.initialized {
		w.initialized = true
		w.highest = seq
		w.bitmap[0] = 1
		return true
	}
	if seq > w.highest {
		shift := seq - w.highest
		if shift >= slidingWindowBits {
			w.bitmap = [slidingWindowWords]uint64{}
		} else {
			ws := int(shift / 64)
			bs := uint(shift % 64)
			for i := slidingWindowWords - 1; i >= 0; i-- {
				var val uint64
				if i >= ws {
					val = w.bitmap[i-ws] << bs
					if bs > 0 && i > ws {
						val |= w.bitmap[i-ws-1] >> (64 - bs)
					}
				}
				w.bitmap[i] = val
			}
		}
		w.highest = seq
		w.bitmap[0] |= 1
		return true
	}
	diff := w.highest - seq
	if diff >= slidingWindowBits {
		return false
	}
	word := int(diff / 64)
	bit := uint64(1) << (diff % 64)
	if (w.bitmap[word] & bit) != 0 {
		return false
	}
	w.bitmap[word] |= bit
	return true
}
