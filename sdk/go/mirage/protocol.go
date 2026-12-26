package mirage

import (
	"bufio"
	"crypto/cipher"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	protocolVersion    = 0x02
	flagTCPStream      = 0x01
	flagUDPOverTCP     = 0x02
	flagPooledTCP      = 0x03
	flagMux            = 0x04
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
	maxTLSFrameWire    = frameLenPTLen + maxFramePayload + maxFramePad + aeadTagLen
	maxFrameWire       = frameLenCTLen + maxFramePayload + maxFramePad + aeadTagLen
	bulkBatchBytes     = 64 * 1024
	rekeyInterval      = uint64(1 << 20)
	udpEpochSecs       = uint64(3600)
	udpDirC2S          = byte(0x01)
	udpDirS2C          = byte(0x02)
	udpDirChaff        = byte(0x03)
	slidingWindowWords = 32
	slidingWindowBits  = uint64(slidingWindowWords * 64)
)

const (
	frameData            byte = 0x01
	frameUDPOverTCP      byte = 0x02
	frameChaff           byte = 0x03
	frameClose           byte = 0x04
	frameConnect         byte = 0x05
	frameMuxOpen         byte = 0x06
	frameMuxData         byte = 0x07
	frameMuxFin          byte = 0x08
	frameMuxReset        byte = 0x09
	frameMuxWindowUpdate byte = 0x0A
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

func (t TargetAddr) encodeInto(dst []byte) (int, error) {
	if t.None {
		dst[0] = 0x00
		return 1, nil
	}
	if t.IP != nil {
		if v4 := t.IP.To4(); v4 != nil {
			dst[0] = 0x01
			copy(dst[1:5], v4)
			binary.BigEndian.PutUint16(dst[5:7], t.Port)
			return 7, nil
		}
		v6 := t.IP.To16()
		if v6 == nil {
			return 0, errors.New("mirage: invalid IP address")
		}
		dst[0] = 0x04
		copy(dst[1:17], v6)
		binary.BigEndian.PutUint16(dst[17:19], t.Port)
		return 19, nil
	}
	if len(t.Domain) == 0 || len(t.Domain) > 255 {
		return 0, errors.New("mirage: invalid domain length")
	}
	dst[0] = 0x03
	dst[1] = byte(len(t.Domain))
	copy(dst[2:2+len(t.Domain)], t.Domain)
	binary.BigEndian.PutUint16(dst[2+len(t.Domain):4+len(t.Domain)], t.Port)
	return 4 + len(t.Domain), nil
}

func (t TargetAddr) encode() ([]byte, error) {
	var buf [260]byte
	n, err := t.encodeInto(buf[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, n)
	copy(out, buf[:n])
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
	cipherOffer  byte
}

func buildClientInit(psk [32]byte, flags byte, target TargetAddr, mode CamouflageMode, sni string, cipherPref CipherPreference) ([]byte, handshakeState, error) {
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
	offer, prefer := clientCipherOffer(cipherPref)
	// Zero-filled padding is indistinguishable from random once AEAD-encrypted.
	body := make([]byte, 32+len(addrBytes)+padLen)
	copy(body[:32], pub[:])
	copy(body[32:], addrBytes)
	if len(body) > maxBodyLen {
		return nil, handshakeState{}, errors.New("mirage: ClientInit body exceeds max")
	}

	var hdr [clientHdrPTLen]byte
	hdr[0] = protocolVersion
	hdr[1] = flags
	binary.BigEndian.PutUint64(hdr[2:10], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(hdr[10:12], uint16(len(body)))
	binary.BigEndian.PutUint16(hdr[12:14], uint16(padLen))
	hdr[14] = offer
	hdr[15] = prefer
	if err := fillRandom(hdr[16:]); err != nil {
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
	return wire, handshakeState{clientSalt: salt, clientPriv: priv, clientEphPub: pub, cipherOffer: offer}, nil
}

func readServerInit(r io.Reader, state handshakeState, psk [32]byte, mode CamouflageMode) (sessionKeys, byte, error) {
	var serverSalt [16]byte
	var encHdr []byte
	var hdr []byte
	var encPad []byte

	if mode == ModeTLS {
		inner, err := readServerInitTLS(r)
		if err != nil {
			return sessionKeys{}, 0, err
		}
		if len(inner) < serverFixedInner+aeadTagLen {
			return sessionKeys{}, 0, errors.New("mirage: ServerInit too short")
		}
		copy(serverSalt[:], inner[:16])
		encHdr = inner[16:serverFixedInner]
		srvKey := deriveTCPServerKey(psk, state.clientSalt, serverSalt)
		var hdrAAD [32]byte
		copy(hdrAAD[:16], state.clientSalt[:])
		copy(hdrAAD[16:], serverSalt[:])
		hdr, err = aeadDecrypt(srvKey, seqToNonce(0), hdrAAD[:], encHdr)
		if err != nil {
			return sessionKeys{}, 0, err
		}
		padLen := int(binary.BigEndian.Uint16(hdr[32:34]))
		if padLen > maxHandshakePad || len(inner) != serverFixedInner+padLen+aeadTagLen {
			return sessionKeys{}, 0, errors.New("mirage: ServerInit pad mismatch")
		}
		encPad = inner[serverFixedInner:]
	} else {
		var fixed [serverFixedInner]byte
		if _, err := io.ReadFull(r, fixed[:]); err != nil {
			return sessionKeys{}, 0, err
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
			return sessionKeys{}, 0, err
		}
		padLen := int(binary.BigEndian.Uint16(hdr[32:34]))
		if padLen > maxHandshakePad {
			return sessionKeys{}, 0, errors.New("mirage: ServerInit pad exceeds max")
		}
		encPad = make([]byte, padLen+aeadTagLen)
		if _, err := io.ReadFull(r, encPad); err != nil {
			return sessionKeys{}, 0, err
		}
	}

	var serverEphPub [32]byte
	copy(serverEphPub[:], hdr[:32])
	if hdr[34] != 0x00 {
		return sessionKeys{}, 0, errors.New("mirage: server rejected handshake")
	}
	chosen := hdr[35]
	bit := cipherBit(chosen)
	if bit == 0 || (state.cipherOffer&bit) == 0 {
		return sessionKeys{}, 0, errors.New("mirage: server selected unoffered cipher")
	}
	srvKey := deriveTCPServerKey(psk, state.clientSalt, serverSalt)
	if _, err := aeadDecrypt(srvKey, seqToNonce(1), encHdr, encPad); err != nil {
		return sessionKeys{}, 0, err
	}
	shared, err := x25519DH(state.clientPriv, serverEphPub)
	if err != nil {
		return sessionKeys{}, 0, err
	}
	return deriveSessionKeys(psk, shared, state.clientEphPub, serverEphPub, state.clientSalt, serverSalt, protocolVersion, chosen), chosen, nil
}

// Conn is an encrypted Mirage v2/v2.1 stream implementing net.Conn and CloseWrite.
type Conn struct {
	pooled      *pooledConn
	mux         *muxStream
	rudp        *rudpStream
	stutter     *tcpStutterTracker
	raw         net.Conn
	mode        CamouflageMode
	cipherSuite byte
	writeMu     sync.Mutex
	wData       [32]byte
	wLen        [32]byte
	wDataAE     cipher.AEAD
	wLenAE      cipher.AEAD
	wSeq        uint64
	wWire       []byte
	wPending    []byte
	wClosed     bool
	shaper      sessionMorphProfile

	readMu    sync.Mutex
	rData     [32]byte
	rLen      [32]byte
	rDataAE   cipher.AEAD
	rLenAE    cipher.AEAD
	rSeq      uint64
	rStage    uint8 // 0 = header, 1 = body
	rBuf      *bufio.Reader
	rHdr      [frameLenCTLen]byte
	rHdrN     int
	rWire     []byte
	rWireN    int
	rWireNeed int
	rFType    byte
	rPLen     int
	rLenBuf   [frameLenPTLen]byte
	rBody     []byte
	readBuf   []byte
	eof       bool
}

func newMirageConn(raw net.Conn, keys sessionKeys, suite byte, mode CamouflageMode, shaping ShapingConfig) (*Conn, error) {
	shaper, err := sampleMorphProfile(shaping)
	if err != nil {
		return nil, err
	}
	wDataAE, err := newDataAEAD(suite, keys.c2sData)
	if err != nil {
		return nil, err
	}
	rDataAE, err := newDataAEAD(suite, keys.s2cData)
	if err != nil {
		return nil, err
	}
	var wLenAE, rLenAE cipher.AEAD
	if mode != ModeTLS {
		wLenAE, err = newDataAEAD(suite, keys.c2sLen)
		if err != nil {
			return nil, err
		}
		rLenAE, err = newDataAEAD(suite, keys.s2cLen)
		if err != nil {
			return nil, err
		}
	}
	return &Conn{
		raw:         raw,
		mode:        mode,
		cipherSuite: suite,
		wData:       keys.c2sData,
		wLen:        keys.c2sLen,
		wDataAE:     wDataAE,
		wLenAE:      wLenAE,
		rData:       keys.s2cData,
		rLen:        keys.s2cLen,
		rDataAE:     rDataAE,
		rLenAE:      rLenAE,
		shaper:      shaper,
	}, nil
}

func (c *Conn) reserveWire(extra int) int {
	start := len(c.wWire)
	need := start + extra
	if cap(c.wWire) < need {
		newCap := cap(c.wWire) * 2
		if newCap < need {
			newCap = need
		}
		next := make([]byte, need, newCap)
		copy(next, c.wWire)
		c.wWire = next
	} else {
		c.wWire = c.wWire[:need]
	}
	return start
}

func (c *Conn) encodeFramePartsLocked(ftype byte, prefix, payload []byte) error {
	totalPayload := len(prefix) + len(payload)
	if totalPayload > maxFramePayload {
		return errors.New("mirage: frame payload exceeds max")
	}
	var padLen int
	if ftype == frameClose {
		padLen = c.shaper.nextClosePadLen()
	} else {
		padLen = c.shaper.nextPadLen(totalPayload)
	}
	nonce := seqToNonce(c.wSeq)

	if c.mode == ModeTLS {
		ptLen := frameLenPTLen + totalPayload + padLen
		recLen := ptLen + aeadTagLen
		if recLen > 0xffff {
			return errors.New("mirage: TLS AppData record too large")
		}
		start := c.reserveWire(tlsRecordHeaderLen + recLen)
		hdr := c.wWire[start : start+tlsRecordHeaderLen]
		hdr[0], hdr[1], hdr[2], hdr[3], hdr[4] = 0x17, 0x03, 0x03, byte(recLen>>8), byte(recLen)
		pt := c.wWire[start+tlsRecordHeaderLen : start+tlsRecordHeaderLen+ptLen]
		pt[0] = ftype
		binary.BigEndian.PutUint16(pt[1:3], uint16(totalPayload))
		binary.BigEndian.PutUint16(pt[3:5], uint16(padLen))
		off := frameLenPTLen
		if len(prefix) > 0 {
			off += copy(pt[off:], prefix)
		}
		if len(payload) > 0 {
			off += copy(pt[off:], payload)
		}
		if padLen > 0 {
			clear(pt[off:])
		}
		c.wDataAE.Seal(pt[:0], nonce[:], pt, hdr)
	} else {
		bodyLen := totalPayload + padLen
		start := c.reserveWire(frameLenCTLen + bodyLen + aeadTagLen)
		var lenPT [frameLenPTLen]byte
		lenPT[0] = ftype
		binary.BigEndian.PutUint16(lenPT[1:3], uint16(totalPayload))
		binary.BigEndian.PutUint16(lenPT[3:5], uint16(padLen))
		encLen := c.wLenAE.Seal(c.wWire[start:start], nonce[:], lenPT[:], nil)
		body := c.wWire[start+frameLenCTLen : start+frameLenCTLen+bodyLen]
		off := 0
		if len(prefix) > 0 {
			off += copy(body[off:], prefix)
		}
		if len(payload) > 0 {
			off += copy(body[off:], payload)
		}
		if padLen > 0 {
			clear(body[off:])
		}
		c.wDataAE.Seal(body[:0], nonce[:], body, encLen)
	}

	c.wSeq++
	if c.wSeq == rekeyInterval {
		rekeyDirection(&c.wData, &c.wLen)
		nd, err := newDataAEAD(c.cipherSuite, c.wData)
		if err != nil {
			return err
		}
		c.wDataAE = nd
		if c.mode != ModeTLS {
			nl, err := newDataAEAD(c.cipherSuite, c.wLen)
			if err != nil {
				return err
			}
			c.wLenAE = nl
		}
		c.wSeq = 0
	}
	if ftype != frameConnect {
		c.shaper.framesSent++
	}
	if ftype == frameData || ftype == frameMuxData {
		c.shaper.dataFramesSent++
	}
	return nil
}

func (c *Conn) encodeFrameLocked(ftype byte, payload []byte) error {
	return c.encodeFramePartsLocked(ftype, nil, payload)
}

type muxOutFrame struct {
	ftype     byte
	prefix    [8]byte
	prefixLen uint8
	payload   []byte
	poolBuf   *[]byte
}

func (c *Conn) writeMuxFramesBatched(frames []muxOutFrame) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.wClosed {
		return net.ErrClosed
	}
	if err := c.flushPendingLocked(); err != nil {
		return err
	}
	c.wWire = c.wWire[:0]
	for _, f := range frames {
		if c.shaper.isEarly() {
			if len(c.wWire) > 0 {
				c.wPending = c.wWire
				if err := c.flushPendingLocked(); err != nil {
					return err
				}
				c.wWire = c.wWire[:0]
			}
			if f.ftype == frameMuxData && c.shaper.shouldEmitChaff() {
				chaff := make([]byte, c.shaper.nextChaffLen())
				if err := c.writeFrameLocked(frameChaff, chaff); err != nil {
					return err
				}
			}
			if f.ftype == frameMuxData {
				c.shaper.maybeJitter()
			}
			c.wWire = c.wWire[:0]
			if err := c.encodeFramePartsLocked(f.ftype, f.prefix[:f.prefixLen], f.payload); err != nil {
				return err
			}
			c.wPending = c.wWire
			if err := c.flushPendingLocked(); err != nil {
				return err
			}
			c.wWire = c.wWire[:0]
		} else {
			if err := c.encodeFramePartsLocked(f.ftype, f.prefix[:f.prefixLen], f.payload); err != nil {
				if len(c.wWire) > 0 {
					c.wPending = c.wWire
					_ = c.flushPendingLocked()
				}
				return err
			}
			if len(c.wWire) >= bulkBatchBytes {
				c.wPending = c.wWire
				if err := c.flushPendingLocked(); err != nil {
					return err
				}
				c.wWire = c.wWire[:0]
			}
		}
	}
	if len(c.wWire) > 0 {
		c.wPending = c.wWire
		return c.flushPendingLocked()
	}
	return nil
}

func (c *Conn) flushPendingLocked() error {
	for len(c.wPending) > 0 {
		n, err := c.raw.Write(c.wPending)
		if n > 0 {
			c.wPending = c.wPending[n:]
		}
		if err != nil {
			return err
		}
	}
	c.wPending = nil
	return nil
}

func (c *Conn) writeFrameLocked(ftype byte, payload []byte) error {
	if err := c.flushPendingLocked(); err != nil {
		return err
	}
	c.wWire = c.wWire[:0]
	if err := c.encodeFrameLocked(ftype, payload); err != nil {
		return err
	}
	c.wPending = c.wWire
	return c.flushPendingLocked()
}

func (c *Conn) writeConnect(target TargetAddr) error {
	ab, err := target.encode()
	if err != nil {
		return err
	}
	return c.writeFrame(frameConnect, ab)
}

func (c *Conn) writeFrame(ftype byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.wClosed {
		return net.ErrClosed
	}
	return c.writeFrameLocked(ftype, payload)
}

func (c *Conn) Write(p []byte) (int, error) {
	if c.rudp != nil {
		return c.rudp.Write(p)
	}
	if c.mux != nil {
		return c.mux.Write(p)
	}
	if c.pooled != nil {
		return c.pooled.Write(p)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.wClosed {
		return 0, net.ErrClosed
	}
	if err := c.flushPendingLocked(); err != nil {
		return 0, err
	}
	offset := 0
	for offset < len(p) {
		if c.shaper.isEarly() {
			if c.shaper.shouldEmitChaff() {
				chaff := make([]byte, c.shaper.nextChaffLen())
				if err := c.writeFrameLocked(frameChaff, chaff); err != nil {
					return offset, err
				}
			}
			chunkLen := c.shaper.nextChunkLen(len(p) - offset)
			c.shaper.maybeJitter()
			c.wWire = c.wWire[:0]
			if err := c.encodeFrameLocked(frameData, p[offset:offset+chunkLen]); err != nil {
				return offset, err
			}
			// Advance offset once encoded into wPending so deadline retries do not duplicate plaintext.
			offset += chunkLen
			c.wPending = c.wWire
			if err := c.flushPendingLocked(); err != nil {
				return offset, err
			}
		} else {
			c.wWire = c.wWire[:0]
			batchStart := offset
			for offset < len(p) && !c.shaper.isEarly() && len(c.wWire) < bulkBatchBytes {
				chunkLen := c.shaper.nextChunkLen(len(p) - offset)
				if err := c.encodeFrameLocked(frameData, p[offset:offset+chunkLen]); err != nil {
					if len(c.wWire) == 0 {
						return batchStart, err
					}
					c.wPending = c.wWire
					if ferr := c.flushPendingLocked(); ferr != nil {
						return offset, ferr
					}
					return offset, err
				}
				offset += chunkLen
			}
			c.wPending = c.wWire
			if err := c.flushPendingLocked(); err != nil {
				return offset, err
			}
		}
	}
	return len(p), nil
}

func (c *Conn) readExactResumableLocked(dst []byte, pos *int, atBoundary bool) (bool, error) {
	var r io.Reader = c.raw
	if c.rBuf != nil {
		r = c.rBuf
	}
	for *pos < len(dst) {
		n, err := r.Read(dst[*pos:])
		if n > 0 {
			*pos += n
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if atBoundary && *pos == 0 {
					return true, nil
				}
				return false, io.ErrUnexpectedEOF
			}
			return false, err
		}
	}
	return false, nil
}

func (c *Conn) readFrame() (byte, []byte, bool, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.readFrameLocked()
}

func (c *Conn) readFrameLocked() (byte, []byte, bool, error) {
	if c.rBuf == nil {
		c.rBuf = bufio.NewReaderSize(c.raw, 64*1024)
	}
	for {
		if c.rStage == 0 {
			hdrLen := frameLenCTLen
			if c.mode == ModeTLS {
				hdrLen = tlsRecordHeaderLen
			}
			eof, err := c.readExactResumableLocked(c.rHdr[:hdrLen], &c.rHdrN, true)
			if err != nil || eof {
				return 0, nil, eof, err
			}
			if c.mode == ModeTLS {
				hdr := c.rHdr[:tlsRecordHeaderLen]
				if hdr[0] != 0x17 || hdr[1] != 0x03 || hdr[2] != 0x03 {
					return 0, nil, false, errors.New("mirage: expected TLS ApplicationData record")
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				if recLen > maxTLSFrameWire {
					return 0, nil, false, errors.New("mirage: TLS ApplicationData exceeds max")
				}
				if recLen < frameLenPTLen+aeadTagLen {
					return 0, nil, false, errors.New("mirage: TLS Mirage frame too short")
				}
				c.rWireNeed = recLen
			} else {
				nonce := seqToNonce(c.rSeq)
				lenPT, err := c.rLenAE.Open(c.rLenBuf[:0], nonce[:], c.rHdr[:frameLenCTLen], nil)
				if err != nil {
					return 0, nil, false, err
				}
				c.rFType = lenPT[0]
				c.rPLen = int(binary.BigEndian.Uint16(lenPT[1:3]))
				padLen := int(binary.BigEndian.Uint16(lenPT[3:5]))
				if c.rPLen > maxFramePayload || padLen > maxFramePad {
					return 0, nil, false, errors.New("mirage: frame length out of bounds")
				}
				c.rWireNeed = c.rPLen + padLen + aeadTagLen
			}
			if cap(c.rWire) < c.rWireNeed {
				c.rWire = make([]byte, c.rWireNeed)
			} else {
				c.rWire = c.rWire[:c.rWireNeed]
			}
			c.rWireN = 0
			c.rStage = 1
		}

		eof, err := c.readExactResumableLocked(c.rWire[:c.rWireNeed], &c.rWireN, false)
		if err != nil || eof {
			return 0, nil, eof, err
		}
		// Reset incremental state only once a full frame has been read so read deadlines stay resumable.
		c.rStage = 0
		c.rHdrN = 0
		c.rWireN = 0

		nonce := seqToNonce(c.rSeq)
		var ftype byte
		var payload []byte
		if c.mode == ModeTLS {
			pt, err := c.rDataAE.Open(c.rBody[:0], nonce[:], c.rWire[:c.rWireNeed], c.rHdr[:tlsRecordHeaderLen])
			if err != nil {
				return 0, nil, false, err
			}
			c.rBody = pt
			ftype = pt[0]
			pLen := int(binary.BigEndian.Uint16(pt[1:3]))
			padLen := int(binary.BigEndian.Uint16(pt[3:5]))
			if pLen > maxFramePayload || padLen > maxFramePad || frameLenPTLen+pLen+padLen != len(pt) {
				return 0, nil, false, errors.New("mirage: frame length out of bounds")
			}
			payload = pt[frameLenPTLen : frameLenPTLen+pLen]
		} else {
			body, err := c.rDataAE.Open(c.rBody[:0], nonce[:], c.rWire[:c.rWireNeed], c.rHdr[:frameLenCTLen])
			if err != nil {
				return 0, nil, false, err
			}
			c.rBody = body
			ftype = c.rFType
			payload = body[:c.rPLen]
		}

		c.rSeq++
		if c.rSeq == rekeyInterval {
			rekeyDirection(&c.rData, &c.rLen)
			nd, err := newDataAEAD(c.cipherSuite, c.rData)
			if err != nil {
				return 0, nil, false, err
			}
			c.rDataAE = nd
			if c.mode != ModeTLS {
				nl, err := newDataAEAD(c.cipherSuite, c.rLen)
				if err != nil {
					return 0, nil, false, err
				}
				c.rLenAE = nl
			}
			c.rSeq = 0
		}
		switch ftype {
		case frameChaff:
			continue
		case frameClose:
			return 0, nil, true, nil
		case frameData, frameUDPOverTCP, frameConnect,
			frameMuxOpen, frameMuxData, frameMuxFin, frameMuxReset, frameMuxWindowUpdate:
			return ftype, payload, false, nil
		default:
			return 0, nil, false, fmt.Errorf("mirage: unknown frame type 0x%02x", ftype)
		}
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	if c.rudp != nil {
		return c.rudp.Read(p)
	}
	if c.mux != nil {
		n, err := c.mux.Read(p)
		if n > 0 && c.stutter != nil {
			c.stutter.onRead(n, time.Now())
		}
		return n, err
	}
	if c.pooled != nil {
		n, err := c.pooled.Read(p)
		if n > 0 && c.stutter != nil {
			c.stutter.onRead(n, time.Now())
		}
		return n, err
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		if len(c.readBuf) == 0 {
			c.readBuf = nil
		}
		if n > 0 && c.stutter != nil {
			c.stutter.onRead(n, time.Now())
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
		if n > 0 && c.stutter != nil {
			c.stutter.onRead(n, time.Now())
		}
		return n, nil
	}
}

func (c *Conn) CloseWrite() error {
	if c.rudp != nil {
		return c.rudp.CloseWrite()
	}
	if c.mux != nil {
		return c.mux.CloseWrite()
	}
	if c.pooled != nil {
		return c.pooled.CloseWrite()
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.wClosed {
		return c.flushPendingLocked()
	}
	if err := c.flushPendingLocked(); err != nil {
		return err
	}
	c.wWire = c.wWire[:0]
	if err := c.encodeFrameLocked(frameClose, nil); err != nil {
		return err
	}
	// Keep outer TCP full-duplex like TLS close_notify; only send encrypted FrameType::Close.
	c.wClosed = true
	c.wPending = c.wWire
	return c.flushPendingLocked()
}

func (c *Conn) Close() error {
	if c.rudp != nil {
		return c.rudp.Close()
	}
	if c.mux != nil {
		return c.mux.Close()
	}
	if c.pooled != nil {
		return c.pooled.Close()
	}
	return c.raw.Close()
}

func (c *Conn) LocalAddr() net.Addr {
	if c.rudp != nil {
		return c.rudp.LocalAddr()
	}
	if c.mux != nil {
		return c.mux.LocalAddr()
	}
	if c.pooled != nil {
		return c.pooled.LocalAddr()
	}
	return c.raw.LocalAddr()
}

func (c *Conn) RemoteAddr() net.Addr {
	if c.rudp != nil {
		return c.rudp.RemoteAddr()
	}
	if c.mux != nil {
		return c.mux.RemoteAddr()
	}
	if c.pooled != nil {
		return c.pooled.RemoteAddr()
	}
	return c.raw.RemoteAddr()
}

func (c *Conn) SetDeadline(t time.Time) error {
	if c.rudp != nil {
		return c.rudp.SetDeadline(t)
	}
	if c.mux != nil {
		return c.mux.SetDeadline(t)
	}
	if c.pooled != nil {
		return c.pooled.SetDeadline(t)
	}
	return c.raw.SetDeadline(t)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	if c.rudp != nil {
		return c.rudp.SetReadDeadline(t)
	}
	if c.mux != nil {
		return c.mux.SetReadDeadline(t)
	}
	if c.pooled != nil {
		return c.pooled.SetReadDeadline(t)
	}
	return c.raw.SetReadDeadline(t)
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	if c.rudp != nil {
		return c.rudp.SetWriteDeadline(t)
	}
	if c.mux != nil {
		return c.mux.SetWriteDeadline(t)
	}
	if c.pooled != nil {
		return c.pooled.SetWriteDeadline(t)
	}
	return c.raw.SetWriteDeadline(t)
}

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

type udpNonceGen struct {
	mu  sync.Mutex
	rng *rand.Rand
}

func newUDPNonceGen() (*udpNonceGen, error) {
	var seed [32]byte
	if err := fillRandom(seed[:]); err != nil {
		return nil, err
	}
	g := &udpNonceGen{rng: rand.New(rand.NewChaCha8(seed))}
	clear(seed[:])
	return g, nil
}

func (g *udpNonceGen) next26() [nonce24Len + 2]byte {
	var raw [32]byte
	g.mu.Lock()
	binary.LittleEndian.PutUint64(raw[0:8], g.rng.Uint64())
	binary.LittleEndian.PutUint64(raw[8:16], g.rng.Uint64())
	binary.LittleEndian.PutUint64(raw[16:24], g.rng.Uint64())
	binary.LittleEndian.PutUint64(raw[24:32], g.rng.Uint64())
	g.mu.Unlock()
	var out [nonce24Len + 2]byte
	copy(out[:], raw[:nonce24Len+2])
	return out
}

var udpScratchPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 1536)
		return &b
	},
}

func encodeUDPDatagramWithRandom(cache *udpEpochCache, pkt udpPacket, now uint64, maxWire, maxPad int, rnd [nonce24Len + 2]byte) ([]byte, error) {
	xa, err := cache.getOrInit(now / udpEpochSecs)
	if err != nil {
		return nil, err
	}
	nonce := rnd[:nonce24Len]
	padSeed := binary.LittleEndian.Uint16(rnd[nonce24Len:])
	var abBuf [260]byte
	abLen, err := pkt.addr.encodeInto(abBuf[:])
	if err != nil {
		return nil, err
	}
	ab := abBuf[:abLen]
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
		padLen = int((uint32(padSeed) * uint32(padCap+1)) >> 16)
	}
	// Reuse pooled plaintext buffer; zero-filled padding is indistinguishable from random once encrypted.
	ptPtr := udpScratchPool.Get().(*[]byte)
	pt := *ptPtr
	need := ptLen + padLen
	if cap(pt) < need {
		pt = make([]byte, need)
	} else {
		pt = pt[:need]
	}
	pt[0] = pkt.direction
	binary.BigEndian.PutUint64(pt[1:9], pkt.sessionID)
	binary.BigEndian.PutUint64(pt[9:17], pkt.seq)
	binary.BigEndian.PutUint64(pt[17:25], pkt.timestamp)
	copy(pt[25:], ab)
	lenOff := 25 + len(ab)
	binary.BigEndian.PutUint16(pt[lenOff:lenOff+2], uint16(len(pkt.payload)))
	copy(pt[lenOff+2:], pkt.payload)
	if padLen > 0 {
		clear(pt[lenOff+2+len(pkt.payload):])
	}

	wire := make([]byte, nonce24Len, nonce24Len+len(pt)+aeadTagLen)
	copy(wire, nonce)
	out, err := xa.Seal(wire, nonce, pt, nil)
	*ptPtr = pt
	udpScratchPool.Put(ptPtr)
	return out, err
}

func encodeUDPDatagramCached(cache *udpEpochCache, pkt udpPacket, now uint64, maxWire, maxPad int) ([]byte, error) {
	var rnd [nonce24Len + 2]byte
	if err := fillRandom(rnd[:]); err != nil {
		return nil, err
	}
	return encodeUDPDatagramWithRandom(cache, pkt, now, maxWire, maxPad, rnd)
}

func decodeUDPDatagramCached(cache *udpEpochCache, wire []byte, now, maxSkew uint64) (udpPacket, error) {
	if len(wire) < nonce24Len+28+aeadTagLen {
		return udpPacket{}, errors.New("mirage: UDP datagram too short")
	}
	nonce := wire[:nonce24Len]
	ct := wire[nonce24Len:]
	epoch := now / udpEpochSecs
	rem := now % udpEpochSecs
	var epochs [2]uint64
	epochs[0] = epoch
	nEpochs := 1
	if rem <= maxSkew && epoch > 0 {
		epochs[1] = epoch - 1
		nEpochs = 2
	} else if udpEpochSecs-rem <= maxSkew {
		epochs[1] = epoch + 1
		nEpochs = 2
	}
	ptPtr := udpScratchPool.Get().(*[]byte)
	defer udpScratchPool.Put(ptPtr)
	var pt []byte
	for _, ep := range epochs[:nEpochs] {
		xa, err := cache.getOrInit(ep)
		if err != nil {
			continue
		}
		if dec, err := xa.Open((*ptPtr)[:0], nonce, ct, nil); err == nil {
			pt = dec
			*ptPtr = dec
			break
		}
	}
	if pt == nil || len(pt) < 28 {
		return udpPacket{}, errors.New("mirage: UDP authentication failed")
	}
	dir := pt[0]
	if dir != udpDirC2S && dir != udpDirS2C && dir != udpDirChaff && dir != udpDirRUDPInit && dir != udpDirRUDPAccept {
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

func encodeUDPDatagram(psk [32]byte, pkt udpPacket, now uint64, maxWire, maxPad int) ([]byte, error) {
	return encodeUDPDatagramCached(newUDPEpochCache(psk), pkt, now, maxWire, maxPad)
}

func decodeUDPDatagram(psk [32]byte, wire []byte, now, maxSkew uint64) (udpPacket, error) {
	return decodeUDPDatagramCached(newUDPEpochCache(psk), wire, now, maxSkew)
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
