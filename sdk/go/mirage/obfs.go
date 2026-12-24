package mirage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"time"
)

const (
	printablePrefixLen    = 24
	tlsRecordHeaderLen    = 5
	tlsMinClientInnerLen  = 96
)

var (
	tlsCipherSuites = []uint16{0x1301, 0x1302, 0x1303, 0xc02f, 0xc02b, 0xcca9, 0xcca8}
	tlsSigAlgs      = []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501}
	tlsCCSRecord    = []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
)

func tlsClientHelloAAD(sni string) []byte {
	out := make([]byte, 0, 14+len(sni))
	out = append(out, "mirage-tls-ch:"...)
	out = append(out, sni...)
	return out
}

func generatePrintablePrefix() ([]byte, error) {
	out := make([]byte, printablePrefixLen)
	for i := range out {
		v, err := randomRangeInt(0x21, 0x7e)
		if err != nil {
			return nil, err
		}
		out[i] = byte(v)
	}
	return out, nil
}

func prepareClientCamouflageAAD(mode CamouflageMode, sni string) ([]byte, []byte, error) {
	switch mode {
	case ModeNone:
		return nil, nil, nil
	case ModePrintable:
		prefix, err := generatePrintablePrefix()
		if err != nil {
			return nil, nil, err
		}
		aad := make([]byte, len(prefix))
		copy(aad, prefix)
		return prefix, aad, nil
	case ModeTLS:
		return nil, tlsClientHelloAAD(sni), nil
	default:
		return nil, nil, errors.New("mirage: unsupported camouflage mode")
	}
}

func wrapClientInit(mode CamouflageMode, inner, printablePrefix []byte, sni string) ([]byte, error) {
	switch mode {
	case ModeNone:
		return inner, nil
	case ModePrintable:
		out := make([]byte, len(printablePrefix)+len(inner))
		copy(out, printablePrefix)
		copy(out[len(printablePrefix):], inner)
		return out, nil
	case ModeTLS:
		return wrapClientInitTLS(inner, sni)
	default:
		return nil, errors.New("mirage: unsupported camouflage mode")
	}
}

func wrapClientInitTLS(inner []byte, sni string) ([]byte, error) {
	if len(inner) < tlsMinClientInnerLen {
		return nil, errors.New("mirage: inner ClientInit too short for TLS camouflage")
	}
	if len(sni) == 0 || len(sni) > 253 {
		return nil, errors.New("mirage: invalid TLS SNI")
	}

	var exts bytes.Buffer
	appendU16 := func(b *bytes.Buffer, v uint16) {
		var tmp [2]byte
		binary.BigEndian.PutUint16(tmp[:], v)
		b.Write(tmp[:])
	}

	// 1. server_name (0x0000)
	appendU16(&exts, 0x0000)
	appendU16(&exts, uint16(5+len(sni)))
	appendU16(&exts, uint16(3+len(sni)))
	exts.WriteByte(0x00)
	appendU16(&exts, uint16(len(sni)))
	exts.WriteString(sni)

	// 2. supported_versions (0x002b)
	exts.Write([]byte{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04})
	// 3. supported_groups (0x000a)
	exts.Write([]byte{0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17})

	// 4. signature_algorithms (0x000d)
	sigLen := len(tlsSigAlgs) * 2
	appendU16(&exts, 0x000d)
	appendU16(&exts, uint16(sigLen+2))
	appendU16(&exts, uint16(sigLen))
	for _, alg := range tlsSigAlgs {
		appendU16(&exts, alg)
	}

	// 5. key_share (0x0033) -> x25519 = inner[64:96]
	appendU16(&exts, 0x0033)
	appendU16(&exts, 38)
	appendU16(&exts, 36)
	appendU16(&exts, 0x001d)
	appendU16(&exts, 32)
	exts.Write(inner[64:96])

	// 6. session_ticket (0x0023) -> inner[96:]
	ticket := inner[96:]
	appendU16(&exts, 0x0023)
	appendU16(&exts, uint16(len(ticket)))
	exts.Write(ticket)

	// 7. optional TLS padding (0x0015)
	padLen, err := randomRangeInt(0, 32)
	if err != nil {
		return nil, err
	}
	if padLen > 0 {
		appendU16(&exts, 0x0015)
		appendU16(&exts, uint16(padLen))
		exts.Write(make([]byte, padLen))
	}

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	body.Write(inner[0:32]) // client_random
	body.WriteByte(32)
	body.Write(inner[32:64]) // legacy_session_id
	appendU16(&body, uint16(len(tlsCipherSuites)*2))
	for _, cs := range tlsCipherSuites {
		appendU16(&body, cs)
	}
	body.Write([]byte{0x01, 0x00})
	appendU16(&body, uint16(exts.Len()))
	body.Write(exts.Bytes())

	hsLen := body.Len()
	recLen := hsLen + 4
	if recLen > 0xffff {
		return nil, errors.New("mirage: TLS ClientHello too large")
	}

	out := make([]byte, 0, tlsRecordHeaderLen+recLen)
	out = append(out, 0x16, 0x03, 0x01, byte(recLen>>8), byte(recLen))
	out = append(out, 0x01, byte(hsLen>>16), byte(hsLen>>8), byte(hsLen))
	out = append(out, body.Bytes()...)
	return out, nil
}

func readServerInitTLS(r io.Reader) ([]byte, error) {
	var hdr [tlsRecordHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x16 || hdr[1] != 0x03 || hdr[2] != 0x03 {
		return nil, errors.New("mirage: expected TLS ServerHello record")
	}
	shRecLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if shRecLen < 74 || shRecLen > 2048 {
		return nil, errors.New("mirage: invalid TLS ServerHello length")
	}
	shRec := make([]byte, shRecLen)
	if _, err := io.ReadFull(r, shRec); err != nil {
		return nil, err
	}
	if shRec[0] != 0x02 {
		return nil, errors.New("mirage: not a TLS ServerHello")
	}
	hsLen := int(shRec[1])<<16 | int(shRec[2])<<8 | int(shRec[3])
	if hsLen+4 != shRecLen {
		return nil, errors.New("mirage: ServerHello handshake length mismatch")
	}
	body := shRec[4:]
	if len(body) < 74 || body[0] != 0x03 || body[1] != 0x03 {
		return nil, errors.New("mirage: invalid ServerHello body")
	}
	serverRandom := body[2:34]
	sidLen := int(body[34])
	pos := 35 + sidLen
	if len(body) < pos+5 {
		return nil, errors.New("mirage: truncated ServerHello fields")
	}
	pos += 3 // cipher_suite + compression
	extsLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if len(body) != pos+extsLen {
		return nil, errors.New("mirage: invalid ServerHello extensions length")
	}
	exts := body[pos:]
	var ks []byte
	for epos := 0; epos+4 <= len(exts); {
		etype := binary.BigEndian.Uint16(exts[epos : epos+2])
		elen := int(binary.BigEndian.Uint16(exts[epos+2 : epos+4]))
		epos += 4
		if epos+elen > len(exts) {
			return nil, errors.New("mirage: truncated ServerHello extension")
		}
		edata := exts[epos : epos+elen]
		epos += elen
		if etype == 0x0033 && len(edata) == 36 && edata[0] == 0x00 && edata[1] == 0x1d && edata[2] == 0x00 && edata[3] == 0x20 {
			ks = edata[4:36]
		}
	}
	if ks == nil {
		return nil, errors.New("mirage: missing ServerHello key_share")
	}

	var ccs [6]byte
	if _, err := io.ReadFull(r, ccs[:]); err != nil {
		return nil, err
	}
	if !bytes.Equal(ccs[:], tlsCCSRecord) {
		return nil, errors.New("mirage: expected TLS ChangeCipherSpec")
	}

	appData, err := readTLSAppRecordOpt(r, 2048)
	if err != nil {
		return nil, err
	}
	if appData == nil {
		return nil, io.ErrUnexpectedEOF
	}
	inner := make([]byte, 0, 64+len(appData))
	inner = append(inner, serverRandom...)
	inner = append(inner, ks...)
	inner = append(inner, appData...)
	return inner, nil
}

func writeTLSAppRecord(w io.Writer, payload []byte) error {
	if len(payload) > 0xffff {
		return errors.New("mirage: TLS AppData record too large")
	}
	buf := make([]byte, tlsRecordHeaderLen+len(payload))
	buf[0], buf[1], buf[2] = 0x17, 0x03, 0x03
	binary.BigEndian.PutUint16(buf[3:5], uint16(len(payload)))
	copy(buf[5:], payload)
	_, err := w.Write(buf)
	return err
}

func readTLSAppRecordOpt(r io.Reader, maxLen int) ([]byte, error) {
	var hdr [tlsRecordHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}
	if hdr[0] != 0x17 || hdr[1] != 0x03 || hdr[2] != 0x03 {
		return nil, errors.New("mirage: expected TLS ApplicationData record")
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen > maxLen {
		return nil, errors.New("mirage: TLS ApplicationData exceeds max")
	}
	buf := make([]byte, recLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

type sessionMorphProfile struct {
	cfg            ShapingConfig
	rng            *rand.Rand
	earlyCutoff    uint64
	earlyChunkCap  int
	earlyPadExtra  int
	jitterCapMS    int
	chaffProb      float64
	framesSent     uint64
	dataFramesSent uint64
}

func (p *sessionMorphProfile) rangeInt(minVal, maxVal int) int {
	if minVal >= maxVal {
		return minVal
	}
	return minVal + int(p.rng.Uint64N(uint64(maxVal-minVal+1)))
}

func (p *sessionMorphProfile) prob(prob float64) bool {
	if prob <= 0 {
		return false
	}
	if prob >= 1 {
		return true
	}
	return p.rng.Float64() < prob
}

func sampleMorphProfile(cfg ShapingConfig) (sessionMorphProfile, error) {
	var seed [32]byte
	if err := fillRandom(seed[:]); err != nil {
		return sessionMorphProfile{}, err
	}
	p := sessionMorphProfile{
		cfg: cfg,
		rng: rand.New(rand.NewChaCha8(seed)),
	}
	clear(seed[:])
	p.earlyCutoff = uint64(p.rangeInt(cfg.EarlyFramesMin, cfg.EarlyFramesMax))
	p.earlyChunkCap = p.rangeInt(cfg.EarlyChunkMin, cfg.EarlyChunkMax)
	halfSpan := 0
	if cfg.EarlyPadMax > cfg.EarlyPadMin {
		halfSpan = (cfg.EarlyPadMax - cfg.EarlyPadMin) / 2
	}
	p.earlyPadExtra = p.rangeInt(0, halfSpan)
	if cfg.JitterMaxMS > 0 {
		p.jitterCapMS = p.rangeInt(1, cfg.JitterMaxMS)
	}
	factorInt := p.rangeInt(60, 140)
	chaffProb := cfg.ChaffProb * (float64(factorInt) / 100.0)
	if chaffProb > 0.5 {
		chaffProb = 0.5
	}
	p.chaffProb = chaffProb
	return p, nil
}

func (p *sessionMorphProfile) isEarly() bool {
	return p.framesSent < p.earlyCutoff
}

func (p *sessionMorphProfile) nextChunkLen(remaining int) int {
	if remaining == 0 {
		return 0
	}
	// Guarantee inner TLS ClientHello (~517 B) splits across >= 2 outer frames (USENIX '24).
	if p.dataFramesSent == 0 && remaining >= 256 && p.earlyCutoff > 1 {
		lo := p.cfg.EarlyChunkMin
		if half := remaining / 2; half < lo {
			lo = half
		}
		if lo < 1 {
			lo = 1
		}
		hi := remaining - 64
		if hi > 384 {
			hi = 384
		}
		if hi < lo {
			hi = lo
		}
		return p.rangeInt(lo, hi)
	}
	var target int
	if p.isEarly() {
		target = p.rangeInt(p.cfg.EarlyChunkMin, p.earlyChunkCap)
	} else {
		target = p.rangeInt(p.cfg.BulkChunkMin, p.cfg.BulkChunkMax)
	}
	if target > remaining {
		target = remaining
	}
	if target > maxFramePayload {
		target = maxFramePayload
	}
	return target
}

func (p *sessionMorphProfile) nextPadLen(payloadLen int) int {
	if p.isEarly() || payloadLen < 256 {
		minP := p.cfg.EarlyPadMin
		if minP > maxFramePad {
			minP = maxFramePad
		}
		maxP := p.cfg.EarlyPadMax - p.earlyPadExtra/2
		if maxP < minP {
			maxP = minP
		}
		if maxP > maxFramePad {
			maxP = maxFramePad
		}
		return p.rangeInt(minP, maxP)
	}
	maxP := p.cfg.BulkPadMax
	if maxP > maxFramePad {
		maxP = maxFramePad
	}
	return p.rangeInt(0, maxP)
}

func (p *sessionMorphProfile) nextClosePadLen() int {
	return p.rangeInt(0, 64)
}

func (p *sessionMorphProfile) nextChaffLen() int {
	return p.rangeInt(16, 160)
}

func (p *sessionMorphProfile) maybeJitter() {
	if !p.isEarly() || p.jitterCapMS <= 0 {
		return
	}
	if ms := p.rangeInt(0, p.jitterCapMS); ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
}

func (p *sessionMorphProfile) shouldEmitChaff() bool {
	return p.isEarly() && p.prob(p.chaffProb)
}
