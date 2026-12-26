package mirage

import (
	"context"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"lukechampine.com/blake3"
)

const (
	udpDirRUDPInit   = byte(0x10)
	udpDirRUDPAccept = byte(0x11)

	maxRUDPWired        = 1280
	rudpHdrLen          = 16 // conn_id(8) || pkt_num(8)
	rudpMaxPT           = maxRUDPWired - rudpHdrLen - aeadTagLen
	rudpMaxFrames       = rudpMaxPT - 1
	rudpFECTagHdr       = 7
	rudpFECParityHdr    = 8
	rudpMaxFECFrames    = rudpMaxPT - rudpFECParityHdr - 2 // 1238
	rudpMaxStreamData   = 1200
	rudpInitFlagFEC     = byte(0x01)
	rudpClientInitWin   = uint64(4 * 1024 * 1024)
	rudpServerInitWin   = uint64(2 * 1024 * 1024)
	rudpWinReplenish    = uint64(512 * 1024)
	rudpMaxStreams      = 256
	rudpIdleTimeout     = 45 * time.Second
	rudpKeepaliveEvery  = 10 * time.Second
	rudpAckDelay        = 10 * time.Millisecond
	rudpHandshakeRetry  = 350 * time.Millisecond
	rudpHandshakeTries  = 6
	rudpSocketBufBytes  = 4 * 1024 * 1024
	rudpMaxAckRanges    = 32
	rudpFECRecvGroups   = 16
	rudpReorderThresh   = uint64(3)
	rudpBrutalBuckets   = 5
	rudpBrutalMinSample = uint64(20)
	rudpBrutalMinAck    = 0.60
	rudpMaxLossCompAck  = 0.75
	rudpBrutalInitCap   = 10_000_000.0
	rudpMinRTTWinDur    = 120 * time.Second
	rudpMaxCwndBytes    = 1536 * 1024
	rudpInteractiveMax  = 4096
	rudpMaxPendingPar   = 8
	rudpSmallTailDupLen = 512
	rudpPTOCooldown     = 40 * time.Millisecond
	rudpPTOMaxBatch     = 6
	rudpMaxRXDrain      = 8
	rudpMaxTXBurst      = 8
	rudpAutoReprobe     = 60 * time.Second
	rudpMaxPending      = 512 * 1024

	pktFlagNormal    = byte(0x00)
	pktFlagFECParity = byte(0x01)
	pktFlagFECData   = byte(0x02)

	framePad          = byte(0x00)
	frameAck          = byte(0x01)
	frameStreamOpen   = byte(0x02)
	frameStreamData   = byte(0x03)
	frameStreamReset  = byte(0x04)
	frameStreamWindow = byte(0x05)
	framePing         = byte(0x06)
	framePong         = byte(0x07)
	frameConnClose    = byte(0x08)
	frameUDPDatagram  = byte(0x09)
)

var (
	errRUDPClosed      = errors.New("mirage: RUDP session closed")
	errRUDPStreamReset = fmt.Errorf("mirage: RUDP stream reset: %w", syscall.ECONNRESET)
)

// --- Handshake & crypto helpers ---

type rudpInitPayload struct {
	connID        uint64
	timestamp     uint64
	cEphPub       [32]byte
	cipherOffer   byte
	cipherPrefer  byte
	downKBPS      uint32
	upKBPS        uint32
	flags         byte
}

func (p rudpInitPayload) encode() ([]byte, error) {
	padLen, err := randomRangeInt(16, 64)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 61+padLen)
	binary.BigEndian.PutUint64(out[0:8], p.connID)
	binary.BigEndian.PutUint64(out[8:16], p.timestamp)
	copy(out[16:48], p.cEphPub[:])
	out[48] = p.cipherOffer
	out[49] = p.cipherPrefer
	binary.BigEndian.PutUint32(out[50:54], p.downKBPS)
	binary.BigEndian.PutUint32(out[54:58], p.upKBPS)
	out[58] = p.flags
	binary.BigEndian.PutUint16(out[59:61], uint16(padLen))
	return out, nil
}

type rudpAcceptPayload struct {
	connID          uint64
	serverSalt      [16]byte
	sEphPub         [32]byte
	chosenCipher    byte
	grantedDownKBPS uint32
	grantedUpKBPS   uint32
	flags           byte
}

func decodeRUDPAccept(data []byte) (rudpAcceptPayload, error) {
	var p rudpAcceptPayload
	if len(data) < 68 {
		return p, errors.New("mirage: truncated RUDP accept")
	}
	p.connID = binary.BigEndian.Uint64(data[0:8])
	copy(p.serverSalt[:], data[8:24])
	copy(p.sEphPub[:], data[24:56])
	p.chosenCipher = data[56]
	p.grantedDownKBPS = binary.BigEndian.Uint32(data[57:61])
	p.grantedUpKBPS = binary.BigEndian.Uint32(data[61:65])
	p.flags = data[65]
	padLen := int(binary.BigEndian.Uint16(data[66:68]))
	if 68+padLen != len(data) {
		return p, errors.New("mirage: invalid RUDP accept padding")
	}
	return p, nil
}

func deriveRUDPKeys(psk, shared [32]byte, connID uint64, cNonce [24]byte, serverSalt [16]byte, cEphPub, sEphPub [32]byte, chosenCipher byte) (c2s, s2c [32]byte) {
	var tIn [113]byte
	binary.BigEndian.PutUint64(tIn[0:8], connID)
	copy(tIn[8:32], cNonce[:])
	copy(tIn[32:48], serverSalt[:])
	copy(tIn[48:80], cEphPub[:])
	copy(tIn[80:112], sEphPub[:])
	tIn[112] = chosenCipher
	tr := blake3.Sum256(tIn[:])

	var ikm [96]byte
	copy(ikm[0:32], psk[:])
	copy(ikm[32:64], shared[:])
	copy(ikm[64:96], tr[:])
	var master [32]byte
	blake3.DeriveKey(master[:], "mirage-v2-rudp-master", ikm[:])
	blake3.DeriveKey(c2s[:], "mirage-v2-rudp-c2s", master[:])
	blake3.DeriveKey(s2c[:], "mirage-v2-rudp-s2c", master[:])
	clear(ikm[:])
	clear(master[:])
	return c2s, s2c
}

func sealRUDPPacket(aead cipher.AEAD, connID, pktNum uint64, pt []byte, dst []byte) ([]byte, error) {
	if len(pt) > rudpMaxPT {
		return nil, errors.New("mirage: RUDP plaintext exceeds MTU")
	}
	dst = dst[:0]
	var aad [16]byte
	binary.BigEndian.PutUint64(aad[0:8], connID)
	binary.BigEndian.PutUint64(aad[8:16], pktNum)
	nonce := seqToNonce(pktNum)
	dst = append(dst, aad[:]...)
	dst = aead.Seal(dst, nonce[:], pt, aad[:])
	return dst, nil
}

func openRUDPPacket(aead cipher.AEAD, wire []byte, dst []byte) (connID, pktNum uint64, pt []byte, err error) {
	if len(wire) < rudpHdrLen+1+aeadTagLen || len(wire) > maxRUDPWired {
		return 0, 0, nil, errors.New("mirage: invalid RUDP packet len")
	}
	connID = binary.BigEndian.Uint64(wire[0:8])
	pktNum = binary.BigEndian.Uint64(wire[8:16])
	aad := wire[0:16]
	nonce := seqToNonce(pktNum)
	pt, err = aead.Open(dst[:0], nonce[:], wire[rudpHdrLen:], aad)
	if err != nil {
		return 0, 0, nil, err
	}
	return connID, pktNum, pt, nil
}

// --- Frame & SACK codec ---

type ackRange struct {
	gap uint16
	len uint16
}

type rudpAckFrame struct {
	largestAcked   uint64
	ackDelayMS     uint16
	firstAckRange  uint16
	ranges         []ackRange
	recvAckedTotal uint32
	recvLostTotal  uint32
}

func buildACKFrame(largest uint64, recv map[uint64]struct{}, delayMS uint16, ackedTotal, lostTotal uint32) rudpAckFrame {
	pns := make([]uint64, 0, len(recv))
	for pn := range recv {
		if pn <= largest {
			pns = append(pns, pn)
		}
	}
	sort.Slice(pns, func(i, j int) bool { return pns[i] > pns[j] })
	var curLo uint64
	hasFirst := false
	var first uint16
	var ranges []ackRange
	for _, pn := range pns {
		if !hasFirst {
			curLo = pn
			hasFirst = true
			continue
		}
		if pn+1 == curLo {
			if len(ranges) == 0 {
				if first < 0xffff {
					first++
					curLo = pn
				} else {
					break
				}
			} else {
				last := &ranges[len(ranges)-1]
				if last.len < 0xffff {
					last.len++
					curLo = pn
				} else {
					break
				}
			}
		} else if pn < curLo {
			if len(ranges) >= rudpMaxAckRanges {
				break
			}
			gap := curLo - pn - 1
			if gap > 0xffff {
				break
			}
			ranges = append(ranges, ackRange{gap: uint16(gap), len: 1})
			curLo = pn
		}
	}
	return rudpAckFrame{
		largestAcked:   largest,
		ackDelayMS:     delayMS,
		firstAckRange:  first,
		ranges:         ranges,
		recvAckedTotal: ackedTotal,
		recvLostTotal:  lostTotal,
	}
}

func (a rudpAckFrame) encodedLen() int {
	return 1 + 8 + 2 + 2 + 1 + len(a.ranges)*4 + 4 + 4
}

func (a rudpAckFrame) encode(out []byte) []byte {
	out = append(out, frameAck)
	out = binary.BigEndian.AppendUint64(out, a.largestAcked)
	out = binary.BigEndian.AppendUint16(out, a.ackDelayMS)
	out = binary.BigEndian.AppendUint16(out, a.firstAckRange)
	cnt := len(a.ranges)
	if cnt > rudpMaxAckRanges {
		cnt = rudpMaxAckRanges
	}
	out = append(out, byte(cnt))
	for _, r := range a.ranges[:cnt] {
		out = binary.BigEndian.AppendUint16(out, r.gap)
		out = binary.BigEndian.AppendUint16(out, r.len)
	}
	out = binary.BigEndian.AppendUint32(out, a.recvAckedTotal)
	out = binary.BigEndian.AppendUint32(out, a.recvLostTotal)
	return out
}

func decodeACKFrame(b []byte) (rudpAckFrame, int, error) {
	var a rudpAckFrame
	if len(b) < 13 {
		return a, 0, errors.New("mirage: truncated ACK")
	}
	a.largestAcked = binary.BigEndian.Uint64(b[0:8])
	a.ackDelayMS = binary.BigEndian.Uint16(b[8:10])
	a.firstAckRange = binary.BigEndian.Uint16(b[10:12])
	cnt := int(b[12])
	if cnt > rudpMaxAckRanges {
		return a, 0, errors.New("mirage: too many ACK ranges")
	}
	need := 13 + cnt*4 + 8
	if len(b) < need {
		return a, 0, errors.New("mirage: truncated ACK ranges")
	}
	off := 13
	if cnt > 0 {
		a.ranges = make([]ackRange, cnt)
		for i := 0; i < cnt; i++ {
			g := binary.BigEndian.Uint16(b[off : off+2])
			l := binary.BigEndian.Uint16(b[off+2 : off+4])
			if l == 0 {
				return a, 0, errors.New("mirage: zero ACK range")
			}
			a.ranges[i] = ackRange{gap: g, len: l}
			off += 4
		}
	}
	a.recvAckedTotal = binary.BigEndian.Uint32(b[off : off+4])
	a.recvLostTotal = binary.BigEndian.Uint32(b[off+4 : off+8])
	return a, off + 8, nil
}

func (a rudpAckFrame) intervals() [][2]uint64 {
	out := make([][2]uint64, 0, 1+len(a.ranges))
	var firstLo uint64
	if a.largestAcked > uint64(a.firstAckRange) {
		firstLo = a.largestAcked - uint64(a.firstAckRange)
	}
	out = append(out, [2]uint64{firstLo, a.largestAcked})
	prevLo := firstLo
	for _, r := range a.ranges {
		skip := uint64(r.gap) + 1
		if prevLo < skip {
			break
		}
		hi := prevLo - skip
		var lo uint64
		if hi > uint64(r.len-1) {
			lo = hi - uint64(r.len-1)
		}
		out = append(out, [2]uint64{lo, hi})
		prevLo = lo
	}
	return out
}

type rudpFrame struct {
	typ       byte
	ack       rudpAckFrame
	streamID  uint32
	target    TargetAddr
	offset    uint64
	fin       bool
	data      []byte
	maxOffset uint64
	tsMS      uint32
	reason    byte
}

func (f rudpFrame) isRetransmittable() bool {
	switch f.typ {
	case frameStreamOpen, frameStreamData, frameStreamReset, frameStreamWindow, framePing, frameConnClose:
		return true
	default:
		return false
	}
}

func (f rudpFrame) lenHint() int {
	switch f.typ {
	case frameAck:
		return f.ack.encodedLen()
	case frameStreamOpen:
		tb, _ := f.target.encode()
		return 5 + len(tb)
	case frameStreamData:
		return 16 + len(f.data)
	case frameStreamReset:
		return 5
	case frameStreamWindow:
		return 13
	case framePing, framePong:
		return 5
	case frameConnClose:
		return 2
	case frameUDPDatagram:
		tb, _ := f.target.encode()
		return 7 + len(tb) + len(f.data)
	default:
		return 1
	}
}

func (f rudpFrame) encode(out []byte) ([]byte, error) {
	switch f.typ {
	case frameAck:
		return f.ack.encode(out), nil
	case frameStreamOpen:
		tb, err := f.target.encode()
		if err != nil {
			return nil, err
		}
		out = append(out, frameStreamOpen)
		out = binary.BigEndian.AppendUint32(out, f.streamID)
		out = append(out, tb...)
		return out, nil
	case frameStreamData:
		if len(f.data) > rudpMaxStreamData {
			return nil, errors.New("mirage: STREAM_DATA too large")
		}
		out = append(out, frameStreamData)
		out = binary.BigEndian.AppendUint32(out, f.streamID)
		out = binary.BigEndian.AppendUint64(out, f.offset)
		out = binary.BigEndian.AppendUint16(out, uint16(len(f.data)))
		if f.fin {
			out = append(out, 1)
		} else {
			out = append(out, 0)
		}
		out = append(out, f.data...)
		return out, nil
	case frameStreamReset:
		out = append(out, frameStreamReset)
		out = binary.BigEndian.AppendUint32(out, f.streamID)
		return out, nil
	case frameStreamWindow:
		out = append(out, frameStreamWindow)
		out = binary.BigEndian.AppendUint32(out, f.streamID)
		out = binary.BigEndian.AppendUint64(out, f.maxOffset)
		return out, nil
	case framePing, framePong:
		out = append(out, f.typ)
		out = binary.BigEndian.AppendUint32(out, f.tsMS)
		return out, nil
	case frameConnClose:
		out = append(out, frameConnClose, f.reason)
		return out, nil
	case frameUDPDatagram:
		tb, err := f.target.encode()
		if err != nil {
			return nil, err
		}
		out = append(out, frameUDPDatagram)
		out = binary.BigEndian.AppendUint32(out, f.streamID)
		out = append(out, tb...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(f.data)))
		out = append(out, f.data...)
		return out, nil
	default:
		return out, nil
	}
}

func decodeRUDPFrames(b []byte) ([]rudpFrame, error) {
	var frames []rudpFrame
	for len(b) > 0 {
		ft := b[0]
		b = b[1:]
		switch ft {
		case framePad:
			return frames, nil
		case frameAck:
			a, n, err := decodeACKFrame(b)
			if err != nil {
				return nil, err
			}
			frames = append(frames, rudpFrame{typ: frameAck, ack: a})
			b = b[n:]
		case frameStreamOpen:
			if len(b) < 5 {
				return nil, errors.New("mirage: truncated STREAM_OPEN")
			}
			sid := binary.BigEndian.Uint32(b[0:4])
			tgt, n, err := decodeTargetAddr(b[4:])
			if err != nil {
				return nil, err
			}
			frames = append(frames, rudpFrame{typ: frameStreamOpen, streamID: sid, target: tgt})
			b = b[4+n:]
		case frameStreamData:
			if len(b) < 15 {
				return nil, errors.New("mirage: truncated STREAM_DATA")
			}
			sid := binary.BigEndian.Uint32(b[0:4])
			off := binary.BigEndian.Uint64(b[4:12])
			dlen := int(binary.BigEndian.Uint16(b[12:14]))
			fin := b[14] != 0
			if dlen > rudpMaxStreamData || len(b) < 15+dlen {
				return nil, errors.New("mirage: invalid STREAM_DATA length")
			}
			cp := make([]byte, dlen)
			copy(cp, b[15:15+dlen])
			frames = append(frames, rudpFrame{typ: frameStreamData, streamID: sid, offset: off, fin: fin, data: cp})
			b = b[15+dlen:]
		case frameStreamReset:
			if len(b) < 4 {
				return nil, errors.New("mirage: truncated STREAM_RESET")
			}
			frames = append(frames, rudpFrame{typ: frameStreamReset, streamID: binary.BigEndian.Uint32(b[0:4])})
			b = b[4:]
		case frameStreamWindow:
			if len(b) < 12 {
				return nil, errors.New("mirage: truncated STREAM_WINDOW")
			}
			frames = append(frames, rudpFrame{
				typ:       frameStreamWindow,
				streamID:  binary.BigEndian.Uint32(b[0:4]),
				maxOffset: binary.BigEndian.Uint64(b[4:12]),
			})
			b = b[12:]
		case framePing, framePong:
			if len(b) < 4 {
				return nil, errors.New("mirage: truncated PING/PONG")
			}
			frames = append(frames, rudpFrame{typ: ft, tsMS: binary.BigEndian.Uint32(b[0:4])})
			b = b[4:]
		case frameConnClose:
			if len(b) < 1 {
				return nil, errors.New("mirage: truncated CONN_CLOSE")
			}
			frames = append(frames, rudpFrame{typ: frameConnClose, reason: b[0]})
			b = b[1:]
		case frameUDPDatagram:
			if len(b) < 7 {
				return nil, errors.New("mirage: truncated UDP_DATAGRAM")
			}
			sid := binary.BigEndian.Uint32(b[0:4])
			tgt, n, err := decodeTargetAddr(b[4:])
			if err != nil {
				return nil, err
			}
			off := 4 + n
			if len(b) < off+2 {
				return nil, errors.New("mirage: truncated UDP_DATAGRAM len")
			}
			dlen := int(binary.BigEndian.Uint16(b[off : off+2]))
			if len(b) < off+2+dlen {
				return nil, errors.New("mirage: truncated UDP_DATAGRAM data")
			}
			cp := make([]byte, dlen)
			copy(cp, b[off+2:off+2+dlen])
			frames = append(frames, rudpFrame{typ: frameUDPDatagram, streamID: sid, target: tgt, data: cp})
			b = b[off+2+dlen:]
		default:
			return nil, fmt.Errorf("mirage: unknown RUDP frame type %#x", ft)
		}
	}
	return frames, nil
}

// --- Sliding 2048-bit replay window ---

type rudpReplayWindow struct {
	highest uint64
	init    bool
	bits    [32]uint64
}

func (w *rudpReplayWindow) checkAndMark(seq uint64) bool {
	if !w.init {
		w.init = true
		w.highest = seq
		w.bits[0] = 1
		return true
	}
	if seq > w.highest {
		shift := seq - w.highest
		if shift >= 2048 {
			w.bits = [32]uint64{}
		} else {
			ws := int(shift / 64)
			bs := shift % 64
			for i := 31; i >= 0; i-- {
				var v uint64
				if i >= ws {
					v = w.bits[i-ws] << bs
					if bs > 0 && i-ws >= 1 {
						v |= w.bits[i-ws-1] >> (64 - bs)
					}
				}
				w.bits[i] = v
			}
		}
		w.highest = seq
		w.bits[0] |= 1
		return true
	}
	diff := w.highest - seq
	if diff >= 2048 {
		return false
	}
	word := diff / 64
	mask := uint64(1) << (diff % 64)
	if w.bits[word]&mask != 0 {
		return false
	}
	w.bits[word] |= mask
	return true
}

// --- Delay-Guarded Brutal CC + token-bucket pacer ---

type brutalBucket struct {
	sec   uint64
	acked uint64
	lost  uint64
}

type brutalController struct {
	targetBPS      float64
	srtt           time.Duration
	minRTTCur      time.Duration
	minRTTPrev     time.Duration
	minRTTWinStart time.Time
	rttSamples     uint32
	buckets        [rudpBrutalBuckets]brutalBucket
	tokens         float64
	lastRefill     time.Time
	startedAt      time.Time
}

func newBrutalController(targetKBPS uint32, now time.Time) *brutalController {
	if targetKBPS < 500 {
		targetKBPS = 500
	}
	bps := float64(targetKBPS) * 1000.0
	burst := 2.0 * float64(maxRUDPWired)
	return &brutalController{
		targetBPS:      bps,
		srtt:           200 * time.Millisecond,
		minRTTCur:      200 * time.Millisecond,
		minRTTPrev:     200 * time.Millisecond,
		minRTTWinStart: now,
		tokens:         burst,
		lastRefill:     now,
		startedAt:      now,
	}
}

func (b *brutalController) minRTT() time.Duration {
	if b.minRTTPrev < b.minRTTCur {
		return b.minRTTPrev
	}
	return b.minRTTCur
}

func (b *brutalController) bucket(now time.Time) *brutalBucket {
	sec := uint64(now.Sub(b.startedAt) / time.Second)
	bk := &b.buckets[sec%rudpBrutalBuckets]
	if bk.sec != sec {
		*bk = brutalBucket{sec: sec}
	}
	return bk
}

func (b *brutalController) recordAck(n uint64, now time.Time) { b.bucket(now).acked += n }
func (b *brutalController) recordLoss(n uint64, now time.Time) { b.bucket(now).lost += n }

func (b *brutalController) updateRTT(sample time.Duration, now time.Time) {
	if sample < time.Millisecond {
		sample = time.Millisecond
	}
	if sample > 5*time.Second {
		sample = 5 * time.Second
	}
	if b.rttSamples == 0 {
		b.srtt = sample
		b.minRTTCur = sample
		b.minRTTPrev = sample
		b.minRTTWinStart = now
	} else {
		b.srtt = time.Duration(0.75*float64(b.srtt) + 0.25*float64(sample))
		if now.Sub(b.minRTTWinStart) >= rudpMinRTTWinDur {
			b.minRTTPrev = b.minRTTCur
			b.minRTTCur = sample
			b.minRTTWinStart = now
		} else if sample < b.minRTTCur {
			b.minRTTCur = sample
		}
	}
	b.rttSamples++
}

func (b *brutalController) sampleCount(now time.Time) uint64 {
	cur := uint64(now.Sub(b.startedAt) / time.Second)
	var tot uint64
	for _, bk := range b.buckets {
		if cur >= bk.sec && cur-bk.sec < rudpBrutalBuckets {
			tot += bk.acked + bk.lost
		}
	}
	return tot
}

func (b *brutalController) ackRate(now time.Time) float64 {
	cur := uint64(now.Sub(b.startedAt) / time.Second)
	var acked, lost uint64
	for _, bk := range b.buckets {
		if cur >= bk.sec && cur-bk.sec < rudpBrutalBuckets {
			acked += bk.acked
			lost += bk.lost
		}
	}
	tot := acked + lost
	if tot < rudpBrutalMinSample {
		return 1.0
	}
	r := float64(acked) / float64(tot)
	if r < rudpBrutalMinAck {
		return rudpBrutalMinAck
	}
	if r > 1.0 {
		return 1.0
	}
	return r
}

func (b *brutalController) delayScale() float64 {
	if b.rttSamples < 4 {
		return 1.0
	}
	srttMS := float64(b.srtt) / float64(time.Millisecond)
	minMS := float64(b.minRTT()) / float64(time.Millisecond)
	if srttMS > minMS+40.0 {
		s := (minMS + 25.0) / srttMS
		if s < 0.25 {
			return 0.25
		}
		if s > 1.0 {
			return 1.0
		}
		return s
	}
	return 1.0
}

func (b *brutalController) paceBPS(now time.Time) float64 {
	ds := b.delayScale()
	var full float64
	if ds < 1.0 {
		// Do not amplify send rate into a bloated queue.
		full = b.targetBPS * ds
	} else {
		compAck := b.ackRate(now)
		if compAck < rudpMaxLossCompAck {
			compAck = rudpMaxLossCompAck
		}
		full = b.targetBPS / compAck
	}
	ramp := b.srtt
	if ramp < 80*time.Millisecond {
		ramp = 80 * time.Millisecond
	}
	if elapsed := now.Sub(b.startedAt); elapsed < ramp {
		start := b.targetBPS
		if start > rudpBrutalInitCap {
			start = rudpBrutalInitCap
		}
		frac := float64(elapsed) / float64(ramp)
		return start + (full-start)*frac
	}
	return full
}

func (b *brutalController) cwndBytes(now time.Time) int {
	rtt := b.minRTT()
	if rtt < 80*time.Millisecond {
		rtt = 80 * time.Millisecond
	}
	bdp := int((b.paceBPS(now) / 8.0) * rtt.Seconds() * 1.5)
	if bdp < 64*1024 {
		return 64 * 1024
	}
	if bdp > rudpMaxCwndBytes {
		return rudpMaxCwndBytes
	}
	return bdp
}

func (b *brutalController) pto() time.Duration {
	d := time.Duration(float64(b.srtt)*1.25) + 30*time.Millisecond
	if d < 150*time.Millisecond {
		return 150 * time.Millisecond
	}
	if d > time.Second {
		return time.Second
	}
	return d
}

func (b *brutalController) tryConsume(n int, now time.Time) time.Duration {
	dt := now.Sub(b.lastRefill).Seconds()
	if dt < 0 {
		dt = 0
	} else if dt > 0.25 {
		dt = 0.25
	}
	b.lastRefill = now
	bps := b.paceBPS(now) / 8.0
	burst := 2.0 * float64(maxRUDPWired)
	b.tokens += bps * dt
	if b.tokens > burst {
		b.tokens = burst
	}
	need := float64(n)
	if b.tokens >= need {
		b.tokens -= need
		return 0
	}
	def := need - b.tokens
	if bps < 1000 {
		bps = 1000
	}
	wait := time.Duration(def / bps * float64(time.Second))
	if wait < 250*time.Microsecond {
		wait = 250 * time.Microsecond
	}
	return wait
}

func (b *brutalController) fecK(mode string, now time.Time) byte {
	switch mode {
	case "off":
		return 0
	case "on":
		return 6
	default: // "auto"
		loss := 1.0 - b.ackRate(now)
		if loss >= 0.10 {
			return 4
		}
		if loss >= 0.03 {
			return 8
		}
		return 0
	}
}

// --- Adaptive XOR FEC encoder/decoder ---

type rudpFECEncoder struct {
	gid uint32
	k   byte
	idx byte
	xor []byte
}

func (e *rudpFECEncoder) push(frames []byte, targetK byte) (tagged, parity []byte) {
	if e.gid == 0 {
		e.gid = 1
	}
	if len(frames) > rudpMaxFECFrames {
		pt := make([]byte, 1+len(frames))
		pt[0] = pktFlagNormal
		copy(pt[1:], frames)
		return pt, nil
	}
	k := e.k
	if e.idx == 0 {
		if targetK < 2 || targetK > 16 {
			pt := make([]byte, 1+len(frames))
			pt[0] = pktFlagNormal
			copy(pt[1:], frames)
			return pt, nil
		}
		k = targetK
		e.k = k
		e.xor = e.xor[:0]
	}
	need := 2 + len(frames)
	if len(e.xor) < need {
		old := e.xor
		e.xor = make([]byte, need)
		copy(e.xor, old)
	}
	e.xor[0] ^= byte(len(frames) >> 8)
	e.xor[1] ^= byte(len(frames))
	for i, v := range frames {
		e.xor[2+i] ^= v
	}

	tagged = make([]byte, rudpFECTagHdr+len(frames))
	tagged[0] = pktFlagFECData
	binary.BigEndian.PutUint32(tagged[1:5], e.gid)
	tagged[5] = e.idx
	tagged[6] = k
	copy(tagged[7:], frames)

	e.idx++
	if e.idx >= k {
		parity = make([]byte, rudpFECParityHdr+len(e.xor))
		parity[0] = pktFlagFECParity
		binary.BigEndian.PutUint32(parity[1:5], e.gid)
		parity[5] = k
		binary.BigEndian.PutUint16(parity[6:8], uint16(len(e.xor)))
		copy(parity[8:], e.xor)
		e.gid++
		if e.gid == 0 {
			e.gid = 1
		}
		e.idx = 0
		e.k = 0
		e.xor = e.xor[:0]
	}
	return tagged, parity
}

type rudpFECRecvGroup struct {
	k         byte
	received  map[byte][]byte
	parity    []byte
	recovered bool
}

type rudpFECDecoder struct {
	groups map[uint32]*rudpFECRecvGroup
	order  []uint32
}

func newRUDPFECDecoder() *rudpFECDecoder {
	return &rudpFECDecoder{groups: make(map[uint32]*rudpFECRecvGroup)}
}

func (d *rudpFECDecoder) get(gid uint32, k byte) *rudpFECRecvGroup {
	g, ok := d.groups[gid]
	if !ok {
		g = &rudpFECRecvGroup{k: k, received: make(map[byte][]byte, k)}
		d.groups[gid] = g
		d.order = append(d.order, gid)
		for len(d.order) > rudpFECRecvGroups {
			old := d.order[0]
			d.order = d.order[1:]
			delete(d.groups, old)
		}
	}
	return g
}

func (g *rudpFECRecvGroup) tryRecover() []byte {
	if g.recovered || g.k < 2 || len(g.received) != int(g.k)-1 || len(g.parity) < 2 {
		return nil
	}
	buf := make([]byte, len(g.parity))
	copy(buf, g.parity)
	for _, pkt := range g.received {
		if len(pkt) > len(buf) {
			ext := make([]byte, len(pkt))
			copy(ext, buf)
			buf = ext
		}
		for i, v := range pkt {
			buf[i] ^= v
		}
	}
	flen := int(binary.BigEndian.Uint16(buf[0:2]))
	if 2+flen > len(buf) || flen > rudpMaxFECFrames {
		return nil
	}
	g.recovered = true
	out := make([]byte, flen)
	copy(out, buf[2:2+flen])
	return out
}

func (d *rudpFECDecoder) insertData(gid uint32, idx, k byte, frames []byte) []byte {
	if k < 2 || k > 16 || idx >= k || len(frames) > rudpMaxFECFrames {
		return nil
	}
	g := d.get(gid, k)
	if g.k != k {
		return nil
	}
	if _, dup := g.received[idx]; dup {
		return nil
	}
	entry := make([]byte, 2+len(frames))
	binary.BigEndian.PutUint16(entry[0:2], uint16(len(frames)))
	copy(entry[2:], frames)
	g.received[idx] = entry
	return g.tryRecover()
}

func (d *rudpFECDecoder) insertParity(gid uint32, k byte, xorBytes []byte) []byte {
	if k < 2 || k > 16 || len(xorBytes) < 2 || len(xorBytes) > rudpMaxFECFrames+2 {
		return nil
	}
	g := d.get(gid, k)
	if g.k != k || g.parity != nil {
		return nil
	}
	g.parity = make([]byte, len(xorBytes))
	copy(g.parity, xorBytes)
	return g.tryRecover()
}

// --- Client RUDP stream (implements net.Conn semantics via Conn delegation) ---

type rudpInFlight struct {
	sentAt   time.Time
	size     int
	isParity bool
	frames   []rudpFrame
}

type rudpStream struct {
	sess    *rudpSession
	id      uint32
	writeCh chan struct{}
	readCh  chan struct{}
	dlWake  chan struct{}

	readDL  time.Time
	writeDL time.Time
	dlMu    sync.Mutex

	mu          sync.Mutex
	pending     []byte
	nextOffset  uint64
	maxSendOff  uint64
	finQueued   bool
	finSent     bool
	resetSent   bool
	resetErr    error

	recvNextOff uint64
	recvOOO     map[uint64][]byte
	recvBuf     []byte
	recvFinOff  *uint64
	recvConsumed uint64
	lastMaxSent uint64
	winPending  bool
	readClosed  bool
}

func (s *rudpStream) wakeRead() {
	select {
	case s.readCh <- struct{}{}:
	default:
	}
}

func (s *rudpStream) wakeWrite() {
	select {
	case s.writeCh <- struct{}{}:
	default:
	}
}

func (s *rudpStream) wakeDL() {
	s.dlMu.Lock()
	ch := s.dlWake
	s.dlWake = make(chan struct{})
	s.dlMu.Unlock()
	close(ch)
}

func (s *rudpStream) currentDLWake() chan struct{} {
	s.dlMu.Lock()
	defer s.dlMu.Unlock()
	return s.dlWake
}

func (s *rudpStream) SetDeadline(t time.Time) error {
	s.dlMu.Lock()
	s.readDL = t
	s.writeDL = t
	s.dlMu.Unlock()
	s.wakeDL()
	return nil
}

func (s *rudpStream) SetReadDeadline(t time.Time) error {
	s.dlMu.Lock()
	s.readDL = t
	s.dlMu.Unlock()
	s.wakeDL()
	return nil
}

func (s *rudpStream) SetWriteDeadline(t time.Time) error {
	s.dlMu.Lock()
	s.writeDL = t
	s.dlMu.Unlock()
	s.wakeDL()
	return nil
}

func (s *rudpStream) LocalAddr() net.Addr  { return &net.TCPAddr{} }
func (s *rudpStream) RemoteAddr() net.Addr { return &net.TCPAddr{} }

func (s *rudpStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.mu.Lock()
		if len(s.recvBuf) > 0 {
			n := copy(p, s.recvBuf)
			if n < len(s.recvBuf) {
				s.recvBuf = s.recvBuf[n:]
				if cap(s.recvBuf) > 64*1024 && len(s.recvBuf) < cap(s.recvBuf)/2 {
					comp := make([]byte, len(s.recvBuf))
					copy(comp, s.recvBuf)
					s.recvBuf = comp
				}
			} else {
				s.recvBuf = nil
			}
			s.recvConsumed += uint64(n)
			needWin := s.recvConsumed+rudpClientInitWin >= s.lastMaxSent+rudpWinReplenish && !s.winPending
			var maxOff uint64
			if needWin {
				maxOff = s.recvConsumed + rudpClientInitWin
				s.lastMaxSent = maxOff
				s.winPending = true
			}
			s.mu.Unlock()
			if needWin {
				s.sess.queueWindowUpdate(s.id, maxOff)
			}
			return n, nil
		}
		if s.recvFinOff != nil && s.recvNextOff >= *s.recvFinOff {
			s.mu.Unlock()
			return 0, io.EOF
		}
		if s.resetErr != nil {
			err := s.resetErr
			s.mu.Unlock()
			return 0, err
		}
		if s.readClosed || s.sess.isClosed() {
			s.mu.Unlock()
			return 0, io.EOF
		}
		s.mu.Unlock()

		s.dlMu.Lock()
		dl := s.readDL
		s.dlMu.Unlock()
		var timer <-chan time.Time
		var t *time.Timer
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, errTimeout()
			}
			t = time.NewTimer(d)
			timer = t.C
		}
		wake := s.currentDLWake()
		select {
		case <-s.readCh:
		case <-s.sess.done:
		case <-wake:
		case <-timer:
			return 0, errTimeout()
		}
		if t != nil {
			t.Stop()
		}
	}
}

func (s *rudpStream) Write(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		s.mu.Lock()
		if s.resetErr != nil {
			err := s.resetErr
			s.mu.Unlock()
			return written, err
		}
		if s.finQueued || s.sess.isClosed() {
			s.mu.Unlock()
			return written, errRUDPClosed
		}
		if len(s.pending) < rudpMaxPending {
			avail := rudpMaxPending - len(s.pending)
			chunk := p[written:]
			if len(chunk) > avail {
				chunk = chunk[:avail]
			}
			s.pending = append(s.pending, chunk...)
			written += len(chunk)
			s.mu.Unlock()
			s.sess.enqueueRR(s.id)
			s.sess.signal()
			continue
		}
		s.mu.Unlock()

		s.dlMu.Lock()
		dl := s.writeDL
		s.dlMu.Unlock()
		var timer <-chan time.Time
		var t *time.Timer
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return written, errTimeout()
			}
			t = time.NewTimer(d)
			timer = t.C
		}
		wake := s.currentDLWake()
		select {
		case <-s.writeCh:
		case <-s.sess.done:
		case <-wake:
		case <-timer:
			return written, errTimeout()
		}
		if t != nil {
			t.Stop()
		}
	}
	return written, nil
}

func (s *rudpStream) CloseWrite() error {
	s.mu.Lock()
	if !s.finQueued && s.resetErr == nil {
		s.finQueued = true
		s.mu.Unlock()
		s.sess.enqueueRR(s.id)
		s.sess.signal()
		return nil
	}
	s.mu.Unlock()
	return nil
}

func (s *rudpStream) Close() error {
	s.mu.Lock()
	s.readClosed = true
	if !s.finQueued && s.resetErr == nil {
		s.finQueued = true
	}
	s.mu.Unlock()
	s.wakeRead()
	s.wakeWrite()
	s.sess.enqueueRR(s.id)
	s.sess.signal()
	return nil
}

type rudpStringAddr string

func (a rudpStringAddr) Network() string { return "udp" }
func (a rudpStringAddr) String() string  { return string(a) }

func errTimeout() error {
	return &net.OpError{Op: "io", Net: "mirage-rudp", Err: timeoutErr{}}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// --- Client RUDP session ---

type rudpSession struct {
	client      *Client
	connID      uint64
	cipherSuite byte
	sendAEAD    cipher.AEAD
	recvAEAD cipher.AEAD
	cc       *brutalController
	fecMode  string
	fecEnc   rudpFECEncoder
	fecDec   *rudpFECDecoder

	done    chan struct{}
	wake    chan struct{}
	inCh    chan []byte
	closeOnce   sync.Once
	closed      atomic.Bool
	lastAckRate atomic.Uint64
	hasAckSamp  atomic.Bool

	mu          sync.Mutex
	streams     map[uint32]*rudpStream
	sendRR      []uint32
	ctrlQ       []rudpFrame
	retransQ    []rudpFrame
	udpQ        []rudpFrame
	winUpdates  map[uint32]uint64
	nextSID     uint32
	nextPktNum    uint64
	inFlight      map[uint64]rudpInFlight
	bytesInFly    int
	highestAck    uint64
	pendingParity [][]byte

	recvWin     rudpReplayWindow
	recvSet     map[uint64]struct{}
	recvLargest uint64
	recvLargAt  time.Time
	recvAckTot  uint32
	recvLostTot uint32
	ackNeeded   bool
	unackData   int
	ackDeadline time.Time
	lastRecvAt  time.Time
	lastPingAt  time.Time
	ptoDeadline time.Time
	lastRetrans time.Time
	startedAt   time.Time

	udpWaitMu   sync.Mutex
	udpWaiters  map[uint32]chan udpReply
}

func (s *rudpSession) isClosed() bool { return s.closed.Load() }

func (s *rudpSession) recentAckRate() float64 {
	return math.Float64frombits(s.lastAckRate.Load())
}

func (s *rudpSession) hasAckSamples() bool {
	return s.hasAckSamp.Load()
}

func (s *rudpSession) recordAckStats(now time.Time) {
	if s.cc.sampleCount(now) >= rudpBrutalMinSample {
		s.lastAckRate.Store(math.Float64bits(s.cc.ackRate(now)))
		s.hasAckSamp.Store(true)
	}
}

func (s *rudpSession) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *rudpSession) enqueueRR(sid uint32) {
	s.mu.Lock()
	for _, x := range s.sendRR {
		if x == sid {
			s.mu.Unlock()
			return
		}
	}
	s.sendRR = append(s.sendRR, sid)
	s.mu.Unlock()
}

func (s *rudpSession) queueWindowUpdate(sid uint32, maxOff uint64) {
	s.mu.Lock()
	s.winUpdates[sid] = maxOff
	s.mu.Unlock()
	s.signal()
}

func (s *rudpSession) closeWithErr(err error) {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.mu.Lock()
		s.ctrlQ = append(s.ctrlQ, rudpFrame{typ: frameConnClose, reason: 0})
		for _, st := range s.streams {
			st.mu.Lock()
			if st.resetErr == nil {
				st.resetErr = err
			}
			st.mu.Unlock()
			st.wakeRead()
			st.wakeWrite()
		}
		s.mu.Unlock()
		close(s.done)
		s.signal()
	})
}

func (s *rudpSession) openStream(target TargetAddr) (*rudpStream, error) {
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return nil, errRUDPClosed
	}
	if len(s.streams) >= rudpMaxStreams {
		s.mu.Unlock()
		return nil, errors.New("mirage: RUDP stream limit reached")
	}
	sid := s.nextSID
	s.nextSID += 2
	if s.nextSID == 0 {
		s.nextSID = 1
	}
	tgt := target
	st := &rudpStream{
		sess:        s,
		id:          sid,
		writeCh:     make(chan struct{}, 1),
		readCh:      make(chan struct{}, 1),
		dlWake:      make(chan struct{}),
		maxSendOff:  rudpServerInitWin,
		recvOOO:     make(map[uint64][]byte),
		lastMaxSent: rudpClientInitWin,
	}
	s.streams[sid] = st
	// Prioritize STREAM_OPEN in ctrlQ so new connections bypass bulk queues and cwnd.
	s.ctrlQ = append(s.ctrlQ, rudpFrame{typ: frameStreamOpen, streamID: sid, target: tgt})
	s.mu.Unlock()
	s.signal()
	return st, nil
}

func (s *rudpSession) sendUDP(udpSID uint32, target TargetAddr, payload []byte) error {
	if len(payload) > rudpMaxStreamData {
		return errors.New("mirage: UDP datagram exceeds RUDP limit")
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return errRUDPClosed
	}
	if len(s.udpQ) < 512 {
		s.udpQ = append(s.udpQ, rudpFrame{typ: frameUDPDatagram, streamID: udpSID, target: target, data: cp})
	}
	s.mu.Unlock()
	s.signal()
	return nil
}

func (s *rudpSession) registerUDP(sid uint32, ch chan udpReply) {
	s.udpWaitMu.Lock()
	s.udpWaiters[sid] = ch
	s.udpWaitMu.Unlock()
}

func (s *rudpSession) unregisterUDP(sid uint32) {
	s.udpWaitMu.Lock()
	delete(s.udpWaiters, sid)
	s.udpWaitMu.Unlock()
}

func (s *rudpSession) nowMS() uint32 {
	return uint32(time.Since(s.startedAt) / time.Millisecond)
}

func (s *rudpSession) handleIncoming(wire []byte, now time.Time, decBuf *[]byte) {
	cid, pn, pt, err := openRUDPPacket(s.recvAEAD, wire, *decBuf)
	if err != nil || cid != s.connID || len(pt) == 0 {
		return
	}
	*decBuf = pt
	if !s.recvWin.checkAndMark(pn) {
		return
	}
	s.lastRecvAt = now

	pflag := pt[0]
	body := pt[1:]
	var recovered []byte
	var framesBytes []byte
	switch pflag {
	case pktFlagNormal:
		framesBytes = body
	case pktFlagFECData:
		if len(body) >= 6 {
			gid := binary.BigEndian.Uint32(body[0:4])
			idx, k := body[4], body[5]
			framesBytes = body[6:]
			recovered = s.fecDec.insertData(gid, idx, k, framesBytes)
		}
	case pktFlagFECParity:
		if len(body) >= 7 {
			gid := binary.BigEndian.Uint32(body[0:4])
			k := body[4]
			xlen := int(binary.BigEndian.Uint16(body[5:7]))
			if 7+xlen == len(body) {
				recovered = s.fecDec.insertParity(gid, k, body[7:])
			}
		}
	}
	sawGap := s.recvLargest > 0 && (pn > s.recvLargest+1 || pn < s.recvLargest)
	accepted := true
	if len(framesBytes) > 0 {
		accepted = s.processFrames(framesBytes, now, true, sawGap)
	}
	if accepted {
		s.recvAckTot++
		if pn > s.recvLargest {
			if s.recvLargest > 0 && pn > s.recvLargest+1 {
				g := pn - s.recvLargest - 1
				if g > 1024 {
					g = 1024
				}
				s.recvLostTot += uint32(g)
			}
			s.recvLargest = pn
			s.recvLargAt = now
		}
		s.recvSet[pn] = struct{}{}
		if len(s.recvSet) > 2048 {
			cutoff := uint64(0)
			if s.recvLargest > 1500 {
				cutoff = s.recvLargest - 1500
			}
			for k := range s.recvSet {
				if k < cutoff {
					delete(s.recvSet, k)
				}
			}
		}
	}
	if len(recovered) > 0 && s.processFrames(recovered, now, false, false) {
		s.recvAckTot++
	}
}

func (s *rudpSession) processFrames(raw []byte, now time.Time, countForAck, sawGap bool) bool {
	frames, err := decodeRUDPFrames(raw)
	if err != nil {
		return false
	}
	sawReliable := false
	allAccepted := true
	for _, f := range frames {
		switch f.typ {
		case frameAck:
			s.processACK(f.ack, now)
		case framePing:
			sawReliable = true
			s.mu.Lock()
			s.ctrlQ = append(s.ctrlQ, rudpFrame{typ: framePong, tsMS: f.tsMS})
			s.mu.Unlock()
		case framePong:
			rttMS := s.nowMS() - f.tsMS
			if rttMS > 0 && rttMS < 5000 {
				s.cc.updateRTT(time.Duration(rttMS)*time.Millisecond, now)
			}
		case frameConnClose:
			s.closeWithErr(errRUDPClosed)
			return true
		case frameStreamData:
			sawReliable = true
			if !s.handleStreamData(f.streamID, f.offset, f.fin, f.data) {
				allAccepted = false
			}
		case frameStreamReset:
			sawReliable = true
			s.mu.Lock()
			st := s.streams[f.streamID]
			delete(s.streams, f.streamID)
			s.mu.Unlock()
			if st != nil {
				st.mu.Lock()
				st.resetErr = errRUDPStreamReset
				st.mu.Unlock()
				st.wakeRead()
				st.wakeWrite()
			}
		case frameStreamWindow:
			sawReliable = true
			s.mu.Lock()
			st := s.streams[f.streamID]
			s.mu.Unlock()
			if st != nil {
				st.mu.Lock()
				if f.maxOffset > st.maxSendOff {
					st.maxSendOff = f.maxOffset
				}
				st.mu.Unlock()
				st.wakeWrite()
				s.enqueueRR(f.streamID)
			}
		case frameUDPDatagram:
			s.udpWaitMu.Lock()
			ch := s.udpWaiters[f.streamID]
			s.udpWaitMu.Unlock()
			if ch != nil {
				var src net.Addr
				if f.target.IP != nil {
					src = &net.UDPAddr{IP: f.target.IP, Port: int(f.target.Port)}
				} else {
					src = rudpStringAddr(f.target.String())
				}
				select {
				case ch <- udpReply{payload: f.data, src: src}:
				default:
				}
			}
		}
	}
	if allAccepted && countForAck && sawReliable {
		s.ackNeeded = true
		s.unackData++
		if sawGap || s.unackData >= 2 {
			s.ackDeadline = now
		} else if s.ackDeadline.IsZero() {
			s.ackDeadline = now.Add(rudpAckDelay)
		}
	}
	return allAccepted
}

func (s *rudpSession) processACK(ack rudpAckFrame, now time.Time) {
	if ack.largestAcked > s.highestAck {
		s.highestAck = ack.largestAcked
	}
	intervals := ack.intervals()
	var ackedCount uint64
	var rttSample time.Duration
	for pn, pkt := range s.inFlight {
		hit := false
		for _, iv := range intervals {
			if pn >= iv[0] && pn <= iv[1] {
				hit = true
				break
			}
		}
		if hit {
			delete(s.inFlight, pn)
			s.bytesInFly -= pkt.size
			if s.bytesInFly < 0 {
				s.bytesInFly = 0
			}
			ackedCount++
			if pn == ack.largestAcked {
				raw := now.Sub(pkt.sentAt) - time.Duration(ack.ackDelayMS)*time.Millisecond
				if raw < time.Millisecond {
					raw = time.Millisecond
				}
				rttSample = raw
			}
		}
	}
	if ackedCount > 0 {
		s.cc.recordAck(ackedCount, now)
	}
	if rttSample > 0 {
		s.cc.updateRTT(rttSample, now)
	}
	// RFC 9002 packet-threshold (3) + time-threshold (9/8 * srtt, min 25ms) loss detection.
	lossDelay := time.Duration(float64(s.cc.srtt) * 9.0 / 8.0)
	if lossDelay < 25*time.Millisecond {
		lossDelay = 25 * time.Millisecond
	}
	parityExpire := s.cc.pto() * 2
	var pktCutoff uint64
	if s.highestAck > rudpReorderThresh {
		pktCutoff = s.highestAck - rudpReorderThresh
	}
	var lostPNs []uint64
	for pn, pkt := range s.inFlight {
		if pkt.isParity && now.Sub(pkt.sentAt) >= parityExpire {
			lostPNs = append(lostPNs, pn)
			continue
		}
		if (s.highestAck > rudpReorderThresh && pn <= pktCutoff) ||
			(pn < s.highestAck && now.Sub(pkt.sentAt) >= lossDelay) {
			lostPNs = append(lostPNs, pn)
		}
	}
	if len(lostPNs) > 0 {
		sort.Slice(lostPNs, func(i, j int) bool { return lostPNs[i] < lostPNs[j] })
		s.mu.Lock()
		for _, pn := range lostPNs {
			pkt := s.inFlight[pn]
			delete(s.inFlight, pn)
			s.bytesInFly -= pkt.size
			if s.bytesInFly < 0 {
				s.bytesInFly = 0
			}
			if !pkt.isParity {
				s.retransQ = append(s.retransQ, pkt.frames...)
			}
		}
		s.mu.Unlock()
		s.cc.recordLoss(uint64(len(lostPNs)), now)
	}
	s.recordAckStats(now)
	s.updatePTODeadline()
}

func (s *rudpSession) updatePTODeadline() {
	var oldest time.Time
	for _, p := range s.inFlight {
		if p.isParity {
			continue
		}
		if oldest.IsZero() || p.sentAt.Before(oldest) {
			oldest = p.sentAt
		}
	}
	if oldest.IsZero() {
		s.ptoDeadline = time.Time{}
		return
	}
	s.ptoDeadline = oldest.Add(s.cc.pto())
}

func (s *rudpSession) handlePTO(now time.Time) {
	if len(s.inFlight) == 0 {
		s.ptoDeadline = time.Time{}
		return
	}
	parityExpire := s.cc.pto() * 2
	for pn, p := range s.inFlight {
		if p.isParity && now.Sub(p.sentAt) >= parityExpire {
			delete(s.inFlight, pn)
			s.bytesInFly -= p.size
			if s.bytesInFly < 0 {
				s.bytesInFly = 0
			}
		}
	}
	if now.Sub(s.lastRetrans) < rudpPTOCooldown {
		s.ptoDeadline = now.Add(rudpPTOCooldown)
		return
	}
	s.lastRetrans = now
	cutoff := now.Add(-s.cc.pto())
	var exp []uint64
	for pn, p := range s.inFlight {
		if !p.isParity && !p.sentAt.After(cutoff) {
			exp = append(exp, pn)
		}
	}
	if len(exp) == 0 {
		s.updatePTODeadline()
		return
	}
	sort.Slice(exp, func(i, j int) bool { return exp[i] < exp[j] })
	if len(exp) > rudpPTOMaxBatch {
		exp = exp[:rudpPTOMaxBatch]
	}
	s.mu.Lock()
	for _, pn := range exp {
		pkt := s.inFlight[pn]
		delete(s.inFlight, pn)
		s.bytesInFly -= pkt.size
		if s.bytesInFly < 0 {
			s.bytesInFly = 0
		}
		s.retransQ = append(s.retransQ, pkt.frames...)
	}
	s.mu.Unlock()
	s.cc.recordLoss(uint64(len(exp)), now)
	s.recordAckStats(now)
	s.updatePTODeadline()
}

func (s *rudpSession) handleStreamData(sid uint32, offset uint64, fin bool, data []byte) bool {
	s.mu.Lock()
	st := s.streams[sid]
	s.mu.Unlock()
	if st == nil {
		return true
	}
	st.mu.Lock()
	if st.readClosed {
		st.mu.Unlock()
		return true
	}
	maxAllowed := st.recvConsumed + rudpClientInitWin + 65536
	if offset > maxAllowed {
		st.mu.Unlock()
		return false
	}
	end := offset + uint64(len(data))
	if fin {
		fo := end
		st.recvFinOff = &fo
	}
	if end > st.recvNextOff {
		slice := data
		insOff := offset
		if offset < st.recvNextOff {
			trim := int(st.recvNextOff - offset)
			slice = data[trim:]
			insOff = st.recvNextOff
		}
		if len(slice) > 0 {
			if _, exists := st.recvOOO[insOff]; !exists {
				st.recvOOO[insOff] = slice
			}
		}
		for {
			chunk, ok := st.recvOOO[st.recvNextOff]
			if !ok {
				break
			}
			delete(st.recvOOO, st.recvNextOff)
			st.recvBuf = append(st.recvBuf, chunk...)
			st.recvNextOff += uint64(len(chunk))
		}
	}
	shouldWake := len(st.recvBuf) > 0 || (st.recvFinOff != nil && st.recvNextOff >= *st.recvFinOff)
	st.mu.Unlock()
	if shouldWake {
		st.wakeRead()
	}
	return true
}

func (s *rudpSession) buildACK(now time.Time) (rudpFrame, bool) {
	if !s.ackNeeded || len(s.recvSet) == 0 {
		return rudpFrame{}, false
	}
	d := now.Sub(s.recvLargAt) / time.Millisecond
	if d > 0xffff {
		d = 0xffff
	}
	a := buildACKFrame(s.recvLargest, s.recvSet, uint16(d), s.recvAckTot, s.recvLostTot)
	s.ackNeeded = false
	s.unackData = 0
	s.ackDeadline = time.Time{}
	return rudpFrame{typ: frameAck, ack: a}, true
}

func (s *rudpSession) collectPacket(now time.Time) ([]rudpFrame, bool) {
	var frames []rudpFrame
	used := 0
	budget := rudpMaxFECFrames

	if !s.ackDeadline.IsZero() && !now.Before(s.ackDeadline) {
		if af, ok := s.buildACK(now); ok {
			used += af.lenHint()
			frames = append(frames, af)
		}
	}
	canSendData := s.bytesInFly < s.cc.cwndBytes(now)

	s.mu.Lock()
	for sid, maxOff := range s.winUpdates {
		delete(s.winUpdates, sid)
		if st := s.streams[sid]; st != nil {
			st.mu.Lock()
			st.winPending = false
			st.mu.Unlock()
		}
		s.ctrlQ = append(s.ctrlQ, rudpFrame{typ: frameStreamWindow, streamID: sid, maxOffset: maxOff})
	}
	for len(s.ctrlQ) > 0 {
		n := s.ctrlQ[0].lenHint()
		if used+n > budget {
			break
		}
		frames = append(frames, s.ctrlQ[0])
		s.ctrlQ = s.ctrlQ[1:]
		used += n
	}
	for len(s.retransQ) > 0 {
		n := s.retransQ[0].lenHint()
		if used+n > budget {
			break
		}
		frames = append(frames, s.retransQ[0])
		s.retransQ = s.retransQ[1:]
		used += n
	}
	for len(s.udpQ) > 0 {
		n := s.udpQ[0].lenHint()
		if n > budget {
			s.udpQ = s.udpQ[1:]
			continue
		}
		if used+n > budget {
			break
		}
		frames = append(frames, s.udpQ[0])
		s.udpQ = s.udpQ[1:]
		used += n
	}
	// Two-pass round-robin: interactive streams (<= 4 KiB pending) strictly ahead of bulk.
	if canSendData {
		var interactive, bulk []uint32
		for _, sid := range s.sendRR {
			st := s.streams[sid]
			if st == nil {
				continue
			}
			st.mu.Lock()
			isInt := len(st.pending) <= rudpInteractiveMax
			st.mu.Unlock()
			if isInt {
				interactive = append(interactive, sid)
			} else {
				bulk = append(bulk, sid)
			}
		}
		ordered := append(interactive, bulk...)
		s.sendRR = s.sendRR[:0]
		for _, sid := range ordered {
			if budget-used < 24 {
				s.sendRR = append(s.sendRR, sid)
				continue
			}
			st := s.streams[sid]
			if st == nil {
				continue
			}
			requeue := false
			reap := false
			st.mu.Lock()
			if st.resetErr != nil {
				st.mu.Unlock()
				delete(s.streams, sid)
				continue
			}
			room := budget - used
			if room >= 17 {
				winLeft := int(st.maxSendOff - st.nextOffset)
				if st.maxSendOff < st.nextOffset {
					winLeft = 0
				}
				maxChunk := room - 16
				if maxChunk > rudpMaxStreamData {
					maxChunk = rudpMaxStreamData
				}
				if maxChunk > winLeft {
					maxChunk = winLeft
				}
				if len(st.pending) > 0 && maxChunk > 0 {
					n := len(st.pending)
					if n > maxChunk {
						n = maxChunk
					}
					chunk := make([]byte, n)
					copy(chunk, st.pending[:n])
					if n < len(st.pending) {
						st.pending = st.pending[n:]
						if cap(st.pending) > 64*1024 && len(st.pending) < cap(st.pending)/2 {
							comp := make([]byte, len(st.pending))
							copy(comp, st.pending)
							st.pending = comp
						}
					} else {
						st.pending = nil
					}
					off := st.nextOffset
					st.nextOffset += uint64(n)
					fin := st.finQueued && len(st.pending) == 0 && !st.finSent
					if fin {
						st.finSent = true
					}
					used += 16 + n
					frames = append(frames, rudpFrame{typ: frameStreamData, streamID: sid, offset: off, fin: fin, data: chunk})
					if len(st.pending) < 384*1024 {
						st.wakeWrite()
					}
					requeue = len(st.pending) > 0 || (st.finQueued && !st.finSent)
					if st.finSent && st.readClosed && len(st.pending) == 0 {
						reap = true
					}
				} else if len(st.pending) == 0 && st.finQueued && !st.finSent {
					st.finSent = true
					off := st.nextOffset
					used += 16
					frames = append(frames, rudpFrame{typ: frameStreamData, streamID: sid, offset: off, fin: true})
					if st.readClosed {
						reap = true
					}
				} else if len(st.pending) > 0 {
					requeue = true
				}
			} else {
				requeue = true
			}
			st.mu.Unlock()
			if reap {
				delete(s.streams, sid)
			} else if requeue {
				s.sendRR = append(s.sendRR, sid)
			}
		}
	}
	s.mu.Unlock()

	if len(frames) > 0 && s.ackNeeded {
		hasAck := false
		for _, f := range frames {
			if f.typ == frameAck {
				hasAck = true
				break
			}
		}
		maxRanges := len(s.recvSet)
		if maxRanges > rudpMaxAckRanges {
			maxRanges = rudpMaxAckRanges
		}
		if !hasAck && used+maxRanges*4+22 <= budget {
			if af, ok := s.buildACK(now); ok {
				frames = append([]rudpFrame{af}, frames...)
			}
		}
	}

	pureAck := len(frames) > 0
	for _, f := range frames {
		if f.typ != frameAck && f.typ != framePong {
			pureAck = false
			break
		}
	}
	return frames, pureAck
}

func (s *rudpSession) hasQueuedData() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.ctrlQ) > 0 || len(s.retransQ) > 0 || len(s.sendRR) > 0
}

func estimateRUDPWireSize(frames []rudpFrame) int {
	sz := 40
	for _, f := range frames {
		sz += f.lenHint()
	}
	if sz < 64 {
		return 64
	}
	if sz > maxRUDPWired {
		return maxRUDPWired
	}
	return sz
}

func (s *rudpSession) sendParityPacket(conn net.Conn, parity []byte, now time.Time, wbuf *[]byte) {
	ppn := s.nextPktNum
	s.nextPktNum++
	pw, err := sealRUDPPacket(s.sendAEAD, s.connID, ppn, parity, *wbuf)
	if err != nil {
		return
	}
	*wbuf = pw
	if _, err := conn.Write(pw); err == nil {
		s.bytesInFly += len(pw)
		s.inFlight[ppn] = rudpInFlight{sentAt: now, size: len(pw), isParity: true}
	}
}

func (s *rudpSession) sendFrames(conn net.Conn, frames []rudpFrame, pureAck bool, now time.Time, fbuf, wbuf *[]byte) {
	*fbuf = (*fbuf)[:0]
	hasReliable := false
	hasCtrl := false
	hasStreamData := false
	for _, f := range frames {
		var err error
		*fbuf, err = f.encode(*fbuf)
		if err != nil {
			return
		}
		if f.isRetransmittable() {
			hasReliable = true
		}
		switch f.typ {
		case frameStreamOpen, frameStreamReset, frameStreamWindow:
			hasCtrl = true
		case frameStreamData:
			hasStreamData = true
		}
	}
	var pt, parity []byte
	if hasReliable && !pureAck {
		k := s.cc.fecK(s.fecMode, now)
		pt, parity = s.fecEnc.push(*fbuf, k)
	} else {
		pt = make([]byte, 1+len(*fbuf))
		pt[0] = pktFlagNormal
		copy(pt[1:], *fbuf)
	}
	pn := s.nextPktNum
	s.nextPktNum++
	wire, err := sealRUDPPacket(s.sendAEAD, s.connID, pn, pt, *wbuf)
	if err != nil {
		return
	}
	*wbuf = wire
	if _, err := conn.Write(wire); err == nil && !pureAck {
		var retrans []rudpFrame
		for _, f := range frames {
			if f.isRetransmittable() {
				retrans = append(retrans, f)
			}
		}
		if len(retrans) > 0 {
			s.bytesInFly += len(wire)
			s.inFlight[pn] = rudpInFlight{sentAt: now, size: len(wire), frames: retrans}
			if s.ptoDeadline.IsZero() {
				s.ptoDeadline = now.Add(s.cc.pto())
			}
		}
	}
	// Enqueue FEC parity for paced transmission (never burst unpaced).
	if len(parity) > 0 && len(s.pendingParity) < rudpMaxPendingPar {
		s.pendingParity = append(s.pendingParity, parity)
	}
	// Proactive paced duplicate for critical control/tail packets under >=3% loss.
	if !pureAck && s.fecMode != "off" && 1.0-s.cc.ackRate(now) >= 0.03 && len(s.pendingParity) < rudpMaxPendingPar {
		if hasCtrl || (hasStreamData && len(*fbuf) <= rudpSmallTailDupLen && !s.hasQueuedData()) {
			dup := make([]byte, 1+len(*fbuf))
			dup[0] = pktFlagNormal
			copy(dup[1:], *fbuf)
			s.pendingParity = append(s.pendingParity, dup)
		}
	}
}

func tuneRUDPClientSocket(c net.Conn) {
	cur := c
	for i := 0; i < 6 && cur != nil; i++ {
		if uc, ok := cur.(*net.UDPConn); ok {
			_ = uc.SetReadBuffer(rudpSocketBufBytes)
			_ = uc.SetWriteBuffer(rudpSocketBufBytes)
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

func (s *rudpSession) run(initConn net.Conn) {
	active := initConn
	readerDone := make(chan struct{})
	startReader := func(c net.Conn, stop <-chan struct{}) {
		go func() {
			buf := make([]byte, 2048)
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				n, err := c.Read(buf)
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						continue
					}
					if errors.Is(err, syscall.ECONNREFUSED) {
						continue
					}
					select {
					case <-stop:
					case <-readerDone:
					}
					return
				}
				if n > 0 {
					cp := make([]byte, n)
					copy(cp, buf[:n])
					select {
					case s.inCh <- cp:
					default:
					}
				}
			}
		}()
	}

	curStop := make(chan struct{})
	startReader(active, curStop)

	hopEnabled := len(s.client.portRanges) > 0
	hopInterval := s.client.cfg.HopInterval
	if hopInterval < 5*time.Second {
		hopInterval = 5 * time.Second
	}
	nextHop := time.Now().Add(hopInterval)
	var stallSince time.Time
	var decBuf, fbuf, wbuf []byte
	defer func() {
		close(curStop)
		close(readerDone)
		_ = active.Close()
		s.closeWithErr(errRUDPClosed)
	}()

	for !s.closed.Load() {
		now := time.Now()
		if now.Sub(s.lastRecvAt) > rudpIdleTimeout {
			return
		}
		if s.client.auto != nil {
			blackout := len(s.inFlight) > 0 && now.Sub(s.lastRecvAt) >= 6*time.Second
			choked := s.cc.sampleCount(now) >= rudpBrutalMinSample &&
				s.cc.ackRate(now) <= 0.62 &&
				s.cc.srtt > s.cc.minRTT()+300*time.Millisecond
			if blackout {
				s.client.auto.recordRUDPFailure(now, s.client.auto.cfg.rudpStallBackoff)
				return
			}
			if choked {
				if stallSince.IsZero() {
					stallSince = now
				} else if now.Sub(stallSince) >= 5*time.Second {
					s.client.auto.recordRUDPFailure(now, s.client.auto.cfg.rudpStallBackoff)
					return
				}
			} else {
				stallSince = time.Time{}
			}
		}
		if hopEnabled && !now.Before(nextHop) {
			nextHop = now.Add(hopInterval)
			ctx, cancel := context.WithTimeout(s.client.poolCtx, 3*time.Second)
			nc, err := s.client.dialNativeUDP(ctx)
			cancel()
			if err == nil {
				tuneRUDPClientSocket(nc)
				oldStop := curStop
				oldConn := active
				curStop = make(chan struct{})
				active = nc
				startReader(active, curStop)
				go func(st chan struct{}, oc net.Conn) {
					t := time.NewTimer(3 * time.Second)
					select {
					case <-t.C:
					case <-s.done:
					}
					t.Stop()
					close(st)
					_ = oc.Close()
				}(oldStop, oldConn)
				s.mu.Lock()
				s.ctrlQ = append(s.ctrlQ, rudpFrame{typ: framePing, tsMS: s.nowMS()})
				s.mu.Unlock()
			}
		}
		if !s.ptoDeadline.IsZero() && !now.Before(s.ptoDeadline) {
			s.handlePTO(now)
		}
		if now.Sub(s.lastPingAt) >= rudpKeepaliveEvery {
			s.lastPingAt = now
			s.mu.Lock()
			s.ctrlQ = append(s.ctrlQ, rudpFrame{typ: framePing, tsMS: s.nowMS()})
			s.mu.Unlock()
		}

		for i := 0; i < rudpMaxRXDrain; i++ {
			select {
			case pkt := <-s.inCh:
				rxNow := time.Now()
				s.handleIncoming(pkt, rxNow, &decBuf)
				if !s.ackDeadline.IsZero() && !rxNow.Before(s.ackDeadline) {
					i = rudpMaxRXDrain
				}
			default:
				i = rudpMaxRXDrain
			}
		}

		sentAny := false
		for i := 0; i < rudpMaxTXBurst && !s.closed.Load(); i++ {
			now := time.Now()
			ackDue := !s.ackDeadline.IsZero() && !now.Before(s.ackDeadline)
			if !ackDue && len(s.pendingParity) > 0 {
				parity := s.pendingParity[0]
				s.pendingParity = s.pendingParity[1:]
				sentAny = true
				est := len(parity) + rudpHdrLen + aeadTagLen
				if est > maxRUDPWired {
					est = maxRUDPWired
				}
				for {
					wait := s.cc.tryConsume(est, time.Now())
					if wait == 0 {
						break
					}
					t := time.NewTimer(wait)
					select {
					case <-s.done:
						t.Stop()
						return
					case pkt := <-s.inCh:
						t.Stop()
						s.handleIncoming(pkt, time.Now(), &decBuf)
					case <-t.C:
					}
				}
				s.sendParityPacket(active, parity, time.Now(), &wbuf)
				continue
			}
			frames, pureAck := s.collectPacket(now)
			if len(frames) == 0 {
				break
			}
			sentAny = true
			if !pureAck {
				est := estimateRUDPWireSize(frames)
				for {
					wait := s.cc.tryConsume(est, time.Now())
					if wait == 0 {
						break
					}
					t := time.NewTimer(wait)
					select {
					case <-s.done:
						t.Stop()
						return
					case pkt := <-s.inCh:
						t.Stop()
						s.handleIncoming(pkt, time.Now(), &decBuf)
					case <-t.C:
					}
				}
			}
			s.sendFrames(active, frames, pureAck, time.Now(), &fbuf, &wbuf)
		}
		if !sentAny {
			wait := 200 * time.Millisecond
			now = time.Now()
			if !s.ackDeadline.IsZero() {
				if d := s.ackDeadline.Sub(now); d < wait {
					wait = d
				}
			}
			if !s.ptoDeadline.IsZero() {
				if d := s.ptoDeadline.Sub(now); d < wait {
					wait = d
				}
			}
			if d := s.lastPingAt.Add(rudpKeepaliveEvery).Sub(now); d < wait {
				wait = d
			}
			if hopEnabled {
				if d := nextHop.Sub(now); d < wait {
					wait = d
				}
			}
			if wait < time.Millisecond {
				wait = time.Millisecond
			}
			t := time.NewTimer(wait)
			select {
			case <-s.done:
				t.Stop()
				return
			case <-s.wake:
				t.Stop()
			case pkt := <-s.inCh:
				t.Stop()
				s.handleIncoming(pkt, time.Now(), &decBuf)
			case <-t.C:
			}
		}
	}
}

// --- Client RUDP manager ---

type rudpClient struct {
	client  *Client
	mu      sync.Mutex
	sess    *rudpSession
	dialing chan struct{}
	nextAt  time.Time
	udpSeq  atomic.Uint32
}

func newRUDPClient(c *Client) *rudpClient {
	return &rudpClient{client: c}
}

func (r *rudpClient) getOrConnect(ctx context.Context) (*rudpSession, error) {
	for {
		r.mu.Lock()
		if r.sess != nil && !r.sess.isClosed() {
			s := r.sess
			r.mu.Unlock()
			return s, nil
		}
		if r.client.cfg.Transport == TransportAuto && time.Now().Before(r.nextAt) {
			r.mu.Unlock()
			return nil, errors.New("mirage: RUDP auto backoff active")
		}
		if r.dialing != nil {
			wait := r.dialing
			r.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		done := make(chan struct{})
		r.dialing = done
		r.mu.Unlock()

		s, err := r.handshake(ctx)

		r.mu.Lock()
		r.dialing = nil
		close(done)
		if err != nil {
			if r.client.cfg.Transport == TransportAuto && ctx.Err() == nil {
				r.nextAt = time.Now().Add(rudpAutoReprobe)
			}
			r.mu.Unlock()
			return nil, err
		}
		r.sess = s
		r.nextAt = time.Time{}
		r.mu.Unlock()
		return s, nil
	}
}

func (r *rudpClient) current() *rudpSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sess != nil && !r.sess.isClosed() {
		return r.sess
	}
	return nil
}

func (r *rudpClient) Close() {
	r.mu.Lock()
	s := r.sess
	r.sess = nil
	r.mu.Unlock()
	if s != nil {
		s.closeWithErr(errRUDPClosed)
	}
}

func (r *rudpClient) handshake(ctx context.Context) (*rudpSession, error) {
	conn, err := r.client.dialNativeUDP(ctx)
	if err != nil {
		return nil, err
	}
	tuneRUDPClientSocket(conn)

	var cidBuf [8]byte
	if _, err := rand.Read(cidBuf[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	connID := binary.LittleEndian.Uint64(cidBuf[:])
	if connID == 0 {
		connID = 1
	}
	curve := ecdh.X25519()
	cPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	var cEphPub [32]byte
	copy(cEphPub[:], cPriv.PublicKey().Bytes())
	offer, prefer := clientCipherOffer(r.client.cfg.Cipher)
	fecMode := r.client.cfg.FEC
	if fecMode == "" {
		fecMode = "auto"
	}
	var flags byte
	if fecMode != "off" {
		flags |= rudpInitFlagFEC
	}
	downMB := r.client.cfg.DownMbps
	if downMB <= 0 {
		downMB = 50
	}
	upMB := r.client.cfg.UpMbps
	if upMB <= 0 {
		upMB = 20
	}

	initNonces := make(map[uint64][24]byte)
	var acc rudpAcceptPayload
	var creatorSeq uint64
	gotAccept := false
	rbuf := make([]byte, 2048)

	for attempt := 0; attempt < rudpHandshakeTries && !gotAccept; attempt++ {
		if ctx.Err() != nil {
			_ = conn.Close()
			return nil, ctx.Err()
		}
		now := uint64(time.Now().Unix())
		initPkt := rudpInitPayload{
			connID:       connID,
			timestamp:    now,
			cEphPub:      cEphPub,
			cipherOffer:  offer,
			cipherPrefer: prefer,
			downKBPS:     uint32(downMB * 1000),
			upKBPS:       uint32(upMB * 1000),
			flags:        flags,
		}
		pl, err := initPkt.encode()
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		var rnd [nonce24Len + 2]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		wire, err := encodeUDPDatagramWithRandom(r.client.udpCache, udpPacket{
			direction: udpDirRUDPInit,
			sessionID: connID,
			seq:       uint64(attempt),
			timestamp: now,
			addr:      TargetAddr{None: true},
			payload:   pl,
		}, now, r.client.cfg.Shaping.UDPMaxWireSize, 0, rnd)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		var n24 [24]byte
		copy(n24[:], wire[:24])
		initNonces[uint64(attempt)] = n24
		_, _ = conn.Write(wire)

		deadline := time.Now().Add(rudpHandshakeRetry)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		for time.Now().Before(deadline) {
			_ = conn.SetReadDeadline(deadline)
			n, err := conn.Read(rbuf)
			if err != nil {
				break
			}
			rnow := uint64(time.Now().Unix())
			pkt, err := decodeUDPDatagramCached(r.client.udpCache, rbuf[:n], rnow, r.client.cfg.MaxClockSkewSecs)
			if err != nil || pkt.direction != udpDirRUDPAccept || pkt.sessionID != connID {
				continue
			}
			parsed, err := decodeRUDPAccept(pkt.payload)
			if err != nil || parsed.connID != connID {
				continue
			}
			if _, ok := initNonces[pkt.seq]; !ok {
				continue
			}
			acc = parsed
			creatorSeq = pkt.seq
			gotAccept = true
			break
		}
	}
	if !gotAccept {
		_ = conn.Close()
		return nil, errors.New("mirage: RUDP handshake timed out (UDP blocked?)")
	}

	sPub, err := curve.NewPublicKey(acc.sEphPub[:])
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	sharedSlice, err := cPriv.ECDH(sPub)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	var shared [32]byte
	copy(shared[:], sharedSlice)
	c2sKey, s2cKey := deriveRUDPKeys(r.client.cfg.PSK, shared, connID, initNonces[creatorSeq], acc.serverSalt, cEphPub, acc.sEphPub, acc.chosenCipher)
	sendAEAD, err := newDataAEAD(acc.chosenCipher, c2sKey)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	recvAEAD, err := newDataAEAD(acc.chosenCipher, s2cKey)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	now := time.Now()
	sess := &rudpSession{
		client:      r.client,
		connID:      connID,
		cipherSuite: acc.chosenCipher,
		sendAEAD:    sendAEAD,
		recvAEAD:    recvAEAD,
		cc:          newBrutalController(acc.grantedUpKBPS, now),
		fecMode:     fecMode,
		fecDec:      newRUDPFECDecoder(),
		done:        make(chan struct{}),
		wake:        make(chan struct{}, 1),
		inCh:        make(chan []byte, 2048),
		streams:     make(map[uint32]*rudpStream),
		winUpdates:  make(map[uint32]uint64),
		nextSID:     1,
		nextPktNum:  1,
		inFlight:    make(map[uint64]rudpInFlight),
		recvSet:     make(map[uint64]struct{}),
		recvLargAt:  now,
		lastRecvAt:  now,
		lastPingAt:  now,
		lastRetrans: now,
		startedAt:   now,
		udpWaiters:  make(map[uint32]chan udpReply),
	}
	sess.lastAckRate.Store(math.Float64bits(1.0))
	go sess.run(conn)
	return sess, nil
}
