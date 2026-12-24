package mirage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math/big"
	"runtime"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/sys/cpu"
	"lukechampine.com/blake3"
)

const (
	aeadTagLen = 16
	nonce12Len = 12
	nonce24Len = 24
	salt16Len  = 16

	cipherAES256GCM         byte = 0x01
	cipherChaCha20Poly1305  byte = 0x02
	cipherBitAES256GCM      byte = 1 << 0
	cipherBitChaCha20Poly   byte = 1 << 1
)

func cipherBit(suite byte) byte {
	switch suite {
	case cipherAES256GCM:
		return cipherBitAES256GCM
	case cipherChaCha20Poly1305:
		return cipherBitChaCha20Poly
	default:
		return 0
	}
}

func hasHardwareAES() bool {
	// golang.org/x/sys/cpu leaves ARM64 flags unset on Darwin/iOS (empty cpu_other_arm64.go);
	// all Apple Silicon and 64-bit iOS chips support ARMv8 AES+PMULL (matches Go stdlib internal/cpu).
	if (runtime.GOOS == "darwin" || runtime.GOOS == "ios") && runtime.GOARCH == "arm64" {
		return true
	}
	return (cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ) || (cpu.ARM64.HasAES && cpu.ARM64.HasPMULL)
}

func clientCipherOffer(pref CipherPreference) (offer byte, prefer byte) {
	switch pref {
	case CipherAES256GCM:
		return cipherBitAES256GCM, cipherAES256GCM
	case CipherChaCha20Poly1305:
		return cipherBitChaCha20Poly, cipherChaCha20Poly1305
	default:
		if hasHardwareAES() {
			return cipherBitAES256GCM | cipherBitChaCha20Poly, cipherAES256GCM
		}
		return cipherBitAES256GCM | cipherBitChaCha20Poly, cipherChaCha20Poly1305
	}
}

type sessionKeys struct {
	c2sData [32]byte
	s2cData [32]byte
	c2sLen  [32]byte
	s2cLen  [32]byte
}

func fillRandom(b []byte) error {
	_, err := rand.Read(b)
	return err
}

func randomRangeInt(minVal, maxVal int) (int, error) {
	if minVal >= maxVal {
		return minVal, nil
	}
	span := big.NewInt(int64(maxVal - minVal + 1))
	n, err := rand.Int(rand.Reader, span)
	if err != nil {
		return 0, err
	}
	return minVal + int(n.Int64()), nil
}

func randomBool(prob float64) bool {
	if prob <= 0 {
		return false
	}
	if prob >= 1 {
		return true
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return false
	}
	v := float64(binary.LittleEndian.Uint64(buf[:])) / (float64(^uint64(0)) + 1.0)
	return v < prob
}

func deriveTCPClientHdrKey(psk [32]byte, clientSalt [16]byte) [32]byte {
	var ikm [48]byte
	copy(ikm[:32], psk[:])
	copy(ikm[32:], clientSalt[:])
	var out [32]byte
	blake3.DeriveKey(out[:], "mirage-v2-tcp-client-hdr", ikm[:])
	return out
}

func deriveTCPClientBodyKey(psk [32]byte, clientSalt [16]byte) [32]byte {
	var ikm [48]byte
	copy(ikm[:32], psk[:])
	copy(ikm[32:], clientSalt[:])
	var out [32]byte
	blake3.DeriveKey(out[:], "mirage-v2-tcp-client-body", ikm[:])
	return out
}

func deriveTCPServerKey(psk [32]byte, clientSalt, serverSalt [16]byte) [32]byte {
	var ikm [64]byte
	copy(ikm[:32], psk[:])
	copy(ikm[32:48], clientSalt[:])
	copy(ikm[48:64], serverSalt[:])
	var out [32]byte
	blake3.DeriveKey(out[:], "mirage-v2-tcp-server-hdr", ikm[:])
	return out
}

func deriveSessionKeys(psk, shared, clientEphPub, serverEphPub [32]byte, clientSalt, serverSalt [16]byte, protoVer, chosenCipher byte) sessionKeys {
	var transcriptInput [98]byte
	copy(transcriptInput[0:16], clientSalt[:])
	copy(transcriptInput[16:32], serverSalt[:])
	copy(transcriptInput[32:64], clientEphPub[:])
	copy(transcriptInput[64:96], serverEphPub[:])
	transcriptInput[96] = protoVer
	transcriptInput[97] = chosenCipher
	transcript := blake3.Sum256(transcriptInput[:])

	var ikm [96]byte
	copy(ikm[0:32], psk[:])
	copy(ikm[32:64], shared[:])
	copy(ikm[64:96], transcript[:])

	var master [32]byte
	blake3.DeriveKey(master[:], "mirage-v2-session-master", ikm[:])

	var keys sessionKeys
	blake3.DeriveKey(keys.c2sData[:], "mirage-v2-c2s-data", master[:])
	blake3.DeriveKey(keys.s2cData[:], "mirage-v2-s2c-data", master[:])
	blake3.DeriveKey(keys.c2sLen[:], "mirage-v2-c2s-len", master[:])
	blake3.DeriveKey(keys.s2cLen[:], "mirage-v2-s2c-len", master[:])
	clear(master[:])
	clear(ikm[:])
	return keys
}

func rekeyDirection(dataKey, lenKey *[32]byte) {
	var newData, newLen [32]byte
	blake3.DeriveKey(newData[:], "mirage-v2-rekey-data", dataKey[:])
	blake3.DeriveKey(newLen[:], "mirage-v2-rekey-len", lenKey[:])
	*dataKey = newData
	*lenKey = newLen
}

func deriveUDPEpochKey(psk [32]byte, epoch uint64) [32]byte {
	var ikm [40]byte
	copy(ikm[:32], psk[:])
	binary.BigEndian.PutUint64(ikm[32:40], epoch)
	var out [32]byte
	blake3.DeriveKey(out[:], "mirage-v2-udp-epoch", ikm[:])
	return out
}

func seqToNonce(seq uint64) [nonce12Len]byte {
	var n [nonce12Len]byte
	binary.BigEndian.PutUint64(n[4:12], seq)
	return n
}

func newDataAEAD(suite byte, key [32]byte) (cipher.AEAD, error) {
	switch suite {
	case cipherAES256GCM:
		blk, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case cipherChaCha20Poly1305:
		return chacha20poly1305.New(key[:])
	default:
		return nil, errors.New("mirage: unsupported cipher suite")
	}
}

func aeadEncrypt(key [32]byte, nonce [nonce12Len]byte, aad, pt []byte) ([]byte, error) {
	c, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, err
	}
	return c.Seal(nil, nonce[:], pt, aad), nil
}

func aeadDecrypt(key [32]byte, nonce [nonce12Len]byte, aad, ct []byte) ([]byte, error) {
	c, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, err
	}
	return c.Open(nil, nonce[:], ct, aad)
}

// xaes256gcm implements the C2SP XAES-256-GCM extended-nonce AEAD using Go stdlib AES-GCM.
type xaes256gcm struct {
	block cipher.Block
	k1    [16]byte
}

func newXAES256GCM(key [32]byte) (*xaes256gcm, error) {
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	var l [16]byte
	blk.Encrypt(l[:], l[:])
	var k1 [16]byte
	var msb byte
	for i := 15; i >= 0; i-- {
		newMSB := l[i] >> 7
		k1[i] = (l[i] << 1) | msb
		msb = newMSB
	}
	k1[15] ^= msb * 0x87
	return &xaes256gcm{block: blk, k1: k1}, nil
}

func (x *xaes256gcm) deriveSubkey(noncePrefix []byte) [32]byte {
	var m1, m2 [16]byte
	m1[0], m1[1], m1[2], m1[3] = 0x00, 0x01, 0x58, 0x00
	copy(m1[4:], noncePrefix[:12])
	m2[0], m2[1], m2[2], m2[3] = 0x00, 0x02, 0x58, 0x00
	copy(m2[4:], noncePrefix[:12])
	for i := 0; i < 16; i++ {
		m1[i] ^= x.k1[i]
		m2[i] ^= x.k1[i]
	}
	var subkey [32]byte
	x.block.Encrypt(subkey[:16], m1[:])
	x.block.Encrypt(subkey[16:], m2[:])
	return subkey
}

func (x *xaes256gcm) newGCM(nonce []byte) (cipher.AEAD, []byte, error) {
	if len(nonce) != nonce24Len {
		return nil, nil, errors.New("mirage: XAES-256-GCM requires 24-byte nonce")
	}
	subkey := x.deriveSubkey(nonce[:12])
	blk, err := aes.NewCipher(subkey[:])
	clear(subkey[:])
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, nil, err
	}
	return gcm, nonce[12:24], nil
}

func (x *xaes256gcm) Seal(dst, nonce, pt, aad []byte) ([]byte, error) {
	gcm, n, err := x.newGCM(nonce)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(dst, n, pt, aad), nil
}

func (x *xaes256gcm) Open(dst, nonce, ct, aad []byte) ([]byte, error) {
	gcm, n, err := x.newGCM(nonce)
	if err != nil {
		return nil, err
	}
	return gcm.Open(dst, n, ct, aad)
}

type udpEpochCache struct {
	psk   [32]byte
	mu    sync.Mutex
	slots [2]struct {
		epoch  uint64
		cipher *xaes256gcm
	}
}

func newUDPEpochCache(psk [32]byte) *udpEpochCache {
	return &udpEpochCache{psk: psk}
}

func (c *udpEpochCache) getOrInit(epoch uint64) (*xaes256gcm, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.slots {
		if c.slots[i].cipher != nil && c.slots[i].epoch == epoch {
			return c.slots[i].cipher, nil
		}
	}
	key := deriveUDPEpochKey(c.psk, epoch)
	xa, err := newXAES256GCM(key)
	clear(key[:])
	if err != nil {
		return nil, err
	}
	c.slots[0] = c.slots[1]
	c.slots[1].epoch = epoch
	c.slots[1].cipher = xa
	return xa, nil
}

func xaeadEncrypt(key [32]byte, nonce [nonce24Len]byte, aad, pt []byte) ([]byte, error) {
	xa, err := newXAES256GCM(key)
	if err != nil {
		return nil, err
	}
	return xa.Seal(nil, nonce[:], pt, aad)
}

func xaeadDecrypt(key [32]byte, nonce [nonce24Len]byte, aad, ct []byte) ([]byte, error) {
	xa, err := newXAES256GCM(key)
	if err != nil {
		return nil, err
	}
	return xa.Open(nil, nonce[:], ct, aad)
}

func x25519Keypair() (*ecdh.PrivateKey, [32]byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, [32]byte{}, err
	}
	var pub [32]byte
	copy(pub[:], priv.PublicKey().Bytes())
	return priv, pub, nil
}

func x25519DH(priv *ecdh.PrivateKey, peerPub [32]byte) ([32]byte, error) {
	var out [32]byte
	peer, err := ecdh.X25519().NewPublicKey(peerPub[:])
	if err != nil {
		return out, err
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		return out, err
	}
	var allZero byte
	for _, b := range shared {
		allZero |= b
	}
	if allZero == 0 {
		return out, errors.New("mirage: non-contributory X25519 shared secret")
	}
	copy(out[:], shared)
	return out, nil
}
