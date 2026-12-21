package mirage

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math/big"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

const (
	aeadTagLen = 16
	nonce12Len = 12
	nonce24Len = 24
	salt16Len  = 16
)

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
	blake3.DeriveKey(out[:], "mirage-v1-tcp-client-hdr", ikm[:])
	return out
}

func deriveTCPClientBodyKey(psk [32]byte, clientSalt [16]byte) [32]byte {
	var ikm [48]byte
	copy(ikm[:32], psk[:])
	copy(ikm[32:], clientSalt[:])
	var out [32]byte
	blake3.DeriveKey(out[:], "mirage-v1-tcp-client-body", ikm[:])
	return out
}

func deriveTCPServerKey(psk [32]byte, clientSalt, serverSalt [16]byte) [32]byte {
	var ikm [64]byte
	copy(ikm[:32], psk[:])
	copy(ikm[32:48], clientSalt[:])
	copy(ikm[48:64], serverSalt[:])
	var out [32]byte
	blake3.DeriveKey(out[:], "mirage-v1-tcp-server-hdr", ikm[:])
	return out
}

func deriveSessionKeys(psk, shared, clientEphPub, serverEphPub [32]byte, clientSalt, serverSalt [16]byte) sessionKeys {
	var transcriptInput [96]byte
	copy(transcriptInput[0:16], clientSalt[:])
	copy(transcriptInput[16:32], serverSalt[:])
	copy(transcriptInput[32:64], clientEphPub[:])
	copy(transcriptInput[64:96], serverEphPub[:])
	transcript := blake3.Sum256(transcriptInput[:])

	var ikm [96]byte
	copy(ikm[0:32], psk[:])
	copy(ikm[32:64], shared[:])
	copy(ikm[64:96], transcript[:])

	var master [32]byte
	blake3.DeriveKey(master[:], "mirage-v1-session-master", ikm[:])

	var keys sessionKeys
	blake3.DeriveKey(keys.c2sData[:], "mirage-v1-c2s-data", master[:])
	blake3.DeriveKey(keys.s2cData[:], "mirage-v1-s2c-data", master[:])
	blake3.DeriveKey(keys.c2sLen[:], "mirage-v1-c2s-len", master[:])
	blake3.DeriveKey(keys.s2cLen[:], "mirage-v1-s2c-len", master[:])
	clear(master[:])
	clear(ikm[:])
	return keys
}

func rekeyDirection(dataKey, lenKey *[32]byte) {
	var newData, newLen [32]byte
	blake3.DeriveKey(newData[:], "mirage-v1-rekey-data", dataKey[:])
	blake3.DeriveKey(newLen[:], "mirage-v1-rekey-len", lenKey[:])
	*dataKey = newData
	*lenKey = newLen
}

func deriveUDPEpochKey(psk [32]byte, epoch uint64) [32]byte {
	var ikm [40]byte
	copy(ikm[:32], psk[:])
	binary.BigEndian.PutUint64(ikm[32:40], epoch)
	var out [32]byte
	blake3.DeriveKey(out[:], "mirage-v1-udp-epoch", ikm[:])
	return out
}

func seqToNonce(seq uint64) [nonce12Len]byte {
	var n [nonce12Len]byte
	binary.BigEndian.PutUint64(n[4:12], seq)
	return n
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

func xaeadEncrypt(key [32]byte, nonce [nonce24Len]byte, aad, pt []byte) ([]byte, error) {
	c, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, err
	}
	return c.Seal(nil, nonce[:], pt, aad), nil
}

func xaeadDecrypt(key [32]byte, nonce [nonce24Len]byte, aad, ct []byte) ([]byte, error) {
	c, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, err
	}
	return c.Open(nil, nonce[:], ct, aad)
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
