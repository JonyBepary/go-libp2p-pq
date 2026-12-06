package noise

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	// HFSProtocolName is the Noise HFS suite name specified by libp2p/specs#727.
	HFSProtocolName = "Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256"

	// HFSID is the default multistream protocol ID for hybrid PQ Noise HFS
	// matching the cross-implementation interop matrix (0.2.0). Callers may also
	// pass HFSIDv01 when interoperating with draft 0.1.0 builds.
	HFSID    = "/noise-mlkem768-hfs/0.2.0"
	HFSIDv01 = "/noise-mlkem768-hfs/0.1.0"

	dhKeySize = 32
	macSize   = chacha20poly1305.Overhead
)

type cipherState interface {
	Encrypt(out, ad, plaintext []byte) ([]byte, error)
	Decrypt(out, ad, ciphertext []byte) ([]byte, error)
}

type hfsDHKeypair struct {
	Private [dhKeySize]byte
	Public  [dhKeySize]byte
}

func generateHFSDHKeypair(rng io.Reader) (hfsDHKeypair, error) {
	var kp hfsDHKeypair
	if rng == nil {
		rng = rand.Reader
	}
	if _, err := io.ReadFull(rng, kp.Private[:]); err != nil {
		return kp, err
	}
	pub, err := curve25519.X25519(kp.Private[:], curve25519.Basepoint)
	if err != nil {
		return kp, err
	}
	copy(kp.Public[:], pub)
	return kp, nil
}

func hfsDH(priv, pub [dhKeySize]byte) ([]byte, error) {
	// curve25519.X25519 rejects low-order points that produce an all-zero shared secret.
	return curve25519.X25519(priv[:], pub[:])
}

type hfsCipherState struct {
	k      [32]byte
	aead   cipher.AEAD
	n      uint64
	hasKey bool
}

func (cs *hfsCipherState) initializeKey(k [32]byte) error {
	aead, err := chacha20poly1305.New(k[:])
	if err != nil {
		return err
	}
	cs.k = k
	cs.aead = aead
	cs.n = 0
	cs.hasKey = true
	return nil
}

func (cs *hfsCipherState) nonceBytes() [12]byte {
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], cs.n)
	return nonce
}

func (cs *hfsCipherState) Encrypt(out, ad, plaintext []byte) ([]byte, error) {
	if !cs.hasKey {
		return append(out, plaintext...), nil
	}
	if cs.n == math.MaxUint64 {
		return nil, errors.New("noise hfs: nonce exhausted")
	}
	nonce := cs.nonceBytes()
	res := cs.aead.Seal(out, nonce[:], plaintext, ad)
	cs.n++
	return res, nil
}

func (cs *hfsCipherState) Decrypt(out, ad, ciphertext []byte) ([]byte, error) {
	if !cs.hasKey {
		return append(out, ciphertext...), nil
	}
	if cs.n == math.MaxUint64 {
		return nil, errors.New("noise hfs: nonce exhausted")
	}
	nonce := cs.nonceBytes()
	res, err := cs.aead.Open(out, nonce[:], ciphertext, ad)
	if err != nil {
		return nil, err
	}
	cs.n++
	return res, nil
}

func hkdf2SHA256(chainingKey []byte, ikm []byte) (out1, out2 [32]byte) {
	mac := hmac.New(sha256.New, chainingKey)
	if len(ikm) > 0 {
		mac.Write(ikm)
	}
	tempKey := mac.Sum(nil)

	mac1 := hmac.New(sha256.New, tempKey)
	mac1.Write([]byte{0x01})
	copy(out1[:], mac1.Sum(nil))

	mac2 := hmac.New(sha256.New, tempKey)
	mac2.Write(out1[:])
	mac2.Write([]byte{0x02})
	copy(out2[:], mac2.Sum(nil))

	clear(tempKey)
	return out1, out2
}

type hfsSymmetricState struct {
	cs hfsCipherState
	ck [32]byte
	h  [32]byte
}

func (ss *hfsSymmetricState) initializeSymmetric(protocolName string) {
	if len(protocolName) <= 32 {
		copy(ss.h[:], protocolName)
	} else {
		ss.h = sha256.Sum256([]byte(protocolName))
	}
	ss.ck = ss.h
	ss.cs = hfsCipherState{}
}

func (ss *hfsSymmetricState) mixHash(data []byte) {
	h := sha256.New()
	h.Write(ss.h[:])
	h.Write(data)
	copy(ss.h[:], h.Sum(nil))
}

func (ss *hfsSymmetricState) mixKey(ikm []byte) error {
	newCK, tempK := hkdf2SHA256(ss.ck[:], ikm)
	ss.ck = newCK
	defer clear(tempK[:])
	return ss.cs.initializeKey(tempK)
}

func (ss *hfsSymmetricState) encryptAndHash(out, plaintext []byte) ([]byte, error) {
	start := len(out)
	res, err := ss.cs.Encrypt(out, ss.h[:], plaintext)
	if err != nil {
		return nil, err
	}
	ss.mixHash(res[start:])
	return res, nil
}

func (ss *hfsSymmetricState) decryptAndHash(out, ciphertext []byte) ([]byte, error) {
	res, err := ss.cs.Decrypt(out, ss.h[:], ciphertext)
	if err != nil {
		return nil, err
	}
	ss.mixHash(ciphertext)
	return res, nil
}

func (ss *hfsSymmetricState) split() (*hfsCipherState, *hfsCipherState, error) {
	k1, k2 := hkdf2SHA256(ss.ck[:], nil)
	clear(ss.ck[:])
	defer clear(k1[:])
	defer clear(k2[:])

	cs1 := new(hfsCipherState)
	if err := cs1.initializeKey(k1); err != nil {
		return nil, nil, err
	}
	cs2 := new(hfsCipherState)
	if err := cs2.initializeKey(k2); err != nil {
		return nil, nil, err
	}
	return cs1, cs2, nil
}

type hfsHandshakeConfig struct {
	Initiator       bool
	StaticKeypair   hfsDHKeypair
	Prologue        []byte
	StrictEmptyMsgA bool

	// Deterministic hooks for cross-language test vector verification only.
	fixedEphemeralDH *hfsDHKeypair
	fixedKEMPub      *mlkem768.PublicKey
	fixedKEMPriv     *mlkem768.PrivateKey
	fixedEncapSeed   []byte
}

// hfsHandshakeState implements Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256:
//
//	-> e, e1
//	<- e, ee, ekem1, s, es
//	-> s, se
type hfsHandshakeState struct {
	ss  hfsSymmetricState
	cfg hfsHandshakeConfig

	e            hfsDHKeypair
	re           [dhKeySize]byte
	rs           [dhKeySize]byte
	kemPub       *mlkem768.PublicKey
	kemPriv      *mlkem768.PrivateKey
	remoteKEMPub *mlkem768.PublicKey

	msgIndex int
}

func newHFSHandshakeState(cfg hfsHandshakeConfig) *hfsHandshakeState {
	hs := &hfsHandshakeState{cfg: cfg}
	hs.ss.initializeSymmetric(HFSProtocolName)
	hs.ss.mixHash(cfg.Prologue)
	return hs
}

func (hs *hfsHandshakeState) HandshakeHash() []byte {
	out := make([]byte, len(hs.ss.h))
	copy(out, hs.ss.h[:])
	return out
}

func (hs *hfsHandshakeState) PeerStatic() []byte {
	out := make([]byte, dhKeySize)
	copy(out, hs.rs[:])
	return out
}

// WriteMessage writes the next outbound Noise HFS handshake message onto out.
// On message index 2 (initiator -> s, se), it returns both cipher states.
func (hs *hfsHandshakeState) WriteMessage(out, payload []byte) ([]byte, *hfsCipherState, *hfsCipherState, error) {
	switch hs.msgIndex {
	case 0:
		if !hs.cfg.Initiator {
			return nil, nil, nil, errors.New("noise hfs: responder cannot write message A")
		}
		if err := hs.initEphemeralDH(); err != nil {
			return nil, nil, nil, err
		}
		if hs.cfg.fixedKEMPub != nil && hs.cfg.fixedKEMPriv != nil {
			hs.kemPub = hs.cfg.fixedKEMPub
			hs.kemPriv = hs.cfg.fixedKEMPriv
		} else {
			pk, sk, err := mlkem768.GenerateKeyPair(rand.Reader)
			if err != nil {
				return nil, nil, nil, err
			}
			hs.kemPub = pk
			hs.kemPriv = sk
		}

		// e
		out = append(out, hs.e.Public[:]...)
		hs.ss.mixHash(hs.e.Public[:])

		// e1
		var e1Buf [mlkem768.PublicKeySize]byte
		hs.kemPub.Pack(e1Buf[:])
		var err error
		out, err = hs.ss.encryptAndHash(out, e1Buf[:])
		if err != nil {
			return nil, nil, nil, err
		}

		// payload
		out, err = hs.ss.encryptAndHash(out, payload)
		if err != nil {
			return nil, nil, nil, err
		}
		hs.msgIndex++
		return out, nil, nil, nil

	case 1:
		if hs.cfg.Initiator {
			return nil, nil, nil, errors.New("noise hfs: initiator cannot write message B")
		}
		if err := hs.initEphemeralDH(); err != nil {
			return nil, nil, nil, err
		}

		// e
		out = append(out, hs.e.Public[:]...)
		hs.ss.mixHash(hs.e.Public[:])

		// ee
		eeSS, err := hfsDH(hs.e.Private, hs.re)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("noise hfs: ee DH failed: %w", err)
		}
		defer clear(eeSS)
		if err := hs.ss.mixKey(eeSS); err != nil {
			return nil, nil, nil, err
		}

		// ekem1: encapsulate to initiator's e1 and encrypt+hash ciphertext under ee key
		var ct [mlkem768.CiphertextSize]byte
		var kemSS [mlkem768.SharedKeySize]byte
		defer clear(kemSS[:])
		hs.remoteKEMPub.EncapsulateTo(ct[:], kemSS[:], hs.cfg.fixedEncapSeed)
		out, err = hs.ss.encryptAndHash(out, ct[:])
		if err != nil {
			return nil, nil, nil, err
		}
		if err := hs.ss.mixKey(kemSS[:]); err != nil {
			return nil, nil, nil, err
		}

		// s
		out, err = hs.ss.encryptAndHash(out, hs.cfg.StaticKeypair.Public[:])
		if err != nil {
			return nil, nil, nil, err
		}

		// es
		esSS, err := hfsDH(hs.cfg.StaticKeypair.Private, hs.re)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("noise hfs: es DH failed: %w", err)
		}
		defer clear(esSS)
		if err := hs.ss.mixKey(esSS); err != nil {
			return nil, nil, nil, err
		}

		// payload
		out, err = hs.ss.encryptAndHash(out, payload)
		if err != nil {
			return nil, nil, nil, err
		}
		hs.msgIndex++
		return out, nil, nil, nil

	case 2:
		if !hs.cfg.Initiator {
			return nil, nil, nil, errors.New("noise hfs: responder cannot write message C")
		}

		// s
		var err error
		out, err = hs.ss.encryptAndHash(out, hs.cfg.StaticKeypair.Public[:])
		if err != nil {
			return nil, nil, nil, err
		}

		// se
		seSS, err := hfsDH(hs.cfg.StaticKeypair.Private, hs.re)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("noise hfs: se DH failed: %w", err)
		}
		defer clear(seSS)
		if err := hs.ss.mixKey(seSS); err != nil {
			return nil, nil, nil, err
		}

		// payload
		out, err = hs.ss.encryptAndHash(out, payload)
		if err != nil {
			return nil, nil, nil, err
		}
		hs.msgIndex++

		cs1, cs2, err := hs.ss.split()
		if err != nil {
			return nil, nil, nil, err
		}
		return out, cs1, cs2, nil

	default:
		return nil, nil, nil, errors.New("noise hfs: handshake already complete")
	}
}

// ReadMessage processes the next inbound Noise HFS handshake message.
// On message index 2 (responder <- s, se), it returns both cipher states.
func (hs *hfsHandshakeState) ReadMessage(out, msg []byte) ([]byte, *hfsCipherState, *hfsCipherState, error) {
	switch hs.msgIndex {
	case 0:
		if hs.cfg.Initiator {
			return nil, nil, nil, errors.New("noise hfs: initiator cannot read message A")
		}
		const minLen = dhKeySize + mlkem768.PublicKeySize
		if len(msg) < minLen {
			return nil, nil, nil, fmt.Errorf("noise hfs: message A too short (%d < %d)", len(msg), minLen)
		}
		if hs.cfg.StrictEmptyMsgA && len(msg) > minLen {
			return nil, nil, nil, fmt.Errorf("noise hfs: message A must have empty payload per specs#727 (got %d extra bytes)", len(msg)-minLen)
		}

		// e
		copy(hs.re[:], msg[:dhKeySize])
		hs.ss.mixHash(hs.re[:])

		// e1
		e1Bytes, err := hs.ss.decryptAndHash(nil, msg[dhKeySize:minLen])
		if err != nil {
			return nil, nil, nil, err
		}
		pk := new(mlkem768.PublicKey)
		if err := pk.Unpack(e1Bytes); err != nil {
			return nil, nil, nil, fmt.Errorf("noise hfs: invalid e1 public key: %w", err)
		}
		hs.remoteKEMPub = pk

		// payload
		pt, err := hs.ss.decryptAndHash(out, msg[minLen:])
		if err != nil {
			return nil, nil, nil, err
		}
		hs.msgIndex++
		return pt, nil, nil, nil

	case 1:
		if !hs.cfg.Initiator {
			return nil, nil, nil, errors.New("noise hfs: responder cannot read message B")
		}
		const ctEncLen = mlkem768.CiphertextSize + macSize
		const rsEncLen = dhKeySize + macSize
		const minLen = dhKeySize + ctEncLen + rsEncLen + macSize
		if len(msg) < minLen {
			return nil, nil, nil, fmt.Errorf("noise hfs: message B too short (%d < %d)", len(msg), minLen)
		}

		// e
		copy(hs.re[:], msg[:dhKeySize])
		hs.ss.mixHash(hs.re[:])

		// ee
		eeSS, err := hfsDH(hs.e.Private, hs.re)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("noise hfs: ee DH failed: %w", err)
		}
		defer clear(eeSS)
		if err := hs.ss.mixKey(eeSS); err != nil {
			return nil, nil, nil, err
		}

		// ekem1
		ctEnd := dhKeySize + ctEncLen
		ct, err := hs.ss.decryptAndHash(nil, msg[dhKeySize:ctEnd])
		if err != nil {
			return nil, nil, nil, fmt.Errorf("noise hfs: decrypt ekem1 failed: %w", err)
		}
		var kemSS [mlkem768.SharedKeySize]byte
		defer clear(kemSS[:])
		hs.kemPriv.DecapsulateTo(kemSS[:], ct)
		hs.kemPriv = nil
		if err := hs.ss.mixKey(kemSS[:]); err != nil {
			return nil, nil, nil, err
		}

		// s
		rsEnd := ctEnd + rsEncLen
		rsBytes, err := hs.ss.decryptAndHash(nil, msg[ctEnd:rsEnd])
		if err != nil {
			return nil, nil, nil, fmt.Errorf("noise hfs: decrypt rs failed: %w", err)
		}
		if len(rsBytes) != dhKeySize {
			return nil, nil, nil, errors.New("noise hfs: unexpected remote static key size")
		}
		copy(hs.rs[:], rsBytes)

		// es
		esSS, err := hfsDH(hs.e.Private, hs.rs)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("noise hfs: es DH failed: %w", err)
		}
		defer clear(esSS)
		if err := hs.ss.mixKey(esSS); err != nil {
			return nil, nil, nil, err
		}

		// payload
		pt, err := hs.ss.decryptAndHash(out, msg[rsEnd:])
		if err != nil {
			return nil, nil, nil, fmt.Errorf("noise hfs: decrypt message B payload failed: %w", err)
		}
		hs.msgIndex++
		return pt, nil, nil, nil

	case 2:
		if hs.cfg.Initiator {
			return nil, nil, nil, errors.New("noise hfs: initiator cannot read message C")
		}
		const rsEncLen = dhKeySize + macSize
		const minLen = rsEncLen + macSize
		if len(msg) < minLen {
			return nil, nil, nil, fmt.Errorf("noise hfs: message C too short (%d < %d)", len(msg), minLen)
		}

		// s
		rsBytes, err := hs.ss.decryptAndHash(nil, msg[:rsEncLen])
		if err != nil {
			return nil, nil, nil, fmt.Errorf("noise hfs: decrypt rs failed: %w", err)
		}
		if len(rsBytes) != dhKeySize {
			return nil, nil, nil, errors.New("noise hfs: unexpected initiator static key size")
		}
		copy(hs.rs[:], rsBytes)

		// se
		seSS, err := hfsDH(hs.e.Private, hs.rs)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("noise hfs: se DH failed: %w", err)
		}
		defer clear(seSS)
		if err := hs.ss.mixKey(seSS); err != nil {
			return nil, nil, nil, err
		}

		// payload
		pt, err := hs.ss.decryptAndHash(out, msg[rsEncLen:])
		if err != nil {
			return nil, nil, nil, fmt.Errorf("noise hfs: decrypt message C payload failed: %w", err)
		}
		hs.msgIndex++

		cs1, cs2, err := hs.ss.split()
		if err != nil {
			return nil, nil, nil, err
		}
		return pt, cs1, cs2, nil

	default:
		return nil, nil, nil, errors.New("noise hfs: handshake already complete")
	}
}

func (hs *hfsHandshakeState) initEphemeralDH() error {
	if hs.cfg.fixedEphemeralDH != nil {
		hs.e = *hs.cfg.fixedEphemeralDH
		return nil
	}
	kp, err := generateHFSDHKeypair(rand.Reader)
	if err != nil {
		return err
	}
	hs.e = kp
	return nil
}
