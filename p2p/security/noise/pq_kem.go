package noise

import (
	"bytes"
	"crypto/subtle"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"golang.org/x/crypto/sha3"
)

var (
	mlkem512X25519Scheme kem.Scheme = &fipsHybridKEM{
		name:   "ML-KEM-512+X25519",
		pq:     mlkem512.Scheme(),
		ecdh:   hpke.KEM_X25519_HKDF_SHA256.Scheme(),
	}
	mlkem1024X448Scheme kem.Scheme = &fipsHybridKEM{
		name:   "ML-KEM-1024+X448",
		pq:     mlkem1024.Scheme(),
		ecdh:   hpke.KEM_X448_HKDF_SHA512.Scheme(),
	}
)

// fipsHybridKEM combines a NIST FIPS 203 ML-KEM instance with an RFC 9180 DHKEM
// instance and derives a 32-byte shared secret via SHA3-256 over both shared
// secrets, ciphertexts, and public keys (IND-CCA2 hybrid combiner).
type fipsHybridKEM struct {
	name string
	pq   kem.Scheme
	ecdh kem.Scheme
}

type fipsHybridPubKey struct {
	scheme *fipsHybridKEM
	pq     kem.PublicKey
	ecdh   kem.PublicKey
}

type fipsHybridPrivKey struct {
	scheme *fipsHybridKEM
	pq     kem.PrivateKey
	ecdh   kem.PrivateKey
}

func (s *fipsHybridKEM) Name() string          { return s.name }
func (s *fipsHybridKEM) PublicKeySize() int    { return s.pq.PublicKeySize() + s.ecdh.PublicKeySize() }
func (s *fipsHybridKEM) PrivateKeySize() int   { return s.pq.PrivateKeySize() + s.ecdh.PrivateKeySize() }
func (s *fipsHybridKEM) CiphertextSize() int   { return s.pq.CiphertextSize() + s.ecdh.CiphertextSize() }
func (s *fipsHybridKEM) SharedKeySize() int    { return 32 }
func (s *fipsHybridKEM) SeedSize() int         { return s.pq.SeedSize() + s.ecdh.SeedSize() }
func (s *fipsHybridKEM) EncapsulationSeedSize() int {
	return s.pq.EncapsulationSeedSize() + s.ecdh.EncapsulationSeedSize()
}

func (s *fipsHybridKEM) combineSharedSecret(ssPQ, ssECDH, ctPQ, ctECDH, pkPQ, pkECDH []byte) []byte {
	h := sha3.New256()
	_, _ = h.Write([]byte("libp2p-noise-fips203-hybrid-v1:"))
	_, _ = h.Write([]byte(s.name))
	_, _ = h.Write(ssPQ)
	_, _ = h.Write(ssECDH)
	_, _ = h.Write(ctPQ)
	_, _ = h.Write(ctECDH)
	_, _ = h.Write(pkPQ)
	_, _ = h.Write(pkECDH)
	return h.Sum(nil)
}

func (s *fipsHybridKEM) GenerateKeyPair() (kem.PublicKey, kem.PrivateKey, error) {
	pqPub, pqPriv, err := s.pq.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	ecPub, ecPriv, err := s.ecdh.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	return &fipsHybridPubKey{scheme: s, pq: pqPub, ecdh: ecPub},
		&fipsHybridPrivKey{scheme: s, pq: pqPriv, ecdh: ecPriv}, nil
}

func (s *fipsHybridKEM) DeriveKeyPair(seed []byte) (kem.PublicKey, kem.PrivateKey) {
	if len(seed) != s.SeedSize() {
		panic(kem.ErrSeedSize)
	}
	pqPub, pqPriv := s.pq.DeriveKeyPair(seed[:s.pq.SeedSize()])
	ecPub, ecPriv := s.ecdh.DeriveKeyPair(seed[s.pq.SeedSize():])
	return &fipsHybridPubKey{scheme: s, pq: pqPub, ecdh: ecPub},
		&fipsHybridPrivKey{scheme: s, pq: pqPriv, ecdh: ecPriv}
}

func (s *fipsHybridKEM) Encapsulate(pk kem.PublicKey) ([]byte, []byte, error) {
	hpk, ok := pk.(*fipsHybridPubKey)
	if !ok || hpk.scheme != s {
		return nil, nil, kem.ErrTypeMismatch
	}
	ctPQ, ssPQ, err := s.pq.Encapsulate(hpk.pq)
	if err != nil {
		return nil, nil, err
	}
	ctEC, ssEC, err := s.ecdh.Encapsulate(hpk.ecdh)
	if err != nil {
		return nil, nil, err
	}
	pkPQ, err := hpk.pq.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	pkEC, err := hpk.ecdh.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	ct := make([]byte, 0, len(ctPQ)+len(ctEC))
	ct = append(ct, ctPQ...)
	ct = append(ct, ctEC...)
	return ct, s.combineSharedSecret(ssPQ, ssEC, ctPQ, ctEC, pkPQ, pkEC), nil
}

func (s *fipsHybridKEM) EncapsulateDeterministically(pk kem.PublicKey, seed []byte) ([]byte, []byte, error) {
	if len(seed) != s.EncapsulationSeedSize() {
		return nil, nil, kem.ErrSeedSize
	}
	hpk, ok := pk.(*fipsHybridPubKey)
	if !ok || hpk.scheme != s {
		return nil, nil, kem.ErrTypeMismatch
	}
	split := s.pq.EncapsulationSeedSize()
	ctPQ, ssPQ, err := s.pq.EncapsulateDeterministically(hpk.pq, seed[:split])
	if err != nil {
		return nil, nil, err
	}
	ctEC, ssEC, err := s.ecdh.EncapsulateDeterministically(hpk.ecdh, seed[split:])
	if err != nil {
		return nil, nil, err
	}
	pkPQ, err := hpk.pq.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	pkEC, err := hpk.ecdh.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	ct := make([]byte, 0, len(ctPQ)+len(ctEC))
	ct = append(ct, ctPQ...)
	ct = append(ct, ctEC...)
	return ct, s.combineSharedSecret(ssPQ, ssEC, ctPQ, ctEC, pkPQ, pkEC), nil
}

func (s *fipsHybridKEM) Decapsulate(sk kem.PrivateKey, ct []byte) ([]byte, error) {
	hsk, ok := sk.(*fipsHybridPrivKey)
	if !ok || hsk.scheme != s {
		return nil, kem.ErrTypeMismatch
	}
	if len(ct) != s.CiphertextSize() {
		return nil, kem.ErrCiphertextSize
	}
	split := s.pq.CiphertextSize()
	ctPQ, ctEC := ct[:split], ct[split:]
	ssPQ, err := s.pq.Decapsulate(hsk.pq, ctPQ)
	if err != nil {
		return nil, err
	}
	ssEC, err := s.ecdh.Decapsulate(hsk.ecdh, ctEC)
	if err != nil {
		return nil, err
	}
	pkPQ, err := hsk.pq.Public().MarshalBinary()
	if err != nil {
		return nil, err
	}
	pkEC, err := hsk.ecdh.Public().MarshalBinary()
	if err != nil {
		return nil, err
	}
	return s.combineSharedSecret(ssPQ, ssEC, ctPQ, ctEC, pkPQ, pkEC), nil
}

func (s *fipsHybridKEM) UnmarshalBinaryPublicKey(buf []byte) (kem.PublicKey, error) {
	if len(buf) != s.PublicKeySize() {
		return nil, kem.ErrPubKeySize
	}
	split := s.pq.PublicKeySize()
	pqPub, err := s.pq.UnmarshalBinaryPublicKey(buf[:split])
	if err != nil {
		return nil, err
	}
	ecPub, err := s.ecdh.UnmarshalBinaryPublicKey(buf[split:])
	if err != nil {
		return nil, err
	}
	return &fipsHybridPubKey{scheme: s, pq: pqPub, ecdh: ecPub}, nil
}

func (s *fipsHybridKEM) UnmarshalBinaryPrivateKey(buf []byte) (kem.PrivateKey, error) {
	if len(buf) != s.PrivateKeySize() {
		return nil, kem.ErrPrivKeySize
	}
	split := s.pq.PrivateKeySize()
	pqPriv, err := s.pq.UnmarshalBinaryPrivateKey(buf[:split])
	if err != nil {
		return nil, err
	}
	ecPriv, err := s.ecdh.UnmarshalBinaryPrivateKey(buf[split:])
	if err != nil {
		return nil, err
	}
	return &fipsHybridPrivKey{scheme: s, pq: pqPriv, ecdh: ecPriv}, nil
}

func (pk *fipsHybridPubKey) Scheme() kem.Scheme { return pk.scheme }
func (pk *fipsHybridPubKey) MarshalBinary() ([]byte, error) {
	b1, err := pk.pq.MarshalBinary()
	if err != nil {
		return nil, err
	}
	b2, err := pk.ecdh.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return append(b1, b2...), nil
}
func (pk *fipsHybridPubKey) Equal(other kem.PublicKey) bool {
	o, ok := other.(*fipsHybridPubKey)
	if !ok || o.scheme != pk.scheme {
		return false
	}
	b1, err1 := pk.MarshalBinary()
	b2, err2 := o.MarshalBinary()
	return err1 == nil && err2 == nil && bytes.Equal(b1, b2)
}

func (sk *fipsHybridPrivKey) Scheme() kem.Scheme { return sk.scheme }
func (sk *fipsHybridPrivKey) Public() kem.PublicKey {
	return &fipsHybridPubKey{scheme: sk.scheme, pq: sk.pq.Public(), ecdh: sk.ecdh.Public()}
}
func (sk *fipsHybridPrivKey) MarshalBinary() ([]byte, error) {
	b1, err := sk.pq.MarshalBinary()
	if err != nil {
		return nil, err
	}
	b2, err := sk.ecdh.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return append(b1, b2...), nil
}
func (sk *fipsHybridPrivKey) Equal(other kem.PrivateKey) bool {
	o, ok := other.(*fipsHybridPrivKey)
	if !ok || o.scheme != sk.scheme {
		return false
	}
	b1, err1 := sk.MarshalBinary()
	b2, err2 := o.MarshalBinary()
	return err1 == nil && err2 == nil && subtle.ConstantTimeCompare(b1, b2) == 1
}
