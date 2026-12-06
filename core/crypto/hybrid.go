package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/libp2p/go-libp2p/core/crypto/pb"
)

const (
	hybridPublicKeySize  = mldsa44.PublicKeySize + ed25519.PublicKeySize // 1312 + 32 = 1344
	hybridPrivateKeySize = mldsa44.PrivateKeySize + ed25519.SeedSize     // 2560 + 32 = 2592
	hybridSeedSize       = mldsa44.SeedSize + ed25519.SeedSize           // 32 + 32 = 64
	hybridSignatureSize  = mldsa44.SignatureSize + ed25519.SignatureSize // 2420 + 64 = 2484
	hybridBUFFDomain     = "libp2p-hybrid-mldsa44-ed25519-v1\x00"
)

// HybridMLDSA44Ed25519PrivateKey implements an experimental composite
// Ed25519 + ML-DSA-44 private key wrapped in KeyType_PKCS8 using OID 1.3.6.1.5.5.7.6.48
// (draft-ietf-lamps-pq-composite-sigs id-MLDSA44-Ed25519-SHA512).
type HybridMLDSA44Ed25519PrivateKey struct {
	mldsaSK *mldsa44.PrivateKey
	edSK    ed25519.PrivateKey
	rawPK   [hybridPublicKeySize]byte
}

// HybridMLDSA44Ed25519PublicKey implements the corresponding composite public key
// wrapped in KeyType_PKIX.
type HybridMLDSA44Ed25519PublicKey struct {
	mldsaPK *mldsa44.PublicKey
	edPK    ed25519.PublicKey
	rawPK   [hybridPublicKeySize]byte
}

// GenerateHybridMLDSA44Ed25519Key generates a composite ML-DSA-44 + Ed25519 keypair
// backed by cloudflare/circl and crypto/ed25519.
func GenerateHybridMLDSA44Ed25519Key(src io.Reader) (PrivKey, PubKey, error) {
	if src == nil {
		src = rand.Reader
	}
	var seed [mldsa44.SeedSize]byte
	var edSeed [ed25519.SeedSize]byte
	defer clear(seed[:])
	defer clear(edSeed[:])

	if _, err := io.ReadFull(src, seed[:]); err != nil {
		return nil, nil, err
	}
	if _, err := io.ReadFull(src, edSeed[:]); err != nil {
		return nil, nil, err
	}

	mldsaPK, mldsaSK := mldsa44.NewKeyFromSeed(&seed)
	edSK := ed25519.NewKeyFromSeed(edSeed[:])
	edPK := edSK.Public().(ed25519.PublicKey)

	priv := &HybridMLDSA44Ed25519PrivateKey{
		mldsaSK: mldsaSK,
		edSK:    edSK,
	}
	priv.rawPK = encodeHybridRawPub(mldsaPK, edPK)
	pub := &HybridMLDSA44Ed25519PublicKey{
		mldsaPK: mldsaPK,
		edPK:    edPK,
		rawPK:   priv.rawPK,
	}
	return priv, pub, nil
}

func encodeHybridRawPub(mldsaPK *mldsa44.PublicKey, edPK ed25519.PublicKey) [hybridPublicKeySize]byte {
	var raw [hybridPublicKeySize]byte
	var mpkBuf [mldsa44.PublicKeySize]byte
	mldsaPK.Pack(&mpkBuf)
	copy(raw[:mldsa44.PublicKeySize], mpkBuf[:])
	copy(raw[mldsa44.PublicKeySize:], edPK)
	return raw
}

func hybridBUFFDigest(rawPK []byte, msg []byte) [sha512.Size]byte {
	h := sha512.New()
	h.Write([]byte(hybridBUFFDomain))
	h.Write(rawPK)
	h.Write(msg)
	var out [sha512.Size]byte
	h.Sum(out[:0])
	return out
}

func (k *HybridMLDSA44Ed25519PrivateKey) Type() pb.KeyType { return pb.KeyType_PKCS8 }
func (k *HybridMLDSA44Ed25519PublicKey) Type() pb.KeyType  { return pb.KeyType_PKIX }

func (k *HybridMLDSA44Ed25519PrivateKey) Raw() ([]byte, error) {
	var buf [hybridPrivateKeySize]byte
	defer clear(buf[:])
	var msk [mldsa44.PrivateKeySize]byte
	defer clear(msk[:])
	k.mldsaSK.Pack(&msk)
	copy(buf[:mldsa44.PrivateKeySize], msk[:])
	copy(buf[mldsa44.PrivateKeySize:], k.edSK.Seed())
	return encodePKCS8(OIDHybridMLDSA44Ed25519, buf[:])
}

func (k *HybridMLDSA44Ed25519PublicKey) Raw() ([]byte, error) {
	return encodeSPKI(OIDHybridMLDSA44Ed25519, k.rawPK[:])
}

func (k *HybridMLDSA44Ed25519PrivateKey) Equals(o Key) bool {
	return basicEquals(k, o)
}

func (k *HybridMLDSA44Ed25519PublicKey) Equals(o Key) bool {
	return basicEquals(k, o)
}

func (k *HybridMLDSA44Ed25519PrivateKey) GetPublic() PubKey {
	edPK := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(edPK, k.rawPK[mldsa44.PublicKeySize:])
	return &HybridMLDSA44Ed25519PublicKey{
		mldsaPK: k.mldsaSK.Public().(*mldsa44.PublicKey),
		edPK:    edPK,
		rawPK:   k.rawPK,
	}
}

func (k *HybridMLDSA44Ed25519PrivateKey) Sign(msg []byte) ([]byte, error) {
	digest := hybridBUFFDigest(k.rawPK[:], msg)
	sig := make([]byte, hybridSignatureSize)
	if err := mldsa44.SignTo(k.mldsaSK, digest[:], nil, false, sig[:mldsa44.SignatureSize]); err != nil {
		return nil, err
	}
	edSig := ed25519.Sign(k.edSK, digest[:])
	copy(sig[mldsa44.SignatureSize:], edSig)
	return sig, nil
}

func (k *HybridMLDSA44Ed25519PublicKey) Verify(msg, sig []byte) (bool, error) {
	if len(sig) != hybridSignatureSize {
		return false, nil
	}
	digest := hybridBUFFDigest(k.rawPK[:], msg)
	mOK := mldsa44.Verify(k.mldsaPK, digest[:], nil, sig[:mldsa44.SignatureSize])
	eOK := ed25519.Verify(k.edPK, digest[:], sig[mldsa44.SignatureSize:])
	return mOK && eOK, nil
}

func unmarshalHybridMLDSA44Ed25519PublicKeyRaw(rawPub []byte) (*HybridMLDSA44Ed25519PublicKey, error) {
	if len(rawPub) != hybridPublicKeySize {
		return nil, fmt.Errorf("hybrid ML-DSA-44+Ed25519: invalid public key length %d (want %d)", len(rawPub), hybridPublicKeySize)
	}
	mpk := new(mldsa44.PublicKey)
	if err := mpk.UnmarshalBinary(rawPub[:mldsa44.PublicKeySize]); err != nil {
		return nil, err
	}
	edPK := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(edPK, rawPub[mldsa44.PublicKeySize:])

	var fixed [hybridPublicKeySize]byte
	copy(fixed[:], rawPub)
	return &HybridMLDSA44Ed25519PublicKey{
		mldsaPK: mpk,
		edPK:    edPK,
		rawPK:   fixed,
	}, nil
}

func unmarshalHybridMLDSA44Ed25519PrivateKeyRaw(rawPriv []byte) (*HybridMLDSA44Ed25519PrivateKey, error) {
	var msk *mldsa44.PrivateKey
	var edSK ed25519.PrivateKey

	switch len(rawPriv) {
	case hybridPrivateKeySize:
		msk = new(mldsa44.PrivateKey)
		if err := msk.UnmarshalBinary(rawPriv[:mldsa44.PrivateKeySize]); err != nil {
			return nil, err
		}
		edSK = ed25519.NewKeyFromSeed(rawPriv[mldsa44.PrivateKeySize:])
	case hybridSeedSize:
		var mSeed [mldsa44.SeedSize]byte
		copy(mSeed[:], rawPriv[:mldsa44.SeedSize])
		_, msk = mldsa44.NewKeyFromSeed(&mSeed)
		clear(mSeed[:])
		edSK = ed25519.NewKeyFromSeed(rawPriv[mldsa44.SeedSize:])
	default:
		return nil, fmt.Errorf("hybrid ML-DSA-44+Ed25519: invalid private key length %d", len(rawPriv))
	}

	mldsaPK := msk.Public().(*mldsa44.PublicKey)
	edPK := edSK.Public().(ed25519.PublicKey)
	priv := &HybridMLDSA44Ed25519PrivateKey{
		mldsaSK: msk,
		edSK:    edSK,
		rawPK:   encodeHybridRawPub(mldsaPK, edPK),
	}

	probe := []byte("libp2p-hybrid-key-selfcheck")
	sig, err := priv.Sign(probe)
	if err != nil {
		return nil, err
	}
	ok, err := priv.GetPublic().Verify(probe, sig)
	if err != nil || !ok {
		return nil, errors.New("hybrid ML-DSA-44+Ed25519: private key failed self-check")
	}
	return priv, nil
}
