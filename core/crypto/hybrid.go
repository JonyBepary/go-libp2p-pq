// Package crypto hybrid classical + post-quantum signing key.
//
// This key type implements a 2-of-2 composite Ed25519 + ML-DSA-44 signature
// scheme backed by Go's standard library crypto/ed25519 and Cloudflare CIRCL
// (github.com/cloudflare/circl/sign/mldsa/mldsa44). A signature verifies only
// if BOTH the Ed25519 component and the FIPS 204 ML-DSA-44 component are valid,
// so authenticity holds unless both families are broken.
//
// Both components sign a domain-separated SHA3-256 digest that absorbs the full
// 1,344-byte composite public key (the BUFF transform, Cremers et al., IEEE S&P
// 2021), preventing component-signature transplantation across composite keys.
//
// Wire layout:
//   - Public key  (1,344 B): Ed25519 public key (32 B) || ML-DSA-44 public key (1,312 B)
//   - Private key (2,624 B): Ed25519 private key (64 B) || ML-DSA-44 private key (2,560 B)
//   - Signature   (2,484 B): Ed25519 signature (64 B) || ML-DSA-44 signature (2,420 B)
package crypto

import (
	"bytes"
	stded25519 "crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"golang.org/x/crypto/sha3"

	pb "github.com/libp2p/go-libp2p/core/crypto/pb"
	"github.com/libp2p/go-libp2p/core/internal/catch"
)

const (
	// HybridDomainSeparator is the domain-separation and ML-DSA context label
	// for HYBRID_ED25519_MLDSA44 signatures.
	HybridDomainSeparator = "pqs-libp2p-hybrid-v1"

	// HybridEd25519MLDSA44PublicKeySize is 32 (Ed25519) + 1312 (ML-DSA-44) bytes.
	HybridEd25519MLDSA44PublicKeySize = stded25519.PublicKeySize + mldsa44.PublicKeySize
	// HybridEd25519MLDSA44PrivateKeySize is 64 (Ed25519) + 2560 (ML-DSA-44) bytes.
	HybridEd25519MLDSA44PrivateKeySize = stded25519.PrivateKeySize + mldsa44.PrivateKeySize
	// HybridEd25519MLDSA44SignatureSize is 64 (Ed25519) + 2420 (ML-DSA-44) bytes.
	HybridEd25519MLDSA44SignatureSize = stded25519.SignatureSize + mldsa44.SignatureSize
)

func init() {
	PubKeyUnmarshallers[pb.KeyType_HYBRID_ED25519_MLDSA44] = UnmarshalHybridEd25519MLDSA44PublicKey
	PrivKeyUnmarshallers[pb.KeyType_HYBRID_ED25519_MLDSA44] = UnmarshalHybridEd25519MLDSA44PrivateKey
}

// hybridDigest reduces an arbitrary message to a 32-byte digest bound to the
// domain separator and the full composite public key (BUFF transform).
func hybridDigest(pkBytes, msg []byte) [32]byte {
	h := sha3.New256()
	_, _ = h.Write([]byte(HybridDomainSeparator))
	var pkLen [4]byte
	binary.BigEndian.PutUint32(pkLen[:], uint32(len(pkBytes)))
	_, _ = h.Write(pkLen[:])
	_, _ = h.Write(pkBytes)
	_, _ = h.Write(msg)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

type hybridPrivKey struct {
	edPriv    stded25519.PrivateKey
	mldsaPriv *mldsa44.PrivateKey
	edPub     stded25519.PublicKey
	mldsaPub  *mldsa44.PublicKey
	pkBytes   []byte
}

func (k *hybridPrivKey) Type() pb.KeyType { return pb.KeyType_HYBRID_ED25519_MLDSA44 }

func (k *hybridPrivKey) Raw() ([]byte, error) {
	var mlBuf [mldsa44.PrivateKeySize]byte
	k.mldsaPriv.Pack(&mlBuf)
	out := make([]byte, HybridEd25519MLDSA44PrivateKeySize)
	copy(out[:stded25519.PrivateKeySize], k.edPriv)
	copy(out[stded25519.PrivateKeySize:], mlBuf[:])
	return out, nil
}

func (k *hybridPrivKey) Equals(o Key) bool { return basicEquals(k, o) }

func (k *hybridPrivKey) Sign(msg []byte) (sig []byte, err error) {
	defer func() { catch.HandlePanic(recover(), &err, "hybrid signing") }()
	digest := hybridDigest(k.pkBytes, msg)
	edSig := stded25519.Sign(k.edPriv, digest[:])

	out := make([]byte, HybridEd25519MLDSA44SignatureSize)
	copy(out[:stded25519.SignatureSize], edSig)
	if err := mldsa44.SignTo(k.mldsaPriv, digest[:], []byte(HybridDomainSeparator), true, out[stded25519.SignatureSize:]); err != nil {
		return nil, err
	}
	return out, nil
}

func (k *hybridPrivKey) GetPublic() PubKey {
	edCopy := make(stded25519.PublicKey, stded25519.PublicKeySize)
	copy(edCopy, k.edPub)
	pkCopy := make([]byte, len(k.pkBytes))
	copy(pkCopy, k.pkBytes)
	return &hybridPubKey{
		edPub:    edCopy,
		mldsaPub: k.mldsaPub,
		pkBytes:  pkCopy,
	}
}

type hybridPubKey struct {
	edPub    stded25519.PublicKey
	mldsaPub *mldsa44.PublicKey
	pkBytes  []byte
}

func (k *hybridPubKey) Type() pb.KeyType { return pb.KeyType_HYBRID_ED25519_MLDSA44 }

func (k *hybridPubKey) Raw() ([]byte, error) {
	out := make([]byte, len(k.pkBytes))
	copy(out, k.pkBytes)
	return out, nil
}

func (k *hybridPubKey) Equals(o Key) bool { return basicEquals(k, o) }

func (k *hybridPubKey) Verify(data, sig []byte) (ok bool, err error) {
	defer func() { catch.HandlePanic(recover(), &err, "hybrid verification") }()
	if len(sig) != HybridEd25519MLDSA44SignatureSize {
		return false, nil
	}
	digest := hybridDigest(k.pkBytes, data)
	if !stded25519.Verify(k.edPub, digest[:], sig[:stded25519.SignatureSize]) {
		return false, nil
	}
	if !mldsa44.Verify(k.mldsaPub, digest[:], []byte(HybridDomainSeparator), sig[stded25519.SignatureSize:]) {
		return false, nil
	}
	return true, nil
}

func packHybridPublicKey(edPub stded25519.PublicKey, mldsaPub *mldsa44.PublicKey) []byte {
	var mlBuf [mldsa44.PublicKeySize]byte
	mldsaPub.Pack(&mlBuf)
	out := make([]byte, HybridEd25519MLDSA44PublicKeySize)
	copy(out[:stded25519.PublicKeySize], edPub)
	copy(out[stded25519.PublicKeySize:], mlBuf[:])
	return out
}

// GenerateHybridEd25519MLDSA44Key generates a hybrid Ed25519 + ML-DSA-44 key pair.
func GenerateHybridEd25519MLDSA44Key(src io.Reader) (PrivKey, PubKey, error) {
	if src == nil {
		src = rand.Reader
	}
	edPub, edPriv, err := stded25519.GenerateKey(src)
	if err != nil {
		return nil, nil, fmt.Errorf("generate hybrid ed25519 key: %w", err)
	}
	mldsaPub, mldsaPriv, err := mldsa44.GenerateKey(src)
	if err != nil {
		return nil, nil, fmt.Errorf("generate hybrid mldsa44 key: %w", err)
	}
	pkBytes := packHybridPublicKey(edPub, mldsaPub)
	privPkCopy := make([]byte, len(pkBytes))
	copy(privPkCopy, pkBytes)
	edPubCopy := make(stded25519.PublicKey, stded25519.PublicKeySize)
	copy(edPubCopy, edPub)

	priv := &hybridPrivKey{
		edPriv:    edPriv,
		mldsaPriv: mldsaPriv,
		edPub:     edPubCopy,
		mldsaPub:  mldsaPub,
		pkBytes:   privPkCopy,
	}
	pub := &hybridPubKey{
		edPub:    edPub,
		mldsaPub: mldsaPub,
		pkBytes:  pkBytes,
	}
	return priv, pub, nil
}

// UnmarshalHybridEd25519MLDSA44PublicKey parses a 1,344-byte hybrid public key.
func UnmarshalHybridEd25519MLDSA44PublicKey(data []byte) (PubKey, error) {
	if len(data) != HybridEd25519MLDSA44PublicKeySize {
		return nil, fmt.Errorf("expected hybrid public key of %d bytes, got %d",
			HybridEd25519MLDSA44PublicKeySize, len(data))
	}
	edPub := make(stded25519.PublicKey, stded25519.PublicKeySize)
	copy(edPub, data[:stded25519.PublicKeySize])

	var mldsaPub mldsa44.PublicKey
	if err := mldsaPub.UnmarshalBinary(data[stded25519.PublicKeySize:]); err != nil {
		return nil, err
	}
	pkBytes := make([]byte, HybridEd25519MLDSA44PublicKeySize)
	copy(pkBytes, data)
	return &hybridPubKey{
		edPub:    edPub,
		mldsaPub: &mldsaPub,
		pkBytes:  pkBytes,
	}, nil
}

// UnmarshalHybridEd25519MLDSA44PrivateKey parses a 2,624-byte hybrid private key
// and verifies internal consistency of both component key pairs.
func UnmarshalHybridEd25519MLDSA44PrivateKey(data []byte) (PrivKey, error) {
	if len(data) != HybridEd25519MLDSA44PrivateKeySize {
		return nil, fmt.Errorf("expected hybrid private key of %d bytes, got %d",
			HybridEd25519MLDSA44PrivateKeySize, len(data))
	}
	edPriv := make(stded25519.PrivateKey, stded25519.PrivateKeySize)
	copy(edPriv, data[:stded25519.PrivateKeySize])
	derivedEdPriv := stded25519.NewKeyFromSeed(edPriv.Seed())
	if !bytes.Equal(derivedEdPriv, edPriv) {
		return nil, errors.New("inconsistent hybrid private key: Ed25519 public suffix mismatch")
	}
	edPub := make(stded25519.PublicKey, stded25519.PublicKeySize)
	copy(edPub, edPriv[stded25519.SeedSize:])

	var mldsaPriv mldsa44.PrivateKey
	if err := mldsaPriv.UnmarshalBinary(data[stded25519.PrivateKeySize:]); err != nil {
		return nil, err
	}
	// Re-unmarshal derived ML-DSA public key so tr = SHAKE256(pk) is recomputed cleanly.
	rawMLPub := mldsaPriv.Public().(*mldsa44.PublicKey).Bytes()
	var mldsaPub mldsa44.PublicKey
	if err := mldsaPub.UnmarshalBinary(rawMLPub); err != nil {
		return nil, err
	}

	pkBytes := packHybridPublicKey(edPub, &mldsaPub)
	priv := &hybridPrivKey{
		edPriv:    edPriv,
		mldsaPriv: &mldsaPriv,
		edPub:     edPub,
		mldsaPub:  &mldsaPub,
		pkBytes:   pkBytes,
	}
	// Self-check catches corrupted ML-DSA tr/t0 fields at unmarshal time.
	sig, err := priv.Sign([]byte("libp2p-hybrid-key-check"))
	if err != nil {
		return nil, fmt.Errorf("inconsistent hybrid private key: %w", err)
	}
	ok, err := priv.GetPublic().Verify([]byte("libp2p-hybrid-key-check"), sig)
	if err != nil || !ok {
		return nil, errors.New("inconsistent hybrid private key: self-check failed")
	}
	return priv, nil
}
