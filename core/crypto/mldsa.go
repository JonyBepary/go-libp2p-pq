package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/libp2p/go-libp2p/core/crypto/pb"
)

type mldsaParams struct {
	oid      asn1.ObjectIdentifier
	scheme   sign.Scheme
	name     string
	seedSize int
}

var mldsaParamTable = []mldsaParams{
	{oid: OIDMLDSA44, scheme: mldsa44.Scheme(), name: "ML-DSA-44", seedSize: mldsa44.SeedSize},
	{oid: OIDMLDSA65, scheme: mldsa65.Scheme(), name: "ML-DSA-65", seedSize: mldsa65.SeedSize},
	{oid: OIDMLDSA87, scheme: mldsa87.Scheme(), name: "ML-DSA-87", seedSize: mldsa87.SeedSize},
}

func mldsaSchemeByOID(oid asn1.ObjectIdentifier) (mldsaParams, bool) {
	for _, p := range mldsaParamTable {
		if oid.Equal(p.oid) {
			return p, true
		}
	}
	return mldsaParams{}, false
}

// MLDSAPrivateKey implements PrivKey for FIPS 204 ML-DSA-44/65/87 wrapped in KeyType_PKCS8.
type MLDSAPrivateKey struct {
	params mldsaParams
	sk     sign.PrivateKey
}

// MLDSAPublicKey implements PubKey for FIPS 204 ML-DSA-44/65/87 wrapped in KeyType_PKIX.
type MLDSAPublicKey struct {
	params mldsaParams
	pk     sign.PublicKey
}

// GenerateMLDSA44Key generates an ML-DSA-44 keypair using KeyType_PKIX / KeyType_PKCS8.
func GenerateMLDSA44Key(src io.Reader) (PrivKey, PubKey, error) {
	return generateMLDSAKey(mldsaParamTable[0], src)
}

// GenerateMLDSA65Key generates an ML-DSA-65 keypair using KeyType_PKIX / KeyType_PKCS8.
func GenerateMLDSA65Key(src io.Reader) (PrivKey, PubKey, error) {
	return generateMLDSAKey(mldsaParamTable[1], src)
}

// GenerateMLDSA87Key generates an ML-DSA-87 keypair using KeyType_PKIX / KeyType_PKCS8.
func GenerateMLDSA87Key(src io.Reader) (PrivKey, PubKey, error) {
	return generateMLDSAKey(mldsaParamTable[2], src)
}

func generateMLDSAKey(params mldsaParams, src io.Reader) (*MLDSAPrivateKey, *MLDSAPublicKey, error) {
	if src == nil {
		src = rand.Reader
	}
	seed := make([]byte, params.seedSize)
	defer clear(seed)
	if _, err := io.ReadFull(src, seed); err != nil {
		return nil, nil, err
	}
	pk, sk := params.scheme.DeriveKey(seed)
	return &MLDSAPrivateKey{params: params, sk: sk}, &MLDSAPublicKey{params: params, pk: pk}, nil
}

func (k *MLDSAPrivateKey) Type() pb.KeyType { return pb.KeyType_PKCS8 }
func (k *MLDSAPublicKey) Type() pb.KeyType  { return pb.KeyType_PKIX }

func (k *MLDSAPrivateKey) Raw() ([]byte, error) {
	expanded, err := k.sk.MarshalBinary()
	if err != nil {
		return nil, err
	}
	defer clear(expanded)
	// RFC 9881 expandedKey CHOICE: OCTET STRING inside PKCS#8 PrivateKey OCTET STRING.
	inner, err := asn1.Marshal(expanded)
	if err != nil {
		return nil, err
	}
	defer clear(inner)
	return encodePKCS8(k.params.oid, inner)
}

func (k *MLDSAPublicKey) Raw() ([]byte, error) {
	rawPK, err := k.pk.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return encodeSPKI(k.params.oid, rawPK)
}

func (k *MLDSAPrivateKey) Equals(o Key) bool {
	return basicEquals(k, o)
}

func (k *MLDSAPublicKey) Equals(o Key) bool {
	return basicEquals(k, o)
}

func (k *MLDSAPrivateKey) GetPublic() PubKey {
	return &MLDSAPublicKey{params: k.params, pk: k.sk.Public().(sign.PublicKey)}
}

func (k *MLDSAPrivateKey) Sign(msg []byte) ([]byte, error) {
	return k.params.scheme.Sign(k.sk, msg, nil), nil
}

func (k *MLDSAPublicKey) Verify(msg, sig []byte) (bool, error) {
	if len(sig) != k.params.scheme.SignatureSize() {
		return false, nil
	}
	return k.params.scheme.Verify(k.pk, msg, sig, nil), nil
}

func unmarshalMLDSAPublicKeyRaw(params mldsaParams, rawPub []byte) (*MLDSAPublicKey, error) {
	if len(rawPub) != params.scheme.PublicKeySize() {
		return nil, fmt.Errorf("%s: invalid public key length %d (want %d)", params.name, len(rawPub), params.scheme.PublicKeySize())
	}
	pk, err := params.scheme.UnmarshalBinaryPublicKey(rawPub)
	if err != nil {
		return nil, err
	}
	return &MLDSAPublicKey{params: params, pk: pk}, nil
}

type mldsaBothPKCS8 struct {
	Seed        []byte
	ExpandedKey []byte
}

func unmarshalMLDSAPrivateKeyPKCS8(params mldsaParams, rawPriv []byte) (*MLDSAPrivateKey, error) {
	skSize := params.scheme.PrivateKeySize()

	// Accept any RFC 9881 CHOICE (seed [0], expandedKey OCTET STRING, both SEQUENCE)
	// plus direct packed expandedKey bytes inside PrivateKey OCTET STRING.
	switch {
	case len(rawPriv) == skSize:
		return newValidatedMLDSAPriv(params, rawPriv)

	case len(rawPriv) >= 2 && rawPriv[0] == 0x80:
		var seedHolder asn1.RawValue
		rest, err := asn1.Unmarshal(rawPriv, &seedHolder)
		if err != nil || len(rest) != 0 || seedHolder.Class != asn1.ClassContextSpecific || seedHolder.Tag != 0 || seedHolder.IsCompound {
			return nil, fmt.Errorf("%s: invalid RFC 9881 seed CHOICE", params.name)
		}
		if len(seedHolder.Bytes) != params.seedSize {
			return nil, fmt.Errorf("%s: invalid seed length %d", params.name, len(seedHolder.Bytes))
		}
		reencoded, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: seedHolder.Bytes})
		if err != nil || !bytes.Equal(rawPriv, reencoded) {
			return nil, fmt.Errorf("%s: non-canonical RFC 9881 seed encoding", params.name)
		}
		_, sk := params.scheme.DeriveKey(seedHolder.Bytes)
		return &MLDSAPrivateKey{params: params, sk: sk}, nil

	case len(rawPriv) >= 2 && rawPriv[0] == 0x04:
		var expanded []byte
		rest, err := asn1.Unmarshal(rawPriv, &expanded)
		if err != nil || len(rest) != 0 {
			return nil, fmt.Errorf("%s: invalid RFC 9881 expandedKey CHOICE", params.name)
		}
		reencoded, err := asn1.Marshal(expanded)
		if err != nil || !bytes.Equal(rawPriv, reencoded) {
			return nil, fmt.Errorf("%s: non-canonical RFC 9881 expandedKey encoding", params.name)
		}
		if len(expanded) != skSize {
			return nil, fmt.Errorf("%s: invalid expandedKey length %d (want %d)", params.name, len(expanded), skSize)
		}
		return newValidatedMLDSAPriv(params, expanded)

	case len(rawPriv) >= 2 && rawPriv[0] == 0x30:
		var both mldsaBothPKCS8
		rest, err := asn1.Unmarshal(rawPriv, &both)
		if err != nil || len(rest) != 0 {
			return nil, fmt.Errorf("%s: invalid RFC 9881 both SEQUENCE", params.name)
		}
		reencoded, err := asn1.Marshal(both)
		if err != nil || !bytes.Equal(rawPriv, reencoded) {
			return nil, fmt.Errorf("%s: non-canonical RFC 9881 both encoding", params.name)
		}
		if len(both.Seed) != params.seedSize || len(both.ExpandedKey) != skSize {
			return nil, fmt.Errorf("%s: invalid RFC 9881 both component lengths", params.name)
		}
		_, derived := params.scheme.DeriveKey(both.Seed)
		derivedBytes, err := derived.MarshalBinary()
		if err != nil {
			return nil, err
		}
		defer clear(derivedBytes)
		if !bytes.Equal(derivedBytes, both.ExpandedKey) {
			return nil, fmt.Errorf("%s: RFC 9881 seed does not match expandedKey", params.name)
		}
		return &MLDSAPrivateKey{params: params, sk: derived}, nil

	default:
		return nil, fmt.Errorf("%s: unsupported private key encoding (len=%d)", params.name, len(rawPriv))
	}
}

func newValidatedMLDSAPriv(params mldsaParams, expanded []byte) (*MLDSAPrivateKey, error) {
	if len(expanded) != params.scheme.PrivateKeySize() {
		return nil, errors.New("mldsa: unexpected expanded key size")
	}
	sk, err := params.scheme.UnmarshalBinaryPrivateKey(expanded)
	if err != nil {
		return nil, err
	}
	// Self-check that unpacked key components produce valid signatures against derived Public().
	probe := []byte("libp2p-mldsa-key-selfcheck")
	sig := params.scheme.Sign(sk, probe, nil)
	pk, ok := sk.Public().(sign.PublicKey)
	if !ok || !params.scheme.Verify(pk, probe, sig, nil) {
		return nil, fmt.Errorf("%s: unpacked private key failed signature self-check", params.name)
	}
	return &MLDSAPrivateKey{params: params, sk: sk}, nil
}
