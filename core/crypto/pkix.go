package crypto

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
)

// Standard and experimental post-quantum OIDs carried inside KeyType_PKIX / KeyType_PKCS8.
var (
	// ML-DSA (RFC 9881)
	OIDMLDSA44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	OIDMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	OIDMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}

	// SLH-DSA (RFC 9909 / NIST FIPS 205 CSOR)
	OIDSLHDSASHA2128s  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}
	OIDSLHDSASHA2128f  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 21}
	OIDSLHDSASHA2192s  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 22}
	OIDSLHDSASHA2192f  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 23}
	OIDSLHDSASHA2256s  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 24}
	OIDSLHDSASHA2256f  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 25}
	OIDSLHDSASHAKE128s = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 26}
	OIDSLHDSASHAKE128f = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 27}
	OIDSLHDSASHAKE192s = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 28}
	OIDSLHDSASHAKE192f = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 29}
	OIDSLHDSASHAKE256s = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 30}
	OIDSLHDSASHAKE256f = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 31}

	// Experimental composite hybrid (draft-ietf-lamps-pq-composite-sigs: id-MLDSA44-Ed25519-SHA512)
	OIDHybridMLDSA44Ed25519 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 48}
)

type pkixAlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type subjectPublicKeyInfo struct {
	Algorithm        pkixAlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

type pkcs8PrivateKeyInfo struct {
	Version    int
	Algorithm  pkixAlgorithmIdentifier
	PrivateKey []byte
}

func encodeSPKI(oid asn1.ObjectIdentifier, rawPub []byte) ([]byte, error) {
	return asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pkixAlgorithmIdentifier{Algorithm: oid},
		SubjectPublicKey: asn1.BitString{
			Bytes:     rawPub,
			BitLength: len(rawPub) * 8,
		},
	})
}

func decodeSPKI(der []byte) (asn1.ObjectIdentifier, []byte, error) {
	var spki subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil {
		return nil, nil, fmt.Errorf("pkix: invalid SubjectPublicKeyInfo DER: %w", err)
	}
	if len(rest) != 0 {
		return nil, nil, errors.New("pkix: trailing bytes after SubjectPublicKeyInfo")
	}
	if len(spki.Algorithm.Parameters.FullBytes) != 0 {
		return nil, nil, errors.New("pkix: unexpected AlgorithmIdentifier parameters")
	}
	if spki.SubjectPublicKey.BitLength != len(spki.SubjectPublicKey.Bytes)*8 {
		return nil, nil, errors.New("pkix: non-byte-aligned SubjectPublicKey bit string")
	}
	canonical, err := encodeSPKI(spki.Algorithm.Algorithm, spki.SubjectPublicKey.Bytes)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(der, canonical) {
		return nil, nil, errors.New("pkix: non-canonical SubjectPublicKeyInfo DER encoding")
	}
	return spki.Algorithm.Algorithm, spki.SubjectPublicKey.Bytes, nil
}

func encodePKCS8(oid asn1.ObjectIdentifier, privBytes []byte) ([]byte, error) {
	return asn1.Marshal(pkcs8PrivateKeyInfo{
		Version:    0,
		Algorithm:  pkixAlgorithmIdentifier{Algorithm: oid},
		PrivateKey: privBytes,
	})
}

func decodePKCS8(der []byte) (asn1.ObjectIdentifier, []byte, error) {
	var p8 pkcs8PrivateKeyInfo
	rest, err := asn1.Unmarshal(der, &p8)
	if err != nil {
		return nil, nil, fmt.Errorf("pkcs8: invalid PrivateKeyInfo DER: %w", err)
	}
	if len(rest) != 0 {
		return nil, nil, errors.New("pkcs8: trailing bytes after PrivateKeyInfo")
	}
	if p8.Version != 0 {
		return nil, nil, fmt.Errorf("pkcs8: unsupported PrivateKeyInfo version %d", p8.Version)
	}
	if len(p8.Algorithm.Parameters.FullBytes) != 0 {
		return nil, nil, errors.New("pkcs8: unexpected AlgorithmIdentifier parameters")
	}
	canonical, err := encodePKCS8(p8.Algorithm.Algorithm, p8.PrivateKey)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(der, canonical) {
		return nil, nil, errors.New("pkcs8: non-canonical PrivateKeyInfo DER encoding")
	}
	return p8.Algorithm.Algorithm, p8.PrivateKey, nil
}

// UnmarshalPKIXPublicKey decodes a DER-encoded RFC 5280 SubjectPublicKeyInfo
// payload wrapped in pb.KeyType_PKIX.
func UnmarshalPKIXPublicKey(data []byte) (PubKey, error) {
	oid, rawPub, err := decodeSPKI(data)
	if err != nil {
		return nil, err
	}
	if scheme, ok := mldsaSchemeByOID(oid); ok {
		return unmarshalMLDSAPublicKeyRaw(scheme, rawPub)
	}
	if id, ok := slhdsaIDByOID(oid); ok {
		return unmarshalSLHDSAPublicKeyRaw(id, rawPub)
	}
	if oid.Equal(OIDHybridMLDSA44Ed25519) {
		return unmarshalHybridMLDSA44Ed25519PublicKeyRaw(rawPub)
	}
	return nil, fmt.Errorf("%w: unsupported PKIX OID %s", ErrBadKeyType, oid.String())
}

// UnmarshalPKCS8PrivateKey decodes a DER-encoded RFC 5958 PrivateKeyInfo
// payload wrapped in pb.KeyType_PKCS8.
func UnmarshalPKCS8PrivateKey(data []byte) (PrivKey, error) {
	oid, rawPriv, err := decodePKCS8(data)
	if err != nil {
		return nil, err
	}
	if scheme, ok := mldsaSchemeByOID(oid); ok {
		return unmarshalMLDSAPrivateKeyPKCS8(scheme, rawPriv)
	}
	if id, ok := slhdsaIDByOID(oid); ok {
		return unmarshalSLHDSAPrivateKeyRaw(id, rawPriv)
	}
	if oid.Equal(OIDHybridMLDSA44Ed25519) {
		return unmarshalHybridMLDSA44Ed25519PrivateKeyRaw(rawPriv)
	}
	return nil, fmt.Errorf("%w: unsupported PKCS#8 OID %s", ErrBadKeyType, oid.String())
}
