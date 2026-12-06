package crypto

import (
	"crypto/rand"
	"encoding/asn1"
	"fmt"
	"io"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/libp2p/go-libp2p/core/crypto/pb"
)

type slhdsaEntry struct {
	id  slhdsa.ID
	oid asn1.ObjectIdentifier
}

var slhdsaOIDTable = []slhdsaEntry{
	{id: slhdsa.SHA2_128s, oid: OIDSLHDSASHA2128s},
	{id: slhdsa.SHA2_128f, oid: OIDSLHDSASHA2128f},
	{id: slhdsa.SHA2_192s, oid: OIDSLHDSASHA2192s},
	{id: slhdsa.SHA2_192f, oid: OIDSLHDSASHA2192f},
	{id: slhdsa.SHA2_256s, oid: OIDSLHDSASHA2256s},
	{id: slhdsa.SHA2_256f, oid: OIDSLHDSASHA2256f},
	{id: slhdsa.SHAKE_128s, oid: OIDSLHDSASHAKE128s},
	{id: slhdsa.SHAKE_128f, oid: OIDSLHDSASHAKE128f},
	{id: slhdsa.SHAKE_192s, oid: OIDSLHDSASHAKE192s},
	{id: slhdsa.SHAKE_192f, oid: OIDSLHDSASHAKE192f},
	{id: slhdsa.SHAKE_256s, oid: OIDSLHDSASHAKE256s},
	{id: slhdsa.SHAKE_256f, oid: OIDSLHDSASHAKE256f},
}

func slhdsaIDByOID(oid asn1.ObjectIdentifier) (slhdsa.ID, bool) {
	for _, entry := range slhdsaOIDTable {
		if oid.Equal(entry.oid) {
			return entry.id, true
		}
	}
	return 0, false
}

func slhdsaOIDByID(id slhdsa.ID) (asn1.ObjectIdentifier, bool) {
	for _, entry := range slhdsaOIDTable {
		if entry.id == id {
			return entry.oid, true
		}
	}
	return nil, false
}

// SLHDSAPrivateKey implements PrivKey for FIPS 205 SLH-DSA wrapped in KeyType_PKCS8.
type SLHDSAPrivateKey struct {
	id  slhdsa.ID
	oid asn1.ObjectIdentifier
	sk  slhdsa.PrivateKey
}

// SLHDSAPublicKey implements PubKey for FIPS 205 SLH-DSA wrapped in KeyType_PKIX.
type SLHDSAPublicKey struct {
	id  slhdsa.ID
	oid asn1.ObjectIdentifier
	pk  slhdsa.PublicKey
}

// GenerateSLHDSAKey generates an SLH-DSA keypair for any FIPS 205 parameter set
// using KeyType_PKIX / KeyType_PKCS8.
func GenerateSLHDSAKey(id slhdsa.ID, src io.Reader) (PrivKey, PubKey, error) {
	oid, ok := slhdsaOIDByID(id)
	if !ok {
		return nil, nil, fmt.Errorf("%w: invalid SLH-DSA parameter ID %d", ErrBadKeyType, id)
	}
	if src == nil {
		src = rand.Reader
	}
	pk, sk, err := slhdsa.GenerateKey(src, id)
	if err != nil {
		return nil, nil, err
	}
	return &SLHDSAPrivateKey{id: id, oid: oid, sk: sk},
		&SLHDSAPublicKey{id: id, oid: oid, pk: pk},
		nil
}

// GenerateSLHDSASHAKE128sKey generates a compact Category-1 SLH-DSA-SHAKE-128s keypair.
func GenerateSLHDSASHAKE128sKey(src io.Reader) (PrivKey, PubKey, error) {
	return GenerateSLHDSAKey(slhdsa.SHAKE_128s, src)
}

// GenerateSLHDSASHAKE128fKey generates a fast Category-1 SLH-DSA-SHAKE-128f keypair.
func GenerateSLHDSASHAKE128fKey(src io.Reader) (PrivKey, PubKey, error) {
	return GenerateSLHDSAKey(slhdsa.SHAKE_128f, src)
}

// GenerateSLHDSASHAKE256fKey generates a Category-5 SLH-DSA-SHAKE-256f keypair.
func GenerateSLHDSASHAKE256fKey(src io.Reader) (PrivKey, PubKey, error) {
	return GenerateSLHDSAKey(slhdsa.SHAKE_256f, src)
}

func (k *SLHDSAPrivateKey) Type() pb.KeyType { return pb.KeyType_PKCS8 }
func (k *SLHDSAPublicKey) Type() pb.KeyType  { return pb.KeyType_PKIX }

func (k *SLHDSAPrivateKey) Raw() ([]byte, error) {
	rawSK, err := k.sk.MarshalBinary()
	if err != nil {
		return nil, err
	}
	defer clear(rawSK)
	return encodePKCS8(k.oid, rawSK)
}

func (k *SLHDSAPublicKey) Raw() ([]byte, error) {
	rawPK, err := k.pk.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return encodeSPKI(k.oid, rawPK)
}

func (k *SLHDSAPrivateKey) Equals(o Key) bool {
	return basicEquals(k, o)
}

func (k *SLHDSAPublicKey) Equals(o Key) bool {
	return basicEquals(k, o)
}

func (k *SLHDSAPrivateKey) GetPublic() PubKey {
	return &SLHDSAPublicKey{id: k.id, oid: k.oid, pk: k.sk.PublicKey()}
}

func (k *SLHDSAPrivateKey) Sign(msg []byte) ([]byte, error) {
	return slhdsa.SignDeterministic(&k.sk, slhdsa.NewMessage(msg), nil)
}

func (k *SLHDSAPublicKey) Verify(msg, sig []byte) (bool, error) {
	return slhdsa.Verify(&k.pk, slhdsa.NewMessage(msg), sig, nil), nil
}

func unmarshalSLHDSAPublicKeyRaw(id slhdsa.ID, rawPub []byte) (*SLHDSAPublicKey, error) {
	oid, ok := slhdsaOIDByID(id)
	if !ok {
		return nil, ErrBadKeyType
	}
	pk := slhdsa.PublicKey{ID: id}
	if err := pk.UnmarshalBinary(rawPub); err != nil {
		return nil, err
	}
	return &SLHDSAPublicKey{id: id, oid: oid, pk: pk}, nil
}

func unmarshalSLHDSAPrivateKeyRaw(id slhdsa.ID, rawPriv []byte) (*SLHDSAPrivateKey, error) {
	oid, ok := slhdsaOIDByID(id)
	if !ok {
		return nil, ErrBadKeyType
	}
	sk := slhdsa.PrivateKey{ID: id}
	if err := sk.UnmarshalBinary(rawPriv); err != nil {
		return nil, err
	}
	probe := []byte("libp2p-slhdsa-key-selfcheck")
	sig, err := slhdsa.SignDeterministic(&sk, slhdsa.NewMessage(probe), nil)
	if err != nil {
		return nil, err
	}
	pub := sk.PublicKey()
	if !slhdsa.Verify(&pub, slhdsa.NewMessage(probe), sig, nil) {
		return nil, fmt.Errorf("%s: unpacked private key failed self-check", id)
	}
	return &SLHDSAPrivateKey{id: id, oid: oid, sk: sk}, nil
}
