package crypto_test

import (
	"bytes"
	"crypto/rand"
	"encoding/asn1"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
	. "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/crypto/pb"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func assertPKIXRoundTrip(t *testing.T, priv PrivKey, pub PubKey) {
	t.Helper()

	require.Equal(t, pb.KeyType_PKCS8, priv.Type())
	require.Equal(t, pb.KeyType_PKIX, pub.Type())
	require.True(t, priv.GetPublic().Equals(pub))

	msg := []byte("libp2p PKIX/PKCS#8 specs#711 verification message")
	sig, err := priv.Sign(msg)
	require.NoError(t, err)

	ok, err := pub.Verify(msg, sig)
	require.NoError(t, err)
	require.True(t, ok)

	// Wrong message must fail.
	ok, err = pub.Verify([]byte("tampered"), sig)
	require.NoError(t, err)
	require.False(t, ok)

	// Bit-flipped signature must fail.
	badSig := append([]byte(nil), sig...)
	badSig[len(badSig)/2] ^= 0xff
	ok, err = pub.Verify(msg, badSig)
	require.NoError(t, err)
	require.False(t, ok)

	// Truncated signature must fail.
	ok, err = pub.Verify(msg, sig[:len(sig)-1])
	require.NoError(t, err)
	require.False(t, ok)

	// Canonical protobuf + DER round-trip for public key.
	pubBytes, err := MarshalPublicKey(pub)
	require.NoError(t, err)
	pub2, err := UnmarshalCanonicalPublicKey(pubBytes)
	require.NoError(t, err)
	require.True(t, pub.Equals(pub2))
	ok, err = pub2.Verify(msg, sig)
	require.NoError(t, err)
	require.True(t, ok)

	// Private key round-trip.
	privBytes, err := MarshalPrivateKey(priv)
	require.NoError(t, err)
	priv2, err := UnmarshalPrivateKey(privBytes)
	require.NoError(t, err)
	require.True(t, priv.Equals(priv2))
	sig2, err := priv2.Sign(msg)
	require.NoError(t, err)
	ok, err = pub.Verify(msg, sig2)
	require.NoError(t, err)
	require.True(t, ok)
}

func TestPKIXMLDSAKeys(t *testing.T) {
	for _, tc := range []struct {
		name string
		gen  func() (PrivKey, PubKey, error)
	}{
		{"ML-DSA-44", func() (PrivKey, PubKey, error) { return GenerateMLDSA44Key(rand.Reader) }},
		{"ML-DSA-65", func() (PrivKey, PubKey, error) { return GenerateMLDSA65Key(nil) }},
		{"ML-DSA-87", func() (PrivKey, PubKey, error) { return GenerateMLDSA87Key(rand.Reader) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priv, pub, err := tc.gen()
			require.NoError(t, err)
			assertPKIXRoundTrip(t, priv, pub)
		})
	}
}

func TestMLDSARFC9881SeedPKCS8Decoding(t *testing.T) {
	seed := bytes.Repeat([]byte{0x42}, 32)
	seedCHOICE, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassContextSpecific,
		Tag:   0,
		Bytes: seed,
	})
	require.NoError(t, err)

	type pkcs8 struct {
		Version int
		Alg     struct {
			OID asn1.ObjectIdentifier
		}
		PrivateKey []byte
	}
	der, err := asn1.Marshal(pkcs8{
		Version: 0,
		Alg: struct {
			OID asn1.ObjectIdentifier
		}{OID: OIDMLDSA44},
		PrivateKey: seedCHOICE,
	})
	require.NoError(t, err)

	priv, err := UnmarshalPKCS8PrivateKey(der)
	require.NoError(t, err)
	msg := []byte("rfc 9881 seed choice test")
	sig, err := priv.Sign(msg)
	require.NoError(t, err)
	ok, err := priv.GetPublic().Verify(msg, sig)
	require.NoError(t, err)
	require.True(t, ok)
}

func TestPKIXSLHDSAKeys(t *testing.T) {
	for _, id := range []slhdsa.ID{
		slhdsa.SHA2_128s,
		slhdsa.SHA2_128f,
		slhdsa.SHAKE_128s,
		slhdsa.SHAKE_128f,
		slhdsa.SHAKE_256f,
	} {
		if testing.Short() && id == slhdsa.SHAKE_128s {
			continue
		}
		t.Run(id.String(), func(t *testing.T) {
			priv, pub, err := GenerateSLHDSAKey(id, rand.Reader)
			require.NoError(t, err)
			assertPKIXRoundTrip(t, priv, pub)
		})
	}
}

func TestPKIXHybridMLDSA44Ed25519(t *testing.T) {
	priv, pub, err := GenerateHybridMLDSA44Ed25519Key(rand.Reader)
	require.NoError(t, err)
	assertPKIXRoundTrip(t, priv, pub)

	msg := []byte("composite buff binding check")
	sig, err := priv.Sign(msg)
	require.NoError(t, err)

	// Corrupt ML-DSA-44 half only -> Verify MUST fail.
	badML := append([]byte(nil), sig...)
	badML[10] ^= 0x01
	ok, err := pub.Verify(msg, badML)
	require.NoError(t, err)
	require.False(t, ok)

	// Corrupt Ed25519 half only -> Verify MUST fail.
	badEd := append([]byte(nil), sig...)
	badEd[len(badEd)-1] ^= 0x01
	ok, err = pub.Verify(msg, badEd)
	require.NoError(t, err)
	require.False(t, ok)

	// Cross-key / BUFF substitution test: another keypair must not verify sig.
	_, otherPub, err := GenerateHybridMLDSA44Ed25519Key(rand.Reader)
	require.NoError(t, err)
	ok, err = otherPub.Verify(msg, sig)
	require.NoError(t, err)
	require.False(t, ok)
}

func TestPKIXCanonicalDERAndMalformedInputs(t *testing.T) {
	priv, pub, err := GenerateMLDSA44Key(rand.Reader)
	require.NoError(t, err)

	spki, err := pub.Raw()
	require.NoError(t, err)

	// Trailing bytes after DER SPKI must fail.
	_, err = UnmarshalPKIXPublicKey(append(append([]byte(nil), spki...), 0x00))
	require.Error(t, err)

	// Non-absent AlgorithmIdentifier parameters (ASN.1 NULL) must fail.
	type spkiWithParams struct {
		Alg struct {
			OID    asn1.ObjectIdentifier
			Params asn1.RawValue
		}
		Bits asn1.BitString
	}
	var parsed spkiWithParams
	_, err = asn1.Unmarshal(spki, &parsed)
	require.Error(t, err) // absent optional params in strict struct or test via explicit NULL:
	rawPubBitString := spki[len(spki)-1316:]
	_ = rawPubBitString
	withNull, err := asn1.Marshal(struct {
		Alg struct {
			OID    asn1.ObjectIdentifier
			Params asn1.RawValue
		}
		Bits asn1.BitString
	}{
		Alg: struct {
			OID    asn1.ObjectIdentifier
			Params asn1.RawValue
		}{
			OID:    OIDMLDSA44,
			Params: asn1.NullRawValue,
		},
		Bits: asn1.BitString{Bytes: make([]byte, 1312), BitLength: 1312 * 8},
	})
	require.NoError(t, err)
	_, err = UnmarshalPKIXPublicKey(withNull)
	require.Error(t, err)

	// Non-canonical protobuf framing rejected by UnmarshalCanonicalPublicKey.
	canonicalProto, err := MarshalPublicKey(pub)
	require.NoError(t, err)
	nonCanonicalProto := append([]byte(nil), canonicalProto...)
	// Append an unknown field or trailing empty field? Better: reorder fields Type(1) and Data(2).
	pm := &pb.PublicKey{}
	require.NoError(t, proto.Unmarshal(canonicalProto, pm))
	// Proto wire with Data before Type:
	dataField := append([]byte{0x12}, protowireLenBytes(pm.GetData())...)
	dataField = append(dataField, 0x08, byte(pb.KeyType_PKIX))
	_, err = UnmarshalPublicKey(dataField)
	require.NoError(t, err)
	_, err = UnmarshalCanonicalPublicKey(dataField)
	require.Error(t, err)
	_ = nonCanonicalProto

	// Corrupted ML-DSA private key rejected on load.
	p8, err := priv.Raw()
	require.NoError(t, err)
	corruptP8 := append([]byte(nil), p8...)
	corruptP8[len(corruptP8)-10] ^= 0xff
	_, err = UnmarshalPKCS8PrivateKey(corruptP8)
	require.Error(t, err)

	// Unknown OID rejected with ErrBadKeyType.
	unknownSPKI, err := asn1.Marshal(struct {
		Alg struct {
			OID asn1.ObjectIdentifier
		}
		Bits asn1.BitString
	}{
		Alg:  struct{ OID asn1.ObjectIdentifier }{OID: asn1.ObjectIdentifier{1, 2, 3, 4}},
		Bits: asn1.BitString{Bytes: []byte{1, 2, 3}, BitLength: 24},
	})
	require.NoError(t, err)
	_, err = UnmarshalPKIXPublicKey(unknownSPKI)
	require.ErrorIs(t, err, ErrBadKeyType)
}

func protowireLenBytes(b []byte) []byte {
	var out []byte
	v := uint64(len(b))
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	out = append(out, byte(v))
	return append(out, b...)
}

func BenchmarkPKIXPQKeys(b *testing.B) {
	msg := []byte("libp2p PQ signature benchmark message")
	b.Run("Ed25519", func(b *testing.B) {
		priv, pub, err := GenerateEd25519Key(rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		sig, err := priv.Sign(msg)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("Sign", func(b *testing.B) {
			for b.Loop() {
				if _, err := priv.Sign(msg); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("Verify", func(b *testing.B) {
			for b.Loop() {
				ok, err := pub.Verify(msg, sig)
				if err != nil || !ok {
					b.Fatal("verify failed")
				}
			}
		})
	})

	for _, tc := range []struct {
		name string
		gen  func() (PrivKey, PubKey, error)
	}{
		{"ML-DSA-44", func() (PrivKey, PubKey, error) { return GenerateMLDSA44Key(rand.Reader) }},
		{"ML-DSA-65", func() (PrivKey, PubKey, error) { return GenerateMLDSA65Key(rand.Reader) }},
		{"ML-DSA-87", func() (PrivKey, PubKey, error) { return GenerateMLDSA87Key(rand.Reader) }},
		{"Hybrid-MLDSA44-Ed25519", func() (PrivKey, PubKey, error) { return GenerateHybridMLDSA44Ed25519Key(rand.Reader) }},
		{"SLH-DSA-SHAKE-128f", func() (PrivKey, PubKey, error) { return GenerateSLHDSASHAKE128fKey(rand.Reader) }},
	} {
		b.Run(tc.name, func(b *testing.B) {
			priv, pub, err := tc.gen()
			if err != nil {
				b.Fatal(err)
			}
			sig, err := priv.Sign(msg)
			if err != nil {
				b.Fatal(err)
			}
			b.Run("Sign", func(b *testing.B) {
				for b.Loop() {
					if _, err := priv.Sign(msg); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("Verify", func(b *testing.B) {
				for b.Loop() {
					ok, err := pub.Verify(msg, sig)
					if err != nil || !ok {
						b.Fatal("verify failed")
					}
				}
			})
		})
	}
}
