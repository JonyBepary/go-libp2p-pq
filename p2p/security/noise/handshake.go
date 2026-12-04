package noise

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"time"

	"github.com/cloudflare/circl/kem"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/libp2p/go-libp2p/p2p/security/noise/pb"

	"github.com/flynn/noise"
	pool "github.com/libp2p/go-buffer-pool"
	"golang.org/x/crypto/hkdf"
	"google.golang.org/protobuf/proto"
)

// payloadSigPrefix is prepended to our Noise static key before signing with
// our libp2p identity key.
const payloadSigPrefix = "noise-libp2p-static-key:"

// All noise session share a fixed cipher suite
var cipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

// emptyExtensionsDigest is extensionsDigest(nil), used as the canonical stage-0
// digest when no stage-0 extensions were sent.
var emptyExtensionsDigest = extensionsDigest(nil)

func hasPQExtension(ext *pb.NoiseExtensions) bool {
	return ext != nil && (len(ext.GetPqKemPubkey()) > 0 || len(ext.GetPqKemCiphertext()) > 0 || ext.GetPqKemAlgorithm() != "")
}

// runHandshake exchanges handshake messages with the remote peer to establish
// a noise-libp2p session. It blocks until the handshake completes or fails.
func (s *secureSession) runHandshake(ctx context.Context) (err error) {
	defer func() {
		if rerr := recover(); rerr != nil {
			fmt.Fprintf(os.Stderr, "caught panic: %s\n%s\n", rerr, debug.Stack())
			err = fmt.Errorf("panic in Noise handshake: %s", rerr)
		}
	}()

	kp, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		return fmt.Errorf("error generating static keypair: %w", err)
	}

	cfg := noise.Config{
		CipherSuite:   cipherSuite,
		Pattern:       noise.HandshakeXX,
		Initiator:     s.initiator,
		StaticKeypair: kp,
		Prologue:      s.prologue,
	}

	hs, err := noise.NewHandshakeState(cfg)
	if err != nil {
		return fmt.Errorf("error initializing handshake state: %w", err)
	}

	// set a deadline to complete the handshake, if one has been supplied.
	// clear it after we're done.
	if deadline, ok := ctx.Deadline(); ok {
		if err := s.SetDeadline(deadline); err == nil {
			// schedule the deadline removal once we're done handshaking.
			defer s.SetDeadline(time.Time{})
		}
	}

	// We can re-use this buffer for all handshake messages.
	hbuf := pool.Get(2 << 10)
	defer pool.Put(hbuf)

	if s.initiator {
		// stage 0 //
		// If PQ KEM is enabled, generate an ephemeral KEM keypair and include
		// the public key in the stage 0 payload (unencrypted in XX pattern).
		var kemPrivKey kem.PrivateKey
		var stage0Payload []byte
		stage0Digest := emptyExtensionsDigest // digest of the extensions we send in stage 0
		if s.pqKEMEnabled {
			kemScheme, algName, err := kemSchemeForAlgorithm(s.kemAlgorithm)
			if err != nil {
				return err
			}
			kemPub, kemPriv, err := kemScheme.GenerateKeyPair()
			if err != nil {
				return fmt.Errorf("pq kem key generation failed: %w", err)
			}
			kemPrivKey = kemPriv
			kemPubBytes, err := kemPub.MarshalBinary()
			if err != nil {
				return fmt.Errorf("pq kem public key marshal failed: %w", err)
			}
			algNameStr := algName
			ext := &pb.NoiseExtensions{
				PqKemPubkey:    kemPubBytes,
				PqKemAlgorithm: &algNameStr,
			}
			stage0Digest = extensionsDigest(ext)
			stage0Payload, err = proto.Marshal(&pb.NoiseHandshakePayload{
				Extensions: ext,
			})
			if err != nil {
				return fmt.Errorf("error marshaling stage 0 KEM payload: %w", err)
			}
		}

		if err := s.sendHandshakeMessage(hs, stage0Payload, hbuf); err != nil {
			return fmt.Errorf("error sending handshake message: %w", err)
		}

		// stage 1 //
		plaintext, err := s.readHandshakeMessage(hs)
		if err != nil {
			return fmt.Errorf("error reading handshake message: %w", err)
		}
		rcvdEd, err := s.handleRemoteHandshakePayload(plaintext, hs.PeerStatic(), stage0Digest)
		if err != nil {
			return err
		}

		// If PQ KEM is enabled, decapsulate the ciphertext from stage 1 extensions.
		var kemSharedSecret []byte
		var negotiatedAlg string
		if kemPrivKey != nil && (rcvdEd == nil || len(rcvdEd.GetPqKemCiphertext()) == 0) && s.requirePQKEM {
			// We advertised a KEM key and the peer returned no ciphertext. An
			// active attacker can strip the extension, so this is where a silent
			// classical downgrade would happen; fail instead.
			return fmt.Errorf("pq kem required, but the peer returned no ciphertext (possible downgrade)")
		}
		if kemPrivKey != nil && rcvdEd != nil && len(rcvdEd.GetPqKemCiphertext()) > 0 {
			kemScheme, algName, err := kemSchemeForAlgorithm(s.kemAlgorithm)
			if err != nil {
				return err
			}
			kemSharedSecret, err = kemScheme.Decapsulate(kemPrivKey, rcvdEd.GetPqKemCiphertext())
			if err != nil {
				return fmt.Errorf("pq kem decapsulation failed: %w", err)
			}
			negotiatedAlg = algName
		}

		if s.initiatorEarlyDataHandler != nil {
			if err := s.initiatorEarlyDataHandler.Received(ctx, s.insecureConn, rcvdEd); err != nil {
				return err
			}
		}

		// stage 2 //
		// Handshake Msg Len = len(DHT static key) +  MAC(static key is encrypted) + len(Payload) + MAC(payload is encrypted)
		var ed *pb.NoiseExtensions
		if s.initiatorEarlyDataHandler != nil {
			ed = s.initiatorEarlyDataHandler.Send(ctx, s.insecureConn, s.remoteID)
		}
		payload, err := s.generateHandshakePayload(kp, ed, stage0Digest)
		if err != nil {
			return err
		}
		if err := s.sendHandshakeMessage(hs, payload, hbuf); err != nil {
			return fmt.Errorf("error sending handshake message: %w", err)
		}

		// Mix the PQ KEM shared secret and Noise transcript hash into session cipher states.
		if len(kemSharedSecret) > 0 {
			if err := s.mixKEMSecret(kemSharedSecret, negotiatedAlg, hs.ChannelBinding()); err != nil {
				return fmt.Errorf("pq kem mix key failed: %w", err)
			}
		}
		return s.finishHandshake()
	} else {
		// stage 0 //
		stage0Plaintext, err := s.readHandshakeMessage(hs)
		if err != nil {
			return fmt.Errorf("error reading handshake message: %w", err)
		}

		// Parse stage 0 payload for PQ KEM public key (if present).
		var kemSharedSecret []byte
		var kemCiphertext []byte
		var negotiatedAlg string
		stage0Digest := emptyExtensionsDigest // digest of the extensions the initiator sent
		if len(stage0Plaintext) > 0 {
			stage0Payload := new(pb.NoiseHandshakePayload)
			if err := proto.Unmarshal(stage0Plaintext, stage0Payload); err != nil {
				if s.requirePQKEM {
					return fmt.Errorf("malformed stage 0 handshake payload: %w", err)
				}
			} else {
				ext := stage0Payload.GetExtensions()
				stage0Digest = extensionsDigest(ext)
				if ext != nil && len(ext.GetPqKemPubkey()) > 0 {
					algName := ext.GetPqKemAlgorithm()
					if s.requirePQKEM && s.pqKEMEnabled {
						_, expectedAlg, err := kemSchemeForAlgorithm(s.kemAlgorithm)
						if err != nil {
							return err
						}
						if algName != expectedAlg {
							return fmt.Errorf("pq kem algorithm mismatch: peer offered %q, required %q", algName, expectedAlg)
						}
					}
					kemScheme, err := kemSchemeByName(algName)
					if err != nil {
						if s.requirePQKEM {
							return fmt.Errorf("unsupported pq kem algorithm %q: %w", algName, err)
						}
					} else {
						kemPub, err := kemScheme.UnmarshalBinaryPublicKey(ext.GetPqKemPubkey())
						if err != nil {
							if s.requirePQKEM {
								return fmt.Errorf("invalid pq kem public key for %q: %w", algName, err)
							}
						} else {
							ct, ss, err := kemScheme.Encapsulate(kemPub)
							if err != nil {
								return fmt.Errorf("pq kem encapsulation failed: %w", err)
							}
							kemSharedSecret = ss
							kemCiphertext = ct
							negotiatedAlg = algName
						}
					}
				}
			}
		}

		// stage 1 //
		// Handshake Msg Len = len(DH ephemeral key) + len(DHT static key) +  MAC(static key is encrypted) + len(Payload) +
		// MAC(payload is encrypted)
		var ed *pb.NoiseExtensions
		if s.responderEarlyDataHandler != nil {
			ed = s.responderEarlyDataHandler.Send(ctx, s.insecureConn, s.remoteID)
		}
		// Include KEM ciphertext in stage 1 extensions if we encapsulated.
		if len(kemCiphertext) > 0 {
			if ed == nil {
				ed = &pb.NoiseExtensions{}
			}
			ed.PqKemCiphertext = kemCiphertext
		}
		payload, err := s.generateHandshakePayload(kp, ed, stage0Digest)
		if err != nil {
			return err
		}
		if err := s.sendHandshakeMessage(hs, payload, hbuf); err != nil {
			return fmt.Errorf("error sending handshake message: %w", err)
		}

		// stage 2 //
		plaintext, err := s.readHandshakeMessage(hs)
		if err != nil {
			return fmt.Errorf("error reading handshake message: %w", err)
		}
		rcvdEd, err := s.handleRemoteHandshakePayload(plaintext, hs.PeerStatic(), stage0Digest)
		if err != nil {
			return err
		}
		if s.responderEarlyDataHandler != nil {
			if err := s.responderEarlyDataHandler.Received(ctx, s.insecureConn, rcvdEd); err != nil {
				return err
			}
		}

		// Mix the PQ KEM shared secret and Noise transcript hash into session cipher states.
		if len(kemSharedSecret) > 0 {
			if err := s.mixKEMSecret(kemSharedSecret, negotiatedAlg, hs.ChannelBinding()); err != nil {
				return fmt.Errorf("pq kem mix key failed: %w", err)
			}
		}
		return s.finishHandshake()
	}
}

// finishHandshake enforces the PQ requirement, if any. It runs on both sides
// after the handshake messages have been exchanged.
func (s *secureSession) finishHandshake() error {
	if s.requirePQKEM && !s.pqKEMNegotiated {
		return fmt.Errorf("pq kem required but not negotiated with peer")
	}
	return nil
}

// mixKEMSecret mixes the PQ KEM shared secret into the session cipher states
// using HKDF-SHA256. This folds the PQ secret into the session keys after
// the standard Noise XX handshake completes.
// PQKEMNegotiated reports whether this session actually used the PQ KEM
// extension. It is false when the peer did not advertise or return KEM data,
// which is exactly the silent classical fallback.
func (s *secureSession) PQKEMNegotiated() bool { return s.pqKEMNegotiated }

// PQKEMAlgorithmName returns the KEM algorithm negotiated for this session, or
// empty string if PQ KEM was not negotiated.
func (s *secureSession) PQKEMAlgorithmName() string {
	if s.pqKEMNegotiated {
		return s.negotiatedKEMAlg
	}
	return ""
}

func (s *secureSession) mixKEMSecret(kemSharedSecret []byte, algName string, channelBinding []byte) error {
	s.pqKEMNegotiated = true
	s.negotiatedKEMAlg = algName
	// Derive new keys by mixing the KEM shared secret and Noise handshake
	// transcript hash (hs.ChannelBinding) with the current cipher keys.
	// Binding the handshake transcript ensures IND-CCA2 security even for
	// concatenation-based hybrid KEMs (such as X25519MLKEM768).
	encKey := s.enc.UnsafeKey()
	decKey := s.dec.UnsafeKey()

	newEncKey, err := hkdfDeriveKey(encKey[:], kemSharedSecret, channelBinding)
	if err != nil {
		return err
	}
	newDecKey, err := hkdfDeriveKey(decKey[:], kemSharedSecret, channelBinding)
	if err != nil {
		return err
	}

	s.enc = noise.UnsafeNewCipherState(cipherSuite, newEncKey, 0)
	s.dec = noise.UnsafeNewCipherState(cipherSuite, newDecKey, 0)
	return nil
}

// hkdfDeriveKey derives a 32-byte key using HKDF-SHA256 with the given
// input key material (ikm), salt, and Noise handshake channel binding.
func hkdfDeriveKey(salt, ikm, channelBinding []byte) ([32]byte, error) {
	var out [32]byte
	const label = "noise-libp2p-pq-kem:"
	info := make([]byte, 0, len(label)+len(channelBinding))
	info = append(info, label...)
	info = append(info, channelBinding...)
	r := hkdf.New(sha256.New, ikm, salt, info)
	if _, err := io.ReadFull(r, out[:]); err != nil {
		return out, err
	}
	return out, nil
}

// kemSchemeByName returns the CIRCL kem.Scheme for the given algorithm name string.
// This is used by the responder to look up the scheme from the initiator's extension.
func kemSchemeByName(name string) (kem.Scheme, error) {
	for _, alg := range []KEMAlgorithm{KEMAlgorithmXWing, KEMAlgorithmMLKEM768X25519, KEMAlgorithmMLKEM512X25519, KEMAlgorithmMLKEM1024X448} {
		scheme, algName, err := kemSchemeForAlgorithm(alg)
		if err == nil && algName == name {
			return scheme, nil
		}
	}
	return nil, fmt.Errorf("unknown KEM algorithm name: %q", name)
}

// setCipherStates sets the initial cipher states that will be used to protect
// traffic after the handshake.
//
// It is called when the final handshake message is processed by
// either sendHandshakeMessage or readHandshakeMessage.
func (s *secureSession) setCipherStates(cs1, cs2 *noise.CipherState) {
	if s.initiator {
		s.enc = cs1
		s.dec = cs2
	} else {
		s.enc = cs2
		s.dec = cs1
	}
}

// sendHandshakeMessage sends the next handshake message in the sequence.
//
// If payload is non-empty, it will be included in the handshake message.
// If this is the final message in the sequence, calls setCipherStates
// to initialize cipher states.
func (s *secureSession) sendHandshakeMessage(hs *noise.HandshakeState, payload []byte, hbuf []byte) error {
	// the first two bytes will be the length of the noise handshake message.
	bz, cs1, cs2, err := hs.WriteMessage(hbuf[:LengthPrefixLength], payload)
	if err != nil {
		return err
	}

	// bz will also include the length prefix as we passed a slice of LengthPrefixLength length
	// to hs.Write().
	binary.BigEndian.PutUint16(bz, uint16(len(bz)-LengthPrefixLength))

	_, err = s.writeMsgInsecure(bz)
	if err != nil {
		return err
	}

	if cs1 != nil && cs2 != nil {
		s.setCipherStates(cs1, cs2)
	}
	return nil
}

// readHandshakeMessage reads a message from the insecure conn and tries to
// process it as the expected next message in the handshake sequence.
//
// If the message contains a payload, it will be decrypted and returned.
//
// If this is the final message in the sequence, it calls setCipherStates
// to initialize cipher states.
func (s *secureSession) readHandshakeMessage(hs *noise.HandshakeState) ([]byte, error) {
	l, err := s.readNextInsecureMsgLen()
	if err != nil {
		return nil, err
	}

	buf := pool.Get(l)
	defer pool.Put(buf)

	if err := s.readNextMsgInsecure(buf); err != nil {
		return nil, err
	}

	msg, cs1, cs2, err := hs.ReadMessage(nil, buf)
	if err != nil {
		return nil, err
	}
	if cs1 != nil && cs2 != nil {
		s.setCipherStates(cs1, cs2)
	}
	return msg, nil
}

// extensionsDigest is a canonical, deterministic digest of the handshake
// extensions. It is mixed into the identity signature so an on-path attacker
// cannot strip or replace the PQ KEM material without breaking the signature.
// The encoding is length-prefixed and field-ordered, independent of protobuf
// serialization details.
func extensionsDigest(ext *pb.NoiseExtensions) [32]byte {
	h := sha256.New()
	write := func(b []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		_, _ = h.Write(l[:])
		_, _ = h.Write(b)
	}
	writeCount := func(n int) {
		var c [4]byte
		binary.BigEndian.PutUint32(c[:], uint32(n))
		_, _ = h.Write(c[:])
	}
	// A nil extension and an empty extension message must hash identically,
	// otherwise a peer that sends an empty message instead of omitting it would
	// fail the binding check.
	if ext == nil {
		ext = &pb.NoiseExtensions{}
	}
	write([]byte(ext.GetPqKemAlgorithm()))
	write(ext.GetPqKemPubkey())
	write(ext.GetPqKemCiphertext())
	muxers := ext.GetStreamMuxers()
	writeCount(len(muxers))
	for _, muxer := range muxers {
		write([]byte(muxer))
	}
	hashes := ext.GetWebtransportCerthashes()
	writeCount(len(hashes))
	for _, hash := range hashes {
		write(hash)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (s *secureSession) shouldSignBoundExtensions(ext *pb.NoiseExtensions, stage0Digest [32]byte) bool {
	if s.peerUsedLegacySig {
		return false
	}
	return s.requirePQKEM || stage0Digest != emptyExtensionsDigest || hasPQExtension(ext)
}

// generateHandshakePayload creates a libp2p handshake payload. When PQ KEM is
// offered, negotiated, or required, the signature covers the D-23 bound
// preimage (prefix || localStatic || stage0Digest || ownDigest). For pure
// classical handshakes (or fallback replies to an unmodified upstream libp2p
// peer when PQ is optional), it signs the standard 56-byte libp2p /noise
// preimage so upstream go/rust/js-libp2p peers interoperate cleanly.
func (s *secureSession) generateHandshakePayload(localStatic noise.DHKey, ext *pb.NoiseExtensions, stage0Digest [32]byte) ([]byte, error) {
	// obtain the public key from the handshake session, so we can sign it with
	// our libp2p secret key.
	localKeyRaw, err := crypto.MarshalPublicKey(s.LocalPublicKey())
	if err != nil {
		return nil, fmt.Errorf("error serializing libp2p identity key: %w", err)
	}

	toSign := make([]byte, 0, len(payloadSigPrefix)+len(localStatic.Public)+64)
	toSign = append(toSign, payloadSigPrefix...)
	toSign = append(toSign, localStatic.Public...)
	if s.shouldSignBoundExtensions(ext, stage0Digest) {
		ownDigest := extensionsDigest(ext)
		toSign = append(toSign, stage0Digest[:]...)
		toSign = append(toSign, ownDigest[:]...)
	}
	signedPayload, err := s.localKey.Sign(toSign)
	if err != nil {
		return nil, fmt.Errorf("error signing handshake payload: %w", err)
	}

	// create payload
	payloadEnc, err := proto.Marshal(&pb.NoiseHandshakePayload{
		IdentityKey: localKeyRaw,
		IdentitySig: signedPayload,
		Extensions:  ext,
	})
	if err != nil {
		return nil, fmt.Errorf("error marshaling handshake payload: %w", err)
	}
	return payloadEnc, nil
}

// handleRemoteHandshakePayload unmarshals the handshake payload object sent
// by the remote peer and validates the signature against the peer's static Noise key.
// It returns the data attached to the payload.
func (s *secureSession) handleRemoteHandshakePayload(payload []byte, remoteStatic []byte, stage0Digest [32]byte) (*pb.NoiseExtensions, error) {
	// unmarshal payload
	nhp := new(pb.NoiseHandshakePayload)
	err := proto.Unmarshal(payload, nhp)
	if err != nil {
		return nil, fmt.Errorf("error unmarshaling remote handshake payload: %w", err)
	}

	// unpack remote peer's public libp2p key
	remotePubKey, err := crypto.UnmarshalPublicKey(nhp.GetIdentityKey())
	if err != nil {
		return nil, err
	}
	id, err := peer.IDFromPublicKey(remotePubKey)
	if err != nil {
		return nil, err
	}

	// check the peer ID if enabled
	if s.checkPeerID && s.remoteID != id {
		return nil, sec.ErrPeerIDMismatch{Expected: s.remoteID, Actual: id}
	}

	// verify payload is signed by asserted remote libp2p key (try D-23 bound preimage first).
	sig := nhp.GetIdentitySig()
	remoteExt := nhp.GetExtensions()
	remoteExtDigest := extensionsDigest(remoteExt)
	msg := make([]byte, 0, len(payloadSigPrefix)+len(remoteStatic)+64)
	msg = append(msg, payloadSigPrefix...)
	msg = append(msg, remoteStatic...)
	msg = append(msg, stage0Digest[:]...)
	msg = append(msg, remoteExtDigest[:]...)
	ok, err := remotePubKey.Verify(msg, sig)
	if err != nil {
		return nil, fmt.Errorf("error verifying signature: %w", err)
	}
	// Allow standard 56-byte upstream /noise signatures only when PQ KEM is not
	// required, no PQ extension fields are carried in this payload, and either
	// we are the initiator receiving stage 1 from an unmodified peer or stage 0
	// carried no PQ extensions.
	if !ok && !s.requirePQKEM && !hasPQExtension(remoteExt) && (s.initiator || stage0Digest == emptyExtensionsDigest) {
		legacyMsg := msg[:len(payloadSigPrefix)+len(remoteStatic)]
		legacyOK, legacyErr := remotePubKey.Verify(legacyMsg, sig)
		if legacyErr != nil {
			return nil, fmt.Errorf("error verifying legacy signature: %w", legacyErr)
		}
		if legacyOK {
			ok = true
			s.peerUsedLegacySig = true
		}
	}
	if !ok {
		return nil, fmt.Errorf("handshake signature invalid")
	}

	// set remote peer key and id
	s.remoteID = id
	s.remoteKey = remotePubKey
	return nhp.Extensions, nil
}
